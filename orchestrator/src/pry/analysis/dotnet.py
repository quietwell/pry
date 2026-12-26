"""Static .NET reader over a parsed PE: ``bin_manage(action='dotnet')``.

Reads the .NET header (data directory 14), the metadata root, the heaps and
the metadata tables (ECMA-335, partition II), and recognises the native
files .NET produces: the app host, the single-file bundle and NativeAOT.
Nothing from the file is ever run or loaded.

Every byte is untrusted. Offsets are checked against the stream they point
into, counts are capped, reference chains are followed to a fixed depth, and
each image has a budget of work, so crafted input ends early instead of in a
long loop. A damaged structure raises :class:`PeError`. A single table row that
points nowhere, or in a circle, does not take the other rows with it: a
listing keeps the row, with the reason in its ``problem`` column, and counts
it in ``bad_rows``.

Memory is bounded too, because the process has other work. The source is never
copied, a table that must be known before the first row is read to MAX_WHOLE
rows, and a listing ends when source and results reach MAX_MEMORY.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from array import array
from bisect import bisect_right
from dataclasses import dataclass, field
from typing import Any, Callable, Iterator

from .pe import DIR_COM, PeError, PeImage

CATEGORIES = ("summary", "assemblies", "types", "methods", "pinvoke",
              "resources", "strings")

MAX_STREAMS = 64
MAX_STREAM_NAME = 32         # the terminating zero included (II.24.2.2)
MAX_VERSION = 256
MAX_ROWS = 0xFFFFFF          # a token has 24 bits for the row
MAX_LISTED = 1 << 19         # rows one listing returns; below MAX_WHOLE
MAX_WHOLE = 1_000_000        # rows read of a table before the first answer;
                             # the largest real file has 49,000 types
MAX_MEMORY = 400 << 20       # source and results of one call, in bytes
MAX_TEXT = 1024              # characters in one name, signature or string
MAX_NESTING = 64             # Outer+Inner+...
MAX_SIG_DEPTH = 32
MAX_KEY = 8192               # a public key: 160 bytes for the usual 1024 bits
MAX_BUNDLE_FILES = 65536
MAX_MARKERS = 64

# Work: one character costs 1, one signature element _NODE, one step along a
# chain of enclosing types _STEP.
_NODE = 8
_STEP = 32
# Memory, about: a row with its short texts, and a cached text besides itself.
_ROW = 640
_CACHED = 150

# IMAGE_COR20_HEADER: cb, version, then RVA and size of the metadata, flags,
# entry point, and six more directories
_COR = struct.Struct("<IHHIIIIIIIIIIIIIIII")

_COR_FLAGS = ((0x1, "il_only"), (0x2, "32bit_required"), (0x4, "il_library"),
              (0x8, "strong_name_signed"), (0x10, "native_entry_point"),
              (0x10000, "track_debug_data"), (0x20000, "32bit_preferred"))
_NATIVE_ENTRY = 0x10

# In a host: the offset of the bundle's header (8 bytes, 0 when there is no
# bundle), then this marker.
BUNDLE_MARKER = hashlib.sha256(b".net core bundle\n").digest()
_BUNDLE_TYPES = {0: "unknown", 1: "assembly", 2: "native", 3: "deps_json",
                 4: "runtimeconfig_json", 5: "symbols"}

_USED_STREAMS = frozenset({"#~", "#-", "#Strings", "#US", "#Blob", "#GUID"})

(T_MODULE, T_TYPEREF, T_TYPEDEF, T_FIELDPTR, T_FIELD, T_METHODPTR, T_METHOD,
 T_PARAMPTR, T_PARAM, T_INTERFACEIMPL, T_MEMBERREF) = range(11)
T_CUSTOMATTRIBUTE = 0x0C
T_EVENTPTR, T_EVENT, T_PROPERTYPTR, T_PROPERTY = 0x13, 0x14, 0x16, 0x17
T_MODULEREF, T_TYPESPEC, T_IMPLMAP = 0x1A, 0x1B, 0x1C
T_ASSEMBLY, T_ASSEMBLYREF, T_FILE = 0x20, 0x23, 0x26
T_EXPORTEDTYPE, T_RESOURCE, T_NESTED = 0x27, 0x28, 0x29
_WHOLE_TABLES = {T_TYPEDEF: "types", T_METHOD: "methods",
                 T_METHODPTR: "method pointers", T_NESTED: "nested types"}
_TABLES = 0x2D               # tables 0x00 to 0x2C are known

# coded index -> (tag bits, table for each tag; -1 = the tag is not used)
_CODED: dict[str, tuple[int, tuple[int, ...]]] = {
    "TypeDefOrRef": (2, (0x02, 0x01, 0x1B)),
    "HasConstant": (2, (0x04, 0x08, 0x17)),
    "HasCustomAttribute": (5, (
        0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14,
        0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B)),
    "HasFieldMarshal": (1, (0x04, 0x08)),
    "HasDeclSecurity": (2, (0x02, 0x06, 0x20)),
    "MemberRefParent": (3, (0x02, 0x01, 0x1A, 0x06, 0x1B)),
    "HasSemantics": (1, (0x14, 0x17)),
    "MethodDefOrRef": (1, (0x06, 0x0A)),
    "MemberForwarded": (1, (0x04, 0x06)),
    "Implementation": (2, (0x26, 0x23, 0x27)),
    "CustomAttributeType": (3, (-1, -1, 0x06, 0x0A)),
    "ResolutionScope": (2, (0x00, 0x1A, 0x23, 0x01)),
    "TypeOrMethodDef": (1, (0x02, 0x06)),
}

# table -> columns. "1" "2" "4" = bytes, "S" "G" "B" = heap index, a number =
# row of that table, a name = coded index. Four columns name a list; when the
# matching *Ptr table is there, they count in that table (_LISTS).
_COLUMNS: dict[int, tuple[Any, ...]] = {
    0x00: ("2", "S", "G", "G", "G"),
    0x01: ("ResolutionScope", "S", "S"),
    0x02: ("4", "S", "S", "TypeDefOrRef", T_FIELD, T_METHOD),
    0x03: (0x04,),
    0x04: ("2", "S", "B"),
    0x05: (0x06,),
    0x06: ("4", "2", "2", "S", "B", T_PARAM),
    0x07: (0x08,),
    0x08: ("2", "2", "S"),
    0x09: (0x02, "TypeDefOrRef"),
    0x0A: ("MemberRefParent", "S", "B"),
    0x0B: ("1", "1", "HasConstant", "B"),
    0x0C: ("HasCustomAttribute", "CustomAttributeType", "B"),
    0x0D: ("HasFieldMarshal", "B"),
    0x0E: ("2", "HasDeclSecurity", "B"),
    0x0F: ("2", "4", 0x02),
    0x10: ("4", 0x04),
    0x11: ("B",),
    0x12: (0x02, T_EVENT),
    0x13: (0x14,),
    0x14: ("2", "S", "TypeDefOrRef"),
    0x15: (0x02, T_PROPERTY),
    0x16: (0x17,),
    0x17: ("2", "S", "B"),
    0x18: ("2", 0x06, "HasSemantics"),
    0x19: (0x02, "MethodDefOrRef", "MethodDefOrRef"),
    0x1A: ("S",),
    0x1B: ("B",),
    0x1C: ("2", "MemberForwarded", "S", 0x1A),
    0x1D: ("4", 0x04),
    0x1E: ("4", "4"),
    0x1F: ("4",),
    0x20: ("4", "2", "2", "2", "2", "4", "B", "S", "S"),
    0x21: ("4",),
    0x22: ("4", "4", "4"),
    0x23: ("2", "2", "2", "2", "4", "B", "S", "S", "B"),
    0x24: ("4", 0x23),
    0x25: ("4", "4", "4", 0x23),
    0x26: ("4", "S", "B"),
    0x27: ("4", "4", "S", "S", "Implementation"),
    0x28: ("4", "4", "S", "Implementation"),
    0x29: (0x02, 0x02),
    0x2A: ("2", "2", "TypeOrMethodDef", "S"),
    0x2B: ("MethodDefOrRef", "B"),
    0x2C: (0x2A, "TypeDefOrRef"),
}
_LISTS = {(0x02, T_FIELD): T_FIELDPTR, (0x02, T_METHOD): T_METHODPTR,
          (0x06, T_PARAM): T_PARAMPTR, (0x12, T_EVENT): T_EVENTPTR,
          (0x15, T_PROPERTY): T_PROPERTYPTR}

_ELEMENTS = {
    0x01: "System.Void", 0x02: "System.Boolean", 0x03: "System.Char",
    0x04: "System.SByte", 0x05: "System.Byte", 0x06: "System.Int16",
    0x07: "System.UInt16", 0x08: "System.Int32", 0x09: "System.UInt32",
    0x0A: "System.Int64", 0x0B: "System.UInt64", 0x0C: "System.Single",
    0x0D: "System.Double", 0x0E: "System.String",
    0x16: "System.TypedReference", 0x18: "System.IntPtr",
    0x19: "System.UIntPtr", 0x1C: "System.Object",
}

_TYPE_ACCESS = ("private", "public", "nested public", "nested private",
                "nested family", "nested assembly", "nested famandassem",
                "nested famorassem")
_MEMBER_ACCESS = ("compilercontrolled", "private", "famandassem", "assembly",
                  "family", "famorassem", "public", "access7")
_TYPE_FLAGS = ((0x80, "abstract"), (0x100, "sealed"))
_METHOD_FLAGS = ((0x10, "static"), (0x20, "final"), (0x40, "virtual"),
                 (0x400, "abstract"), (0x800, "specialname"),
                 (0x2000, "pinvokeimpl"))
_CHARSETS = {0: "", 2: "ansi", 4: "unicode", 6: "auto"}
_CONVENTIONS = {0: "", 0x100: "winapi", 0x200: "cdecl", 0x300: "stdcall",
                0x400: "thiscall", 0x500: "fastcall"}


# What can be wrong with the type that encloses another one.
(_ITSELF, _MISSING, _TWO, _DEEP, _UNREAD) = range(1, 6)
_FAULTS = ("", "nested in itself", "nested in a type that does not exist",
           "nested in two types", f"nested more than {MAX_NESTING} deep",
           f"nested in a type that is not known, as only {MAX_WHOLE} rows "
           "were read")


# ---------------------------------------------------------------------------
# What kind of file is it
# ---------------------------------------------------------------------------

def image_kind(img: PeImage) -> str:
    """``il`` | ``mixed`` | ``readytorun`` | ``ngen`` | ``apphost`` |
    ``single_file`` | ``nativeaot`` | ``none``, without the metadata.
    Raises PeError when there is a .NET header and it cannot be read."""
    return _classify(img)[0]


def is_il_only(img: PeImage) -> bool:
    """Whether the image holds IL and no native code of its own."""
    try:
        return bool(img.directories[DIR_COM][0]) and image_kind(img) == "il"
    except PeError:
        return False


def _classify(img: PeImage) -> tuple[str, tuple[int, ...], int]:
    """Kind, .NET header (empty in a native file), bundle header offset."""
    rva = img.directories[DIR_COM][0]
    if rva:
        cor = _COR.unpack(_slice(img, rva, _COR.size, ".NET header"))
        if cor[0] < _COR.size:
            raise PeError("bad_metadata", f"the .NET header says it is "
                                          f"{cor[0]} bytes long, not 72")
        native_rva, native_size = cor[-2:]
        if native_rva and native_size >= 4:
            magic = _slice(img, native_rva, 4, "managed native header")
            if magic == b"RTR\0":
                return "readytorun", cor, 0
            if magic == b"NGE\0":
                return "ngen", cor, 0
        return "il" if cor[5] & 1 else "mixed", cor, 0
    names = {e["name"] for e in img.exports}
    if "DotNetRuntimeDebugHeader" in names:
        return "nativeaot", (), 0
    if "RTR_HEADER" in names:             # a composite image has no .NET header
        return "readytorun", (), 0
    bundle = _bundle_offset(img)
    if bundle is None:
        return "none", (), 0
    return ("single_file" if bundle else "apphost"), (), bundle


def _offset(img: PeImage, rva: int, size: int, what: str) -> int:
    """Where in the source *rva* is. All *size* bytes from there are."""
    off = img.rva_to_off(rva)
    end = len(img.data)
    if off is not None and img.layout == "file":
        for s in img.sections:
            if s.va <= rva < s.va + max(s.vsize, s.raw_size):
                end = min(end, s.raw_off + s.raw_size)
                break
    if off is None or size > end - off:
        raise PeError("truncated", f"{what}: {size} bytes at RVA {rva:#x} are "
                                   "not in the image")
    return off


def _slice(img: PeImage, rva: int, size: int, what: str) -> bytes:
    off = _offset(img, rva, size, what)
    return img.data[off:off + size]


def _bundle_offset(img: PeImage) -> int | None:
    """The number in front of the bundle marker, None without a marker.

    The host's linker puts the marker in writable data, and only that is
    searched: a program that merely carries a host as a resource, as a
    constant or behind its last section is not one."""
    spans = []
    for s in img.sections:
        if s.writable:
            start, size = (s.va, s.vsize) if img.layout == "image" \
                else (s.raw_off, s.raw_size)
            spans.append((start, min(start + size, len(img.data))))
    found: int | None = None
    done = hits = 0
    for start, end in sorted(spans):      # sections may overlap: once is enough
        at = max(start, done)
        done = max(done, end)
        while hits < MAX_MARKERS and (
                at := img.data.find(BUNDLE_MARKER, at, end)) >= 0:
            hits += 1
            if at - start >= 8:
                found = struct.unpack_from("<Q", img.data, at - 8)[0]
                if found:
                    return found
            at += len(BUNDLE_MARKER)
    return found


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass
class Listing:
    """The rows of one category."""

    rows: list[dict[str, Any]]
    total: int               # entries in the image; more than rows when cut
    bad_rows: int = 0        # rows with a ``problem``
    counted: bool = True     # False: there may be more entries than total

    @property
    def truncated(self) -> bool:
        return self.total > len(self.rows) or not self.counted


@dataclass
class DotnetImage:
    """What :func:`parse` found. ``meta`` is None for a native file."""

    img: PeImage
    kind: str
    cor: tuple[int, ...] = ()
    bundle_offset: int = 0
    meta: "Metadata | None" = None
    #: Why the last :meth:`summary` is not the whole truth.
    problems: list[str] = field(default_factory=list)

    @property
    def notes(self) -> list[str]:
        """What is odd about the metadata but does not hide anything."""
        return self.meta.notes if self.meta else []

    @property
    def limits(self) -> list[str]:
        """Tables that were too long to read whole."""
        return self.meta.limits if self.meta else []

    # ----------------------------------------------------------- summary --
    def summary(self) -> dict[str, Any]:
        """The same for a file and for that file mapped in a process."""
        self.problems = []
        out: dict[str, Any] = {"kind": self.kind}
        if self.kind in ("apphost", "single_file"):
            out["bundle_header_offset"] = self.bundle_offset
            if self.bundle_offset and self.img.layout == "file":
                self._attempt("bundle", self._bundle)
        md = self.meta
        if md is None:
            return out
        md.refill()
        n = md.counts
        out.update({
            "assembly": self._attempt("assembly", self._self_assembly),
            "module": self._attempt(
                "module name", lambda: md.string(md.row(T_MODULE, 1)[1])),
            "mvid": self._attempt(
                "mvid", lambda: md.guid(md.row(T_MODULE, 1)[2])),
            "runtime_version": md.version,
            "target_framework": self._attempt("target framework",
                                              md.target_framework),
            "flags": [name for bit, name in _COR_FLAGS if self.cor[5] & bit],
            "entry_point": self._attempt("entry point", self._entry_point),
            "counts": {
                "types": n[T_TYPEDEF], "methods": n[T_METHOD],
                "fields": n[T_FIELD], "pinvoke": n[T_IMPLMAP],
                "resources": n[T_RESOURCE],
                "assembly_references": n[T_ASSEMBLYREF],
                "type_references": n[T_TYPEREF],
                "member_references": n[T_MEMBERREF],
            },
            "streams": [{"name": name, "size": size}
                        for name, _off, size in md.streams],
        })
        return out

    def _attempt(self, what: str, get: Callable[[], Any]) -> Any:
        """One field that cannot be read must not cost the others."""
        if self.meta:
            self.meta.doubt = ""
        try:
            value = get()
        except PeError as exc:
            self.problems.append(f"{what}: {exc}")
            return None
        if self.meta and self.meta.doubt:
            self.problems.append(f"{what}: {self.meta.doubt}")
        return value

    def _self_assembly(self) -> dict[str, Any] | None:
        md = self.meta
        assert md is not None
        if not md.counts[T_ASSEMBLY]:
            return None                   # a module of a multi-file assembly
        r = md.row(T_ASSEMBLY, 1)
        return {"name": md.string(r[7]),
                "version": ".".join(map(str, r[1:5])),
                "culture": md.string(r[8]) or "neutral",
                "public_key_token": md.key_token(r[6], full=True)}

    def _entry_point(self) -> dict[str, Any] | None:
        md, value = self.meta, self.cor[6]
        assert md is not None
        if not value:
            return None
        if self.cor[5] & _NATIVE_ENTRY:
            return {"native_rva": hex(value)}
        out = {"token": f"0x{value:08x}"}
        table, rid = value >> 24, value & 0xFFFFFF
        if table == T_FILE:
            return {**out, "file": md.string(md.row(T_FILE, rid)[1])}
        if table != T_METHOD:
            raise PeError("bad_metadata", f"{out['token']} is not a method")
        return {**out, "method": f"{md.owner_name(rid)}."
                                 f"{md.string(md.row(T_METHOD, rid)[3])}"}

    # ------------------------------------------------------------ listings --
    def listing(self, category: str) -> Listing:
        """The rows of any category but ``summary``."""
        if category not in CATEGORIES[1:]:
            raise ValueError(f"unknown category {category!r}")
        if self.kind == "single_file" and category == "assemblies":
            files = self._bundle()
            return Listing(files, len(files))
        if self.meta is None:
            return Listing([], 0)
        self.meta.refill()
        return getattr(self, f"_list_{category}")(self.meta)

    def _list_assemblies(self, md: "Metadata") -> Listing:
        def reference(rid: int, r: tuple) -> dict[str, Any]:
            return {"role": "reference", "name": md.string(r[6]),
                    "version": ".".join(map(str, r[0:4])),
                    "culture": md.string(r[7]) or "neutral",
                    "public_key_token": md.key_token(r[5], full=bool(r[4] & 1))}

        out = md.collect(T_ASSEMBLYREF, reference)
        if md.counts[T_ASSEMBLY]:
            own: dict[str, Any] = {"role": "self",
                                   "token": f"0x{T_ASSEMBLY:02x}000001"}
            try:
                own.update(self._self_assembly() or {})
            except PeError as exc:
                own["problem"] = str(exc)
                out.bad_rows += 1
            out.rows.insert(0, own)
            out.total += 1
        return out

    def _list_types(self, md: "Metadata") -> Listing:
        methods, fields = md.starts(T_METHOD), md.starts(T_FIELD)

        def row(rid: int, r: tuple) -> dict[str, Any]:
            name = md.type_name(rid)
            base = md.type_token_name("TypeDefOrRef", r[3])
            return {"name": name, "kind": _type_kind(name, base, r[0]),
                    "base": base,
                    "flags": _words(_TYPE_ACCESS[r[0] & 7], r[0], _TYPE_FLAGS),
                    "methods": methods[rid] - methods[rid - 1],
                    "fields": fields[rid] - fields[rid - 1]}

        return md.collect(T_TYPEDEF, row)

    def _list_methods(self, md: "Metadata") -> Listing:
        md.starts(T_METHOD)               # damaged: no row could be right

        def row(rid: int, r: tuple) -> dict[str, Any]:
            name = md.string(r[3])
            code = _method_code(r[0], r[1], r[2])
            if code == "native" and not self._is_machine_code(r[0]):
                code = "marked_native"
            return {"name": name, "type": md.owner_name(rid),
                    "signature": md.method_signature(name, r[4]),
                    "rva": r[0], "code": code,
                    "flags": _words(_MEMBER_ACCESS[r[2] & 7], r[2],
                                    _METHOD_FLAGS)}

        return md.collect(T_METHOD, row)

    def _is_machine_code(self, rva: int) -> bool:
        """Whether a method that is marked as machine code can be nothing
        else. Anybody can set that mark on a method with IL, so an image that
        says it holds IL only does not count, and neither does a method that
        starts with a header of IL (as 3 in 100 real ones seem to)."""
        if self.kind != "mixed":
            return False
        try:
            head = _slice(self.img, rva, 8, "a method")
        except PeError:
            return False
        size = int.from_bytes(head[4:], "little")
        return any(head) and head[0] & 3 != 2 and not (
            head[0] & 3 == 3 and head[1] >= 0x30
            and 0 < size <= len(self.img.data))

    def _list_pinvoke(self, md: "Metadata") -> Listing:
        md.starts(T_METHOD)               # damaged: no row could be right

        def row(rid: int, r: tuple) -> dict[str, Any]:
            table, member = md.decode("MemberForwarded", r[1])
            if table != T_METHOD:
                raise PeError("bad_metadata", "the row is not for a method")
            return {"token": f"0x{T_METHOD:02x}{member:06x}",
                    "method": md.string(md.row(T_METHOD, member)[3]),
                    "type": md.owner_name(member),
                    "dll": md.string(md.row(T_MODULEREF, r[3])[0]),
                    "entry_point": md.string(r[2]),
                    "convention": _CONVENTIONS.get(r[0] & 0x700, "?"),
                    "charset": _CHARSETS[r[0] & 6],
                    "set_last_error": bool(r[0] & 0x40)}

        return md.collect(T_IMPLMAP, row)

    def _list_resources(self, md: "Metadata") -> Listing:
        base, limit = self.cor[7], self.cor[8]
        try:
            start = _offset(self.img, base, limit, "resources")
        except PeError:
            start = limit = 0             # every row then says it is outside

        def row(rid: int, r: tuple) -> dict[str, Any]:
            out: dict[str, Any] = {
                "name": md.string(r[2]),
                "flags": {1: "public", 2: "private"}.get(r[1] & 7, "?")}
            if r[3]:
                table, at = md.decode("Implementation", r[3])
                if table == T_EXPORTEDTYPE:
                    raise PeError("bad_metadata",
                                  "stored in an exported type")
                column, kind = (1, "file") if table == T_FILE \
                    else (6, "assembly")
                return {**out, "stored_in":
                        f"{kind} {md.string(md.row(table, at)[column])}"}
            if r[0] + 4 > limit:
                raise PeError("truncated", f"offset {r[0]:#x} is outside the "
                                           "resources directory")
            size = struct.unpack_from("<I", self.img.data, start + r[0])[0]
            if size > limit - r[0] - 4:
                raise PeError("truncated", f"{size} bytes do not fit into the "
                                           "resources directory")
            return {**out, "stored_in": "image", "rva": base + r[0] + 4,
                    "size": size}

        return md.collect(T_RESOURCE, row)

    def _list_strings(self, md: "Metadata") -> Listing:
        return md.user_strings()

    # -------------------------------------------------------------- bundle --
    def _bundle(self) -> list[dict[str, Any]]:
        """The files inside a single-file app, from the header behind the PE
        image. A process does not map it, so this works on the file only."""
        if self.img.layout != "file":
            raise PeError("truncated", "the bundle is behind the PE image and "
                                       "is not mapped in the process",
                          hint="list the bundle from the file on disk")
        cur = _Cursor(self.img.data, self.bundle_offset)
        major, minor, count = cur.unpack("<III")
        if major not in (1, 2, 6) or not 0 < count <= MAX_BUNDLE_FILES:
            raise PeError("bad_metadata", "no bundle header this reader knows "
                          f"at offset {self.bundle_offset:#x} (version "
                          f"{major}.{minor}, {count} files)")
        cur.text()                        # bundle id
        if major >= 2:
            cur.unpack("<QQQQQ")          # deps.json, runtimeconfig, flags
        out = []
        room = _room(self.img.data)
        for _ in range(count):
            offset, size = cur.unpack("<QQ")
            packed = cur.unpack("<Q")[0] if major >= 6 else 0
            kind = cur.unpack("<B")[0]
            name = cur.text()
            room -= _ROW + sys.getsizeof(name)
            if room < 0:
                raise PeError("overflow", f"the list of {count} bundled files "
                                          "takes more memory than one call may")
            if offset + (packed or size) > len(self.img.data):
                raise PeError("truncated", f"bundled file {name[:80]!r} ends "
                                           "behind the end of the source")
            out.append({"role": "bundled", "name": name,
                        "type": _BUNDLE_TYPES.get(kind, str(kind)),
                        "file_offset": offset, "size": size,
                        **({"compressed_size": packed} if packed else {})})
        return out


class _Cursor:
    """A bounds-checked reader for the bundle header."""

    def __init__(self, data: bytes, pos: int) -> None:
        self.data, self.pos = data, pos

    def unpack(self, fmt: str) -> tuple:
        size = struct.calcsize(fmt)
        if size > len(self.data) - self.pos:
            raise PeError("truncated", "the bundle header ends behind the end "
                                       "of the source")
        self.pos += size
        return struct.unpack_from(fmt, self.data, self.pos - size)

    def text(self) -> str:
        length = self.unpack("<B")[0]
        if length & 0x80:                 # 7 bits per byte, two at most
            length = (length & 0x7F) | (self.unpack("<B")[0] << 7)
        return clip(self.unpack(f"<{length}s")[0].decode("utf-8", "replace"))


def parse(img: PeImage) -> DotnetImage | None:
    """What .NET knows about *img*, or None when it has nothing to do with
    .NET. Raises :class:`PeError` when the metadata is damaged."""
    kind, cor, bundle = _classify(img)
    if kind == "none":
        return None
    out = DotnetImage(img=img, kind=kind, cor=cor, bundle_offset=bundle)
    if cor:
        out.meta = Metadata(img.data, _offset(img, cor[3], cor[4], "metadata"),
                            cor[4])
    return out


# ---------------------------------------------------------------------------
# Text helpers
# ---------------------------------------------------------------------------

def clip(text: str) -> str:
    """At most MAX_TEXT characters; a cut text ends in an ellipsis."""
    return text if len(text) <= MAX_TEXT else text[:MAX_TEXT - 1] + "\u2026"


def _room(source: bytes) -> int:
    """Bytes that results may take beside *source*."""
    return max(MAX_MEMORY - len(source), MAX_MEMORY // 4)


def _is_clipped(value: Any) -> bool:
    return isinstance(value, str) and len(value) == MAX_TEXT \
        and value[-1] == "\u2026"


def _words(first: str, value: int, names: tuple[tuple[int, str], ...]) -> str:
    return " ".join([first, *(n for bit, n in names if value & bit)])


def _type_kind(name: str, base: str, flags: int) -> str:
    if flags & 0x20:
        return "interface"
    if base == "System.Enum":
        return "enum"
    if base == "System.ValueType" and name != "System.Enum":
        return "struct"
    if base == "System.MulticastDelegate":
        return "delegate"
    return "class"


def _method_code(rva: int, impl: int, flags: int) -> str:
    # native, unmanaged and pinvoke together: so C++/CLI marks machine code
    if rva and flags & 0x2000 and impl & 0x1007 == 5:
        return "native"
    if flags & 0x2000:
        return "pinvoke"
    if impl & 0x1000:
        return "internal_call"
    if impl & 3 == 1:
        return "marked_native" if rva else "none"
    if impl & 3:
        return "optil" if impl & 3 == 2 else "runtime"
    return "il" if rva else "none"


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------

class Metadata:
    """Metadata root, heaps and tables. Rows are numbered from 1, as in
    tokens. Every accessor raises PeError for a reference that is wrong."""

    def __init__(self, data: bytes, start: int, size: int) -> None:
        self.md = data                    # all of the source: a slice would
        self.start, self.size = start, size       # be a second copy of it
        self.notes: list[str] = []
        self.limits: list[str] = []
        self.refill()
        self._outer: array | None = None
        #: Set when a name was given that is not the whole name. Whoever asks
        #: for names clears it first.
        self.doubt = ""
        self._starts: dict[int, array] = {}
        self._slots: array | None = None
        self._read_root()
        self._read_tables()

    # ------------------------------------------------------------- budget --
    def refill(self) -> None:
        """A fresh budget and empty caches. In 5600 real files no listing
        needed more than 27 million units, nor more than 6 per byte."""
        self._budget = min(4_000_000 + 24 * self.size, 64_000_000)
        self._memory = _room(self.md)
        self._strings: dict[int, str] = {}
        self._names: dict[int, str] = {}          # TypeDef row -> full name
        self._refs: dict[int, str] = {}           # TypeRef row -> full name
        # TypeSpec row -> text, and the doubt that belongs to it
        self._specs: dict[int, tuple[str, str]] = {}

    def spend(self, units: int) -> None:
        self._budget -= units
        if self._budget < 0:
            raise _Exhausted("overflow", "the metadata expands to far more "
                             "text than its size allows for; it was made to "
                             "be slow to read")

    def keep(self, size: int, text: str = "") -> None:
        """Charge memory that stays taken until the answer is out."""
        self._memory -= size + sys.getsizeof(text)
        if self._memory < 0:
            raise _Exhausted("overflow", "the answer takes more memory than "
                                         "one call may")

    def _whole(self, table: int) -> int:
        """How many rows of *table* to read before the first answer."""
        rows = self.counts[table]
        if rows > MAX_WHOLE:
            text = (f"only the first {MAX_WHOLE} of {rows} rows of table "
                    f"{table:#04x} ({_WHOLE_TABLES[table]}) were read: a type "
                    "that is not known because of that is left out of the "
                    "names, and `problem` says so")
            if text not in self.limits:
                self.limits.append(text)
        return min(rows, MAX_WHOLE)

    # ---------------------------------------------------- root and streams --
    def _read_root(self) -> None:
        # everything but the streams, with room to spare
        md = self.md[self.start:self.start + min(self.size, 4096)]
        if md[:4] != b"BSJB":
            raise PeError("bad_metadata", "the metadata does not start with "
                                          "its signature BSJB")
        if len(md) < 20:
            raise PeError("truncated", "the metadata root is cut off")
        length = struct.unpack_from("<I", md, 12)[0]
        if length > MAX_VERSION or 20 + length > len(md):
            raise PeError("bad_metadata",
                          f"the runtime version claims {length} bytes")
        self.version = md[16:16 + length].split(b"\0", 1)[0].decode(
            "utf-8", "replace")
        count = struct.unpack_from("<H", md, 18 + length)[0]
        if count > MAX_STREAMS:
            raise PeError("overflow", f"{count} metadata streams")
        #: (name, offset, size) in file order
        self.streams: list[tuple[str, int, int]] = []
        pos = 20 + length
        for _ in range(count):
            end = md.find(b"\0", pos + 8, pos + 8 + MAX_STREAM_NAME)
            if end < 0:
                raise PeError("truncated",
                              "the list of metadata streams is damaged")
            offset, size = struct.unpack_from("<II", md, pos)
            self.streams.append((md[pos + 8:end].decode("ascii", "replace"),
                                 offset, size))
            pos += 8 + ((end - pos - 8) // 4 + 1) * 4
        names = [name for name, _off, _size in self.streams]
        used = {}
        for name, offset, size in self.streams:   # the runtime takes the last
            if name in _USED_STREAMS:
                used[name] = (offset, size)
        if len(names) != len(set(names)):
            self.notes.append("a metadata stream occurs twice; the last one "
                              "was used, as the runtime does")
        if "#~" in used and "#-" in used:
            raise PeError("bad_metadata", "two table streams, #~ and #-")
        last_end, last_name = 0, ""
        for name, (offset, size) in sorted(used.items(), key=lambda s: s[1]):
            if size > self.size or offset > self.size - size:
                raise PeError("truncated",
                              f"stream {name} ends behind the metadata")
            if size and offset < last_end:
                raise PeError("bad_metadata",
                              f"streams {last_name} and {name} overlap")
            if size:
                last_end, last_name = offset + size, name
        self._used = used

    def _heap(self, name: str) -> tuple[int, int]:
        """Start and end of a heap in the source; the same when missing."""
        offset, size = self._used.get(name, (0, 0))
        return self.start + offset, self.start + offset + size

    # -------------------------------------------------------------- tables --
    def _read_tables(self) -> None:
        name = "#~" if "#~" in self._used else "#-"
        if name not in self._used:
            raise PeError("bad_metadata", "there is no table stream #~")
        pos, end = self._heap(name)
        if end - pos < 24:
            raise PeError("truncated", f"stream {name} is too short "
                                       f"({end - pos} bytes)")
        heaps = self.md[pos + 6]
        valid = struct.unpack_from("<Q", self.md, pos + 8)[0]
        pos += 24
        self.counts = [0] * 64
        for table in range(64):
            if not valid >> table & 1:
                continue
            if pos + 4 > end:
                raise PeError("truncated", "the list of row counts is cut off")
            rows = struct.unpack_from("<I", self.md, pos)[0]
            if rows > MAX_ROWS:
                raise PeError("overflow",
                              f"table {table:#04x} claims {rows} rows")
            self.counts[table] = rows
            pos += 4
        if valid >> _TABLES:
            self.notes.append("the metadata has tables this reader does not "
                              "know; they were skipped")
        if heaps & 0x40:
            pos += 4                      # one extra value, not used
        wide = {"S": heaps & 1, "G": heaps & 2, "B": heaps & 4}
        self._layout: list[tuple[int, struct.Struct]] = []
        for table in range(_TABLES):
            fmt = struct.Struct("<" + "".join(
                self._column(table, c, wide) for c in _COLUMNS[table]))
            size = self.counts[table] * fmt.size
            if size > end - pos:
                raise PeError("truncated", f"table {table:#04x} claims "
                              f"{self.counts[table]} rows, more than fit")
            self._layout.append((pos, fmt))
            pos += size

    def _column(self, table: int, column: Any, wide: dict[str, int]) -> str:
        if column in ("1", "2", "4"):
            return {"1": "B", "2": "H", "4": "I"}[column]
        if column in wide:
            return "I" if wide[column] else "H"
        if isinstance(column, int):
            pointers = _LISTS.get((table, column), -1)
            if pointers >= 0 and self.counts[pointers]:
                column = pointers
            return "I" if self.counts[column] > 0xFFFF else "H"
        bits, tables = _CODED[column]
        most = max(self.counts[t] for t in tables if t >= 0)
        return "I" if most > 0xFFFF >> bits else "H"

    def row(self, table: int, rid: int) -> tuple:
        if not 0 < rid <= self.counts[table]:
            raise PeError("bad_metadata", f"table {table:#04x} has no row "
                          f"{rid} (it has {self.counts[table]})")
        pos, fmt = self._layout[table]
        return fmt.unpack_from(self.md, pos + (rid - 1) * fmt.size)

    def rows(self, table: int, limit: int = MAX_ROWS) -> Iterator[tuple]:
        pos, fmt = self._layout[table]
        count = min(self.counts[table], limit)
        return fmt.iter_unpack(memoryview(self.md)[pos:pos + count * fmt.size])

    def decode(self, coded: str, value: int) -> tuple[int, int]:
        """A coded index -> (table, row)."""
        bits, tables = _CODED[coded]
        tag = value & ((1 << bits) - 1)
        if tag >= len(tables) or tables[tag] < 0:
            raise PeError("bad_metadata", f"{coded} index with tag {tag}")
        return tables[tag], value >> bits

    def collect(self, table: int,
                build: Callable[[int, tuple], dict[str, Any]]) -> Listing:
        """One dict per row of *table*. A row *build* cannot resolve, or not
        completely, stays in the list and says why. The list ends early when
        the budget is used up."""
        out = Listing([], self.counts[table])
        for rid, r in enumerate(self.rows(table, MAX_LISTED), 1):
            row: dict[str, Any] = {"token": f"0x{table:02x}{rid:06x}"}
            self.doubt = ""
            try:
                self.spend(_NODE)
                self.keep(_ROW)
                try:
                    row.update(build(rid, r))
                    if self.doubt:
                        row["problem"] = self.doubt
                    if any(map(_is_clipped, row.values())):
                        row["truncated"] = True
                except _Exhausted:
                    raise
                except PeError as exc:
                    row["problem"] = str(exc)
                if "problem" in row:
                    self.keep(0, row["problem"])
                    out.bad_rows += 1
            except _Exhausted:
                break
            out.rows.append(row)
        return out

    # --------------------------------------------------------------- heaps --
    def string(self, index: int) -> str:
        """An entry of #Strings (index 0 is the empty string)."""
        text = self._strings.get(index)
        if text is None:
            start, end = self._heap("#Strings")
            pos = start + index
            if index and pos >= end:
                raise PeError("bad_metadata",
                              f"name index {index:#x} is outside #Strings")
            # UTF-8 has at most 4 bytes for a character
            stop = min(end, pos + MAX_TEXT * 4 + 1)
            nul = self.md.find(b"\0", pos, stop) if index else pos
            if nul < 0 and stop == end:
                raise PeError("truncated",
                              f"the name at {index:#x} has no end")
            text = clip(self.md[pos:nul if nul >= 0 else stop].decode(
                "utf-8", "replace"))
            self.spend(len(text) + 1)
            self.keep(_CACHED, text)
            self._strings[index] = text
        return text

    def guid(self, index: int) -> str:
        """An entry of #GUID, numbered from 1; "" for 0."""
        if not index:
            return ""
        start, end = self._heap("#GUID")
        pos = start + (index - 1) * 16
        if pos + 16 > end:
            raise PeError("bad_metadata", f"GUID {index} is outside #GUID")
        a, b, c = struct.unpack_from("<IHH", self.md, pos)
        tail = self.md[pos + 8:pos + 16].hex()
        return f"{a:08x}-{b:04x}-{c:04x}-{tail[:4]}-{tail[4:]}"

    def _packed(self, pos: int, end: int) -> tuple[int, int]:
        """A compressed unsigned integer -> (value, next position)."""
        first = self.md[pos] if pos < end else 0xFF
        size = 1 if first < 0x80 else 2 if first < 0xC0 else 4
        if first >= 0xE0 or size > end - pos:
            raise PeError("bad_metadata", "damaged compressed integer")
        value = int.from_bytes(self.md[pos:pos + size], "big")
        return value & (0x7F, 0x3FFF, 0, 0x1FFFFFFF)[size - 1], pos + size

    def _blob(self, index: int) -> tuple[int, int]:
        """Start and end of an entry of #Blob in the source."""
        start, end = self._heap("#Blob")
        if not index:
            return start, start
        if start + index >= end:
            raise PeError("bad_metadata",
                          f"blob index {index:#x} is outside #Blob")
        size, pos = self._packed(start + index, end)
        if size > end - pos:
            raise PeError("truncated", f"the blob at {index:#x} does not fit "
                                       "into #Blob")
        return pos, pos + size

    def key_token(self, index: int, *, full: bool) -> str:
        """A public key token; *full* = the blob is the whole key."""
        pos, end = self._blob(index)
        if end - pos > MAX_KEY:
            raise PeError("overflow", f"a public key of {end - pos} bytes")
        key = self.md[pos:end]
        self.spend(len(key))
        if full and key:
            key = hashlib.sha1(key).digest()[-8:][::-1]
        return key.hex()

    def user_strings(self) -> Listing:
        """#US: the string literals in the code. Only reading an entry tells
        where the next one is, so counting them is work too: when the budget
        is used up, the rows so far stay and the count is a lower limit."""
        start, end = self._heap("#US")
        out = Listing([], 0)
        pos = start + 1                   # entry 0 is empty
        while pos < end:
            at = pos - start
            try:
                self.spend(_NODE)
                size, pos = self._packed(pos, end)
                if size > end - pos:
                    raise PeError("truncated", f"{size} bytes do not fit "
                                               "into #US")
                if size:                  # else padding at the end
                    if len(out.rows) < MAX_LISTED:
                        out.rows.append(self._user_string(at, pos, size))
                    out.total += 1
            except _Exhausted:
                out.counted = False
                break
            except PeError as exc:        # where the next one starts is lost
                out.rows.append({
                    "token": f"0x70{at:06x}",
                    "problem": f"{exc}; the rest of the heap was not read"})
                out.total += 1
                out.bad_rows = 1
                break
            pos += size
        return out

    def _user_string(self, at: int, pos: int, size: int) -> dict[str, Any]:
        # UTF-16, then one byte that says whether it needs care
        text = self.md[pos:pos + min(size & ~1, MAX_TEXT * 2 + 2)].decode(
            "utf-16-le", "replace")
        self.spend(len(text))
        self.keep(_ROW // 2, text)
        row = {"token": f"0x70{at:06x}", "value": clip(text),
               "length": size // 2}
        if _is_clipped(row["value"]):
            row["truncated"] = True
        return row

    # --------------------------------------------------------------- types --
    def nesting(self) -> array:
        """For each of the first MAX_WHOLE types the row of the type that
        encloses it, 0 for none. A link that cannot be true is left out. The
        type that lost it, and every type inside it, has an entry in _fault,
        and in _origin the row it began with."""
        if self._outer is not None:
            return self._outer
        types = self.counts[T_TYPEDEF]
        known = self._whole(T_TYPEDEF)
        links = self._whole(T_NESTED)
        self._unread = known < types or links < self.counts[T_NESTED]
        # arrays: as dicts they would take ten times the memory
        outer = self._outer = array("I", bytes(4 * (known + 1)))
        origin = self._origin = array("I", bytes(4 * (known + 1)))
        fault = self._fault = bytearray(known + 1)
        nobody = 0
        for inner, enclosing in self.rows(T_NESTED, links):
            if not 0 < inner <= types:
                nobody += 1
            elif inner > known:
                pass                      # _why_incomplete finds it
            elif not 0 < enclosing <= types:
                fault[inner], origin[inner] = _MISSING, inner
            elif outer[inner] and outer[inner] != enclosing:
                fault[inner], origin[inner] = _TWO, inner
            else:
                outer[inner] = enclosing
        if nobody:
            self.notes.append(f"{nobody} NestedClass row(s) are for types "
                              "that do not exist")
        for rid in range(1, known + 1):
            if fault[rid]:
                outer[rid] = 0
        # How deep a type is nested. Each is walked once.
        todo, on_path = 0xFF, 0xFE
        depth = bytearray([todo]) * (known + 1)
        for rid in range(1, known + 1):
            path = array("I")
            at = rid
            while at <= known and outer[at] and depth[at] == todo:
                depth[at] = on_path
                path.append(at)
                at = outer[at]
            if at <= known and depth[at] == on_path:
                first = at                # the way back to it is the circle
                while outer[at]:
                    fault[at], origin[at] = _ITSELF, first
                    after = outer[at]
                    outer[at] = 0
                    at = after
            for at in reversed(path):
                around, level = outer[at], 0
                if around:
                    level = 1
                    if around <= known and depth[around] < on_path:
                        level += depth[around]
                    if level >= MAX_NESTING:
                        fault[at], origin[at] = _DEEP, at
                        outer[at] = level = 0
                    else:
                        fault[at], origin[at] = self._why_incomplete(around)
                depth[at] = level
        return outer

    def _why_incomplete(self, rid: int) -> tuple[int, int]:
        """What is wrong with the types around a type, and the row where it
        begins; (0, 0) when its whole name is known."""
        assert self._outer is not None
        known = len(self._outer) - 1
        if rid <= known and (self._fault[rid] or self._outer[rid]):
            return self._fault[rid], self._origin[rid]
        # Without a link, but its flags say that it is nested: in a table
        # that was not read to its end, the link may be in the rest.
        if self._unread and self.row(T_TYPEDEF, rid)[0] & 7 > 1:
            return _UNREAD, rid
        return 0, 0

    def type_name(self, rid: int) -> str:
        """``Namespace.Outer+Inner`` of a TypeDef row. For a type whose
        enclosing types are not known it begins where they are missing, and
        ``doubt`` says so."""
        outer = self.nesting()
        name = self._full_name(rid, self._names, lambda r: (
            self.row(T_TYPEDEF, r)[1:3],
            outer[r] or None if r < len(outer) else None))
        why, at = self._why_incomplete(rid)
        if why and not self.doubt:
            self.doubt = (f"type 0x02{at:06x} is {_FAULTS[why]}: names leave "
                          "out what encloses it")
        return name

    def _ref_name(self, rid: int) -> str:
        """The same for a TypeRef row."""
        def step(r: int) -> tuple[tuple, int | None]:
            scope, name, space = self.row(T_TYPEREF, r)
            table, outer = self.decode("ResolutionScope", scope)
            return (name, space), outer if table == T_TYPEREF else None
        return self._full_name(rid, self._refs, step)

    def _full_name(self, rid: int, cache: dict[int, str],
                   step: Callable[[int], tuple[tuple, int | None]]) -> str:
        done = cache.get(rid)
        if done is not None:
            return done
        chain: list[tuple[int, str]] = []
        at: int | None = rid
        prefix = ""
        while at is not None:
            if at in cache:
                prefix = cache[at] + "+"
                break
            if len(chain) >= MAX_NESTING:
                raise PeError("bad_metadata", f"type names nested more than "
                                              f"{MAX_NESTING} deep")
            self.spend(_STEP)
            (name, space), outer = step(at)
            text = self.string(name)
            if space:
                text = f"{self.string(space)}.{text}"
            chain.append((at, text))
            at = outer
        for r, text in reversed(chain):
            prefix = clip(prefix + text)
            self.spend(len(prefix))
            self.keep(_CACHED, prefix)
            cache[r] = prefix
            prefix += "+"
        return cache[rid]

    def type_token_name(self, coded: str, value: int, depth: int = 0) -> str:
        """The name behind a TypeDefOrRef index; "" for none."""
        table, rid = self.decode(coded, value)
        if not rid:
            return ""
        if table == T_TYPEDEF:
            return self.type_name(rid)
        if table == T_TYPEREF:
            return self._ref_name(rid)
        known = self._specs.get(rid)
        if known is None:
            before, self.doubt = self.doubt, ""
            pos, end = self._blob(self.row(T_TYPESPEC, rid)[0])
            known = self._type(pos, end, depth + 1)[0], self.doubt
            self.keep(2 * _CACHED + sys.getsizeof(known[1]), known[0])
            self._specs[rid] = known
            self.doubt = before
        self.doubt = self.doubt or known[1]
        return known[0]

    def starts(self, table: int) -> array:
        """First row of *table* (Method or Field) for each of the first
        MAX_WHOLE types, and one more entry: where the last of them ends.
        Type n owns ``[starts[n - 1], starts[n])``."""
        out = self._starts.get(table)
        if out is None:
            column = 4 if table == T_FIELD else 5
            pointers = T_FIELDPTR if table == T_FIELD else T_METHODPTR
            end = (self.counts[pointers] or self.counts[table]) + 1
            known = self._whole(T_TYPEDEF)
            out, low = array("I"), 1
            for r in self.rows(T_TYPEDEF, known + 1):
                first = r[column]
                # 0 and "one behind the last" are both written for "none"
                if first > end or 0 < first < low:
                    raise PeError("bad_metadata", f"type {len(out) + 1} "
                                  "claims rows that belong to other types")
                low = first or low
                out.append(low)
            if len(out) == known:
                out.append(end)
            self._starts[table] = out
        return out

    def owner_name(self, rid: int) -> str:
        """The name of the type a method belongs to; "" and ``doubt`` when
        the tables were not read that far."""
        starts = self.starts(T_METHOD)
        types = len(starts) - 1
        unread = types < self.counts[T_TYPEDEF] and rid >= starts[types]
        if self.counts[T_METHODPTR]:
            slots = self._method_slots()
            slot = slots[rid] if rid < len(slots) else 0
            unread = rid >= len(slots) \
                or not slot and self.counts[T_METHODPTR] > MAX_WHOLE \
                or types < self.counts[T_TYPEDEF] and slot >= starts[types]
            rid = slot
        if unread:
            self.doubt = self.doubt or (
                "the type of the method is not known, as only "
                f"{MAX_WHOLE} rows were read")
            return ""
        owner = bisect_right(starts, rid, 0, types)
        if not owner or not rid:
            raise PeError("bad_metadata", "the method belongs to no type")
        return self.type_name(owner)

    def _method_slots(self) -> array:
        """Method row -> row of the MethodPtr table (in a ``#-`` stream), for
        the first MAX_WHOLE of both; 0 = in none."""
        if self._slots is None:
            known = self._whole(T_METHOD)
            slots = self._slots = array("I", bytes(4 * (known + 1)))
            for i, (rid,) in enumerate(
                    self.rows(T_METHODPTR, self._whole(T_METHODPTR)), 1):
                if rid <= known:
                    slots[rid] = i
            slots[0] = 0
        return self._slots

    # ---------------------------------------------------------- signatures --
    def method_signature(self, name: str, index: int) -> str:
        pos, end = self._blob(index)
        text = self._method(name, pos, end, 0)[0]
        self.keep(0, text)
        return text

    def _method(self, name: str, pos: int, end: int,
                depth: int) -> tuple[str, int]:
        if pos >= end:
            raise PeError("truncated", "empty method signature")
        convention, pos = self.md[pos], pos + 1
        if convention & 0x10:
            generic, pos = self._packed(pos, end)
            name += f"``{generic}"
        count, pos = self._packed(pos, end)
        returns, pos = self._type(pos, end, depth + 1)
        out: list[str] = []
        length = len(name) + len(returns)
        for _ in range(count):            # each takes a byte or raises
            if pos < end and self.md[pos] == 0x41:
                out.append("...")         # the variable part starts here
                pos += 1
            text, pos = self._type(pos, end, depth + 1)
            self.spend(len(text))
            if length <= MAX_TEXT:        # nothing after it would be shown
                out.append(text)
                length += len(text) + 2
            elif not depth:
                break                     # nor is its end of interest
        if convention & 0x0F == 5:
            out.append("...")
        return clip(f"{returns} {name}({', '.join(out)})"), pos

    def _type(self, pos: int, end: int, depth: int) -> tuple[str, int]:
        """One type of a signature -> (text, next position)."""
        self.spend(_NODE)
        if depth > MAX_SIG_DEPTH:
            raise PeError("bad_metadata", f"a signature nested more than "
                                          f"{MAX_SIG_DEPTH} deep")
        if pos >= end:
            raise PeError("truncated", "a signature is cut off")
        kind, pos = self.md[pos], pos + 1
        plain = _ELEMENTS.get(kind)
        if plain is not None:
            return plain, pos
        if kind in (0x11, 0x12):                      # value type, class
            value, pos = self._packed(pos, end)
            return self.type_token_name("TypeDefOrRef", value, depth), pos
        if kind in (0x0F, 0x10, 0x1D):                # pointer, by ref, array
            text, pos = self._type(pos, end, depth + 1)
            return clip(text + {0x0F: "*", 0x10: "&", 0x1D: "[]"}[kind]), pos
        if kind in (0x13, 0x1E):                      # !0 = T of the type,
            value, pos = self._packed(pos, end)       # !!0 = T of the method
            return f"{'!' if kind == 0x13 else '!!'}{value}", pos
        if kind == 0x15:                              # generic instance
            text, pos = self._type(pos, end, depth + 1)
            count, pos = self._packed(pos, end)
            args: list[str] = []
            length = 0
            for _ in range(count):
                arg, pos = self._type(pos, end, depth + 1)
                self.spend(len(arg))
                if length <= MAX_TEXT:    # the rest would not be shown
                    args.append(arg)
                    length += len(arg)
            return clip(f"{text}<{', '.join(args)}>"), pos
        if kind == 0x14:                              # array with a shape
            text, pos = self._type(pos, end, depth + 1)
            rank, pos = self._packed(pos, end)
            if not 0 < rank <= 32:
                raise PeError("bad_metadata", f"an array of rank {rank}")
            for _ in range(2):                        # sizes, lower bounds
                count, pos = self._packed(pos, end)
                if count > rank:
                    raise PeError("bad_metadata", "damaged array shape")
                for _ in range(count):
                    pos = self._packed(pos, end)[1]
            return clip(f"{text}[{',' * (rank - 1) or '*'}]"), pos
        if kind == 0x1B:                              # function pointer
            return self._method("method", pos, end, depth + 1)
        if kind in (0x1F, 0x20):                      # modifiers
            value, pos = self._packed(pos, end)
            modifier = self.type_token_name("TypeDefOrRef", value, depth)
            text, pos = self._type(pos, end, depth + 1)
            word = "modreq" if kind == 0x1F else "modopt"
            return clip(f"{text} {word}({modifier})"), pos
        if kind == 0x45:                              # pinned
            return self._type(pos, end, depth + 1)
        raise PeError("bad_metadata", f"unknown signature element {kind:#04x}")

    # ---------------------------------------------------------- attributes --
    def target_framework(self) -> str | None:
        """The assembly's TargetFrameworkAttribute, None when it has none."""
        parent = 1 << 5 | _CODED["HasCustomAttribute"][1].index(T_ASSEMBLY)
        for owner, constructor, value in self.rows(T_CUSTOMATTRIBUTE):
            if owner != parent:
                continue
            self.spend(4 * _STEP)         # an assembly has a few dozen
            if self._attribute_name(constructor) == \
                    "System.Runtime.Versioning.TargetFrameworkAttribute":
                pos, end = self._blob(value)
                if self.md[pos:min(end, pos + 2)] != b"\x01\x00":
                    raise PeError("bad_metadata", "damaged attribute value")
                size, pos = self._packed(pos + 2, end)
                if size > end - pos:
                    raise PeError("truncated", "damaged attribute value")
                return clip(self.md[pos:pos + min(size, MAX_TEXT * 4)].decode(
                    "utf-8", "replace"))
        return None

    def _attribute_name(self, constructor: int) -> str:
        table, rid = self.decode("CustomAttributeType", constructor)
        if table == T_METHOD:
            return self.owner_name(rid)
        table, rid = self.decode("MemberRefParent",
                                 self.row(T_MEMBERREF, rid)[0])
        if table == T_TYPEDEF:
            return self.type_name(rid)
        return self._ref_name(rid) if table == T_TYPEREF else ""


class _Exhausted(PeError):
    """The budget is used up: ends a listing, not just one row."""
