"""PDB-backed kernel symbol resolution (phase 2).

Public symbol streams of the shipped ntoskrnl/ci PDBs contain the
unexported globals the lab tooling needs (PiDDBCacheTable,
MmUnloadedDrivers, MmLastUnloadedDriver, ...). Resolution path:

  read_pdb_info(binary)   -> RSDS GUID/age from the PE debug directory
  ensure_pdb(...)         -> cache-first download from the symbol server
  resolve_rvas(...)       -> dbghelp SymLoadModuleExW + SymFromNameW -> RVA

No third-party PDB parser: ctypes + system dbghelp.dll. PDBs give symbol
ADDRESSES only — struct field layouts stay in recipes (_patterns.yaml).
"""

from __future__ import annotations

import ctypes
import fnmatch
import os
import re
import threading
import urllib.request
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any

DEFAULT_SERVERS = ["https://msdl.microsoft.com/download/symbols"]

_USER_AGENT = "pry-lab-symbol-fetch/1.0"
_DOWNLOAD_TIMEOUT_S = 180


class SymbolError(RuntimeError):
    pass


# ------------------------------------------------------- PE debug directory ----

def _u16(b: bytes, o: int) -> int:
    return int.from_bytes(b[o : o + 2], "little")


def _u32(b: bytes, o: int) -> int:
    return int.from_bytes(b[o : o + 4], "little")


_PDB_NAME_BAD = re.compile(r"[^A-Za-z0-9._+\-]")
_PDB_GUID_RE = re.compile(r"[0-9A-F]{32}")
_DOS_DEVICES = frozenset(
    ["CON", "PRN", "AUX", "NUL"]
    + [f"COM{i}" for i in range(1, 10)] + [f"LPT{i}" for i in range(1, 10)])


def safe_pdb_name(name: str) -> str:
    """The RSDS PDB name is TARGET-controlled bytes (a build path such as
    ``D:\\agent\\_work\\x.pdb``, or a crafted ``..\\..\\evil``). symsrv only
    ever uses the file name, so keep the last path component, whitelist
    its characters and strip NTFS-invalid trailing dots/spaces — the
    result is always one valid component inside the cache."""
    base = PureWindowsPath(str(name or "")).name
    base = _PDB_NAME_BAD.sub("_", base).strip(" .")[:200]
    if not base:
        raise SymbolError(f"unusable pdb name {name!r}")
    if base.split(".", 1)[0].upper() in _DOS_DEVICES:
        base = "_" + base
    return base


@dataclass
class PdbInfo:
    name: str
    guid: str  # 32-hex symsrv-formatted GUID
    age: int

    def __post_init__(self) -> None:
        self.name = safe_pdb_name(self.name)
        guid = str(self.guid or "").strip().upper()
        if not _PDB_GUID_RE.fullmatch(guid):
            raise SymbolError(f"pdb guid must be 32 hex chars, got {self.guid!r}")
        self.guid = guid
        self.age = int(self.age)
        if self.age < 0:
            raise SymbolError(f"pdb age must be >= 0, got {self.age}")

    @property
    def store_rel(self) -> str:
        return f"{self.name}/{self.guid}{self.age}/{self.name}"


def format_guid(raw: bytes) -> str:
    """16 GUID bytes as stored in RSDS -> symsrv directory token."""
    if len(raw) != 16:
        raise SymbolError("GUID must be 16 bytes")
    d1 = int.from_bytes(raw[0:4], "little")
    d2 = int.from_bytes(raw[4:6], "little")
    d3 = int.from_bytes(raw[6:8], "little")
    return f"{d1:08X}{d2:04X}{d3:04X}{raw[8:16].hex().upper()}"


def _rva_to_offset(rva: int, sections: list[tuple[int, int, int]]) -> int | None:
    """(va, vsize, raw_ptr) table -> file offset."""
    for va, vsize, raw in sections:
        span = max(vsize, 0x1000)
        if va <= rva < va + span:
            return raw + (rva - va)
    return None


def _debug_dir_offsets(data: bytes, dbg_rva: int,
                       sections: list[tuple[int, int, int]]) -> list[int]:
    """File offsets where the debug directory may live.

    On-disk images map the directory RVA through the section table
    (PointerToRawData form). VA-layout dump_module outputs keep the file
    layout identical to the memory layout, so the bare RVA is itself the
    file offset — try both."""
    outs: list[int] = []
    mapped = _rva_to_offset(dbg_rva, sections)
    if mapped is not None and mapped + 28 <= len(data):
        outs.append(mapped)
    if dbg_rva + 28 <= len(data) and dbg_rva not in outs:
        outs.append(dbg_rva)
    return outs


def _cv_blobs(data: bytes, rva: int, ptr: int, size: int,
              sections: list[tuple[int, int, int]]) -> list[bytes]:
    """CodeView blob candidates, most-likely first.

    File form: the blob lives at PointerToRawData. VA-layout dumps (the
    agent's dump_module output zeroes PointerToRawData and keeps
    AddressOfRawData authoritative so dbghelp/IDA can parse the dump):
    the blob lives at the bare RVA."""
    outs: list[bytes] = []
    for off in (ptr, rva):
        if not off:
            continue
        blob = data[off : off + size]
        if len(blob) >= 24 and blob not in outs:
            outs.append(blob)
    mapped = _rva_to_offset(rva, sections) if rva else None
    if mapped:
        blob = data[mapped : mapped + size]
        if len(blob) >= 24 and blob not in outs:
            outs.append(blob)
    return outs


def read_pdb_info(path: str | Path) -> PdbInfo:
    """Extracts pdb name/GUID/age from the CodeView debug directory."""
    data = Path(path).read_bytes()
    if data[:2] != b"MZ":
        raise SymbolError(f"not a PE image: {path}")
    e_lfanew = _u32(data, 0x3C)
    if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        raise SymbolError(f"bad PE signature: {path}")
    num_sections = _u16(data, e_lfanew + 6)
    opt_size = _u16(data, e_lfanew + 20)
    opt = e_lfanew + 24
    magic = _u16(data, opt)
    if magic not in (0x10B, 0x20B):
        raise SymbolError(f"unknown optional header magic {magic:#x}")
    dd = opt + (112 if magic == 0x20B else 96)
    dbg_rva = _u32(data, dd + 6 * 8)
    dbg_size = _u32(data, dd + 6 * 8 + 4)
    if not dbg_rva or not dbg_size:
        raise SymbolError(f"no debug directory in {path}")

    sections = []
    sec = opt + opt_size
    for i in range(num_sections):
        s = sec + i * 40
        sections.append((_u32(data, s + 12), _u32(data, s + 8), _u32(data, s + 20)))

    dir_offs = _debug_dir_offsets(data, dbg_rva, sections)
    if not dir_offs:
        raise SymbolError("debug directory RVA not mapped by any section")

    for doff in dir_offs:
        for i in range(dbg_size // 28):
            entry = doff + i * 28
            if _u32(data, entry + 12) != 2:  # IMAGE_DEBUG_TYPE_CODEVIEW
                continue
            size = _u32(data, entry + 16)
            rva = _u32(data, entry + 20)  # AddressOfRawData
            ptr = _u32(data, entry + 24)  # PointerToRawData
            for blob in _cv_blobs(data, rva, ptr, size, sections):
                if blob[:4] != b"RSDS":
                    continue
                name = blob[24:].split(b"\0", 1)[0].decode("utf-8", "replace")
                return PdbInfo(name=name, guid=format_guid(blob[4:20]),
                               age=_u32(blob, 20))
    raise SymbolError(f"no RSDS CodeView entry in {path}")


def _size_of_image(binary_path: str | Path) -> int:
    """PE optional-header ``SizeOfImage`` (same offset for PE32/PE32+).

    Used to give the PDB the image's size when it is loaded as a module
    (see :meth:`DbgHelp._load_pdb`). Reuses the header walk of
    :func:`read_pdb_info`."""
    data = Path(binary_path).read_bytes()
    if data[:2] != b"MZ":
        raise SymbolError(f"not a PE image: {binary_path}")
    e_lfanew = _u32(data, 0x3C)
    if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        raise SymbolError(f"bad PE signature: {binary_path}")
    opt = e_lfanew + 24
    magic = _u16(data, opt)
    if magic not in (0x10B, 0x20B):
        raise SymbolError(f"unknown optional header magic {magic:#x}")
    size = _u32(data, opt + 56)  # SizeOfImage
    if not size:
        raise SymbolError(
            f"PE optional header SizeOfImage is 0: {binary_path}")
    return size


def _image_base(binary_path: str | Path) -> int:
    """PE optional-header ``ImageBase`` (8 bytes on PE32+, 4 on PE32).

    The PDB is loaded AS a module at this base — the image's own base —
    so every returned RVA is 0-relative and matches the PE layout (fix
    plan §1; see :meth:`DbgHelp._load_pdb`). 0 is legal (a fully
    relocatable image) and the loader then falls back to a fixed
    deterministic base. Reuses the header walk of :func:`read_pdb_info`."""
    data = Path(binary_path).read_bytes()
    if data[:2] != b"MZ":
        raise SymbolError(f"not a PE image: {binary_path}")
    e_lfanew = _u32(data, 0x3C)
    if data[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        raise SymbolError(f"bad PE signature: {binary_path}")
    opt = e_lfanew + 24
    magic = _u16(data, opt)
    if magic == 0x20B:  # PE32+
        return int.from_bytes(data[opt + 24 : opt + 32], "little")
    if magic == 0x10B:  # PE32
        return _u32(data, opt + 28)
    raise SymbolError(f"unknown optional header magic {magic:#x}")


# ------------------------------------------------------------ cache + fetch ----

def ensure_pdb(binary_path: str | Path, cache_dir: str | Path = "",
               allow_download: bool = True,
               servers: list[str] | None = None,
               pdb_info: PdbInfo | None = None) -> Path:
    """Returns the cached PDB matching the binary, downloading if allowed.

    ``pdb_info=`` overrides the image's own debug directory (escape hatch
    for images whose CodeView entry is stripped or unparseable — take
    name/GUID/age from ``bin_manage info``'s pdb_path in that case)."""
    info = pdb_info or read_pdb_info(binary_path)
    base = Path(cache_dir) if cache_dir else Path.cwd() / "symbols"
    final = base / info.store_rel
    # Defence in depth: store_rel is built from sanitized parts, but the
    # cache path must still resolve inside the cache root.
    try:
        base_r = base.resolve()
        if base_r not in final.resolve().parents:
            raise SymbolError(f"pdb cache path escapes the cache: {final}")
    except OSError as exc:
        raise SymbolError(f"pdb cache path unusable: {exc}") from exc
    stale = ""
    if final.is_file():
        why = pdb_file_problem(final)
        if not why:
            return final
        # A truncated/garbage cached file used to be trusted forever.
        stale = why
        if not allow_download:
            raise SymbolError(
                f"cached pdb {info.store_rel} is unusable ({why}) and "
                "download is disabled")
    if not allow_download:
        raise SymbolError(
            f"pdb not cached and download disabled: {info.store_rel}")
    final.parent.mkdir(parents=True, exist_ok=True)
    last_err: Exception | None = None
    for server in servers or DEFAULT_SERVERS:
        url = f"{server.rstrip('/')}/{info.store_rel.replace(chr(92), '/')}"
        tmp = final.with_name(f".{final.name}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
            with urllib.request.urlopen(req, timeout=_DOWNLOAD_TIMEOUT_S) as resp:
                blob = resp.read()
                declared = resp.headers.get("Content-Length")
            if declared and declared.isdigit() and int(declared) != len(blob):
                raise SymbolError(f"short read ({len(blob)}/{declared} bytes)")
            why = pdb_blob_problem(blob)
            if why:
                raise SymbolError(f"server returned a non-PDB body ({why})")
            # tmp + atomic replace: a crash mid-write can no longer leave
            # a truncated PDB at the final cache path.
            tmp.write_bytes(blob)
            os.replace(tmp, final)
            return final
        except Exception as exc:  # try the next server
            last_err = exc
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass
    raise SymbolError(f"pdb download failed for {info.store_rel}: {last_err}"
                      + (f" (cached copy rejected: {stale})" if stale else ""))


_MSF7_MAGIC = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00"
_MSF2_MAGIC = b"Microsoft C/C++ program database 2.00\r\n\x1aJG\x00"


def pdb_blob_problem(head: bytes, total_size: int | None = None) -> str:
    """'' when ``head`` (at least the first 56 bytes) starts a plausible
    PDB of ``total_size`` bytes, else a short reason. MSF 7.0 carries
    BlockSize/NumBlocks in its superblock, so a truncated file is caught
    by size; the legacy 2.0 format only gets the signature check."""
    size = len(head) if total_size is None else total_size
    if size <= 0:
        return "empty file"
    if head.startswith(_MSF7_MAGIC):
        if len(head) < 56:
            return "truncated superblock"
        block_size = int.from_bytes(head[32:36], "little")
        num_blocks = int.from_bytes(head[40:44], "little")
        if block_size not in (512, 1024, 2048, 4096, 8192, 16384, 32768):
            return f"bad MSF block size {block_size}"
        if size < block_size * num_blocks:
            return (f"truncated ({size} of {block_size * num_blocks} "
                    "bytes)")
        return ""
    if head.startswith(_MSF2_MAGIC):
        return ""
    return "no PDB signature"


def pdb_file_problem(path: Path) -> str:
    """:func:`pdb_blob_problem` for a file on disk (reads the header)."""
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            head = fh.read(64)
    except OSError as exc:
        return f"unreadable ({exc})"
    return pdb_blob_problem(head, size)


# ---------------------------------------------------------------- dbghelp ----

_MAX_SYM_NAME = 256
_SYM_INFO_SIZEOF = 88  # x64 sizeof(SYMBOL_INFOW) up to (not incl.) Name[]

# IMAGEHLP_SYMBOL_TYPE_INFO ordinals (dbghelp.h) used by the type walk.
_TI_GET_SYMTAG = 0
_TI_GET_SYMNAME = 1
_TI_GET_LENGTH = 2
_TI_GET_TYPE = 3
_TI_GET_TYPEID = 4
_TI_GET_BASETYPE = 5
_TI_GET_ARRAYINDEXTYPEID = 6
_TI_FINDCHILDREN = 7
_TI_GET_DATAKIND = 8
_TI_GET_OFFSET = 10
_TI_GET_VALUE = 11
_TI_GET_COUNT = 12
_TI_GET_CHILDRENCOUNT = 13
_TI_GET_BITPOSITION = 14

# SymTag* (cvconst.h) — only the tags the walker names.
_SYMTAG_NAMES = {
    0: "null", 1: "exe", 5: "function", 6: "block", 7: "data",
    10: "public_symbol", 11: "udt", 12: "enum", 13: "function_type",
    14: "pointer", 15: "array", 16: "base_type", 17: "typedef",
    18: "base_class", 20: "function_arg",
}

# BasicType (cvconst.h bt*).
_BT_NAMES = {
    0: "none", 1: "void", 2: "char", 3: "wchar", 6: "int", 7: "uint",
    8: "float", 9: "bcd", 10: "bool", 13: "long", 14: "ulong",
    25: "currency", 26: "date", 27: "variant", 28: "complex",
    29: "bit", 30: "bstr", 31: "hresult", 32: "char16", 33: "char8",
}

# DataKind (cvconst.h) — children of a UDT that are real members.
_DATAKIND_MEMBER = 7
_DATAKIND_STATIC_MEMBER = 8


class _VARIANT_I64(ctypes.Structure):
    """VARIANT truncated to the integer arm — vt (u16) + pad + llVal."""
    _fields_ = [
        ("vt", ctypes.c_uint16),
        ("_pad", ctypes.c_byte * 6),
        ("val", ctypes.c_int64),
    ]


class _SYMBOL_INFOW(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", ctypes.c_uint32),
        ("TypeIndex", ctypes.c_uint32),
        ("Reserved", ctypes.c_uint64 * 2),
        ("Index", ctypes.c_uint32),
        ("Size", ctypes.c_uint32),
        ("ModBase", ctypes.c_uint64),
        ("Flags", ctypes.c_uint32),
        ("Value", ctypes.c_uint64),
        ("Address", ctypes.c_uint64),
        ("Register", ctypes.c_uint32),
        ("Scope", ctypes.c_uint32),
        ("Tag", ctypes.c_uint32),
        ("NameLen", ctypes.c_uint32),
        ("MaxNameLen", ctypes.c_uint32),
        ("Name", ctypes.c_wchar * _MAX_SYM_NAME),
    ]


_ENUM_CB = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(
    ctypes.c_int, ctypes.POINTER(_SYMBOL_INFOW), ctypes.c_uint32,
    ctypes.c_void_p)


def _dedupe_symbols(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the typed (function/data) record when a public duplicates it."""
    unique: dict[tuple[int, str], dict[str, Any]] = {}
    for row in rows:
        key = (row["rva"], row["name"])
        previous = unique.get(key)
        if previous is None or (previous["tag"] == "public_symbol"
                                and row["tag"] != "public_symbol"):
            unique[key] = row
    return sorted(unique.values(), key=lambda row: (row["rva"], row["name"]))


def search_symbols(rows: list[dict[str, Any]], mask: str = "",
                   regex: str = "", tags: tuple[str, ...] = (),
                   case_sensitive: bool = False) -> list[dict[str, Any]]:
    """Whole-name wildcard, optional regex, and tag filters over cached rows.

    An invalid regex raises ValueError for the MCP layer to report as bad_arg.
    """
    pattern = mask.split("!", 1)[-1] if "!" in mask else mask
    allowed = {"public_symbol" if tag == "public" else tag for tag in tags}
    try:
        compiled = re.compile(regex, 0 if case_sensitive else re.IGNORECASE) \
            if regex else None
    except re.error as exc:
        raise ValueError(f"invalid regex={regex!r}: {exc}") from exc
    folded = pattern if case_sensitive else pattern.casefold()
    return [
        row for row in rows
        if (not allowed or row["tag"] in allowed)
        and (not pattern or fnmatch.fnmatchcase(
            row["name"] if case_sensitive else row["name"].casefold(), folded))
        and (compiled is None or compiled.search(row["name"]))
    ]


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_uint32),
        ("Data2", ctypes.c_uint16),
        ("Data3", ctypes.c_uint16),
        ("Data4", ctypes.c_byte * 8),
    ]


# IMAGEHLP_MODULEW64 (dbghelp.h) — field order per the spike diagnosis
# script (plan Appendix A). SymType: 0 none, 1 coff, 2 cv, 3 pdb,
# 4 export, 5 deferred, 6 sym, 7 dia, 8 virtual.
class _IMAGEHLP_MODULEW64(ctypes.Structure):
    _fields_ = [
        ("SizeOfStruct", ctypes.c_uint32),
        ("BaseOfImage", ctypes.c_uint64),
        ("ImageSize", ctypes.c_uint32),
        ("TimeDateStamp", ctypes.c_uint32),
        ("CheckSum", ctypes.c_uint32),
        ("NumSyms", ctypes.c_uint32),
        ("SymType", ctypes.c_uint32),
        ("ModuleName", ctypes.c_wchar * 32),
        ("ImageName", ctypes.c_wchar * 256),
        ("LoadedImageName", ctypes.c_wchar * 256),
        ("LoadedPdbName", ctypes.c_wchar * 256),
        ("CVSig", ctypes.c_uint32),
        ("CVData", ctypes.c_wchar * 780),
        ("PdbSig", ctypes.c_uint32),
        ("PdbSig70", _GUID),
        ("PdbAge", ctypes.c_uint32),
        ("PdbUnmatched", ctypes.c_int32),   # BOOL
        ("DbgUnmatched", ctypes.c_int32),
        ("LineNumbers", ctypes.c_int32),
        ("GlobalSymbols", ctypes.c_int32),
        ("TypeInfo", ctypes.c_int32),
        ("SourceIndexed", ctypes.c_int32),
        ("Publics", ctypes.c_int32),
        ("MachineType", ctypes.c_uint32),
        ("Reserved", ctypes.c_uint32),
    ]


# SymType -> the reported symbol_source. SymPdb/SymCv/SymDia all mean
# "full symbols"; SymExport is the export-table-only fallback.
_SYM_TYPE_SOURCE = {2: "pdb", 3: "pdb", 7: "pdb", 4: "export"}

# Deterministic load base for images whose PE header carries no
# ImageBase. Every load of a module targets the SAME base, so repeated
# calls cannot drift (the old per-call scratch counter did).
_DEFAULT_LOAD_BASE = 0x10000000


class DbgHelp:
    """Thin process-wide dbghelp wrapper; one instance per runner."""

    def __init__(self) -> None:
        self._dll = ctypes.WinDLL("dbghelp.dll", use_last_error=True)
        self._dll.SymInitializeW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p,
                                             ctypes.c_int]
        self._dll.SymSetSearchPathW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        self._dll.SymLoadModuleExW.restype = ctypes.c_uint64
        self._dll.SymLoadModuleExW.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                               ctypes.c_wchar_p, ctypes.c_wchar_p,
                                               ctypes.c_uint64, ctypes.c_uint32,
                                               ctypes.c_void_p, ctypes.c_uint32]
        self._dll.SymUnloadModule64.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        self._dll.SymFromNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p,
                                           ctypes.POINTER(_SYMBOL_INFOW)]
        self._dll.SymEnumSymbolsW.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_wchar_p, _ENUM_CB,
            ctypes.c_void_p]
        self._dll.SymGetOptions.restype = ctypes.c_uint32
        self._dll.SymSetOptions.argtypes = [ctypes.c_uint32]
        # SymFromAddrW for va->symbol+displacement, and the
        # SymGetTypeFromNameW/SymGetTypeInfo pair for the layout walk.
        self._dll.SymFromAddrW.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint64),
            ctypes.POINTER(_SYMBOL_INFOW)]
        self._dll.SymGetTypeFromNameW.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_wchar_p,
            ctypes.POINTER(_SYMBOL_INFOW)]
        self._dll.SymGetTypeInfo.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint32,
            ctypes.c_int, ctypes.c_void_p]
        self._dll.SymGetModuleInfoW64.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64,
            ctypes.POINTER(_IMAGEHLP_MODULEW64)]
        self._dll.SymGetModuleInfoW64.restype = ctypes.c_int
        self._kernel32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        self._kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        self._kernel32.LocalFree.restype = ctypes.c_void_p
        self._handle = ctypes.c_void_p(0x53585030)  # any unique value
        self._initialized = False
        self._search_path = ""
        # DbgHelp is process-global and NOT thread-safe — every public
        # op serializes on this lock (SymInitialize once, search-path
        # mutation is process-wide).
        self._lock = threading.Lock()

    def _set_search_path(self, path: str) -> None:
        if not self._initialized:
            if not self._dll.SymInitializeW(self._handle, path, False):
                raise SymbolError(f"SymInitializeW failed: {ctypes.get_last_error()}")
            self._initialized = True
            self._search_path = path
            return
        if path != self._search_path:
            if not self._dll.SymSetSearchPathW(self._handle, path):
                raise SymbolError(f"SymSetSearchPathW failed: {ctypes.get_last_error()}")
            self._search_path = path

    def _load_module(self, binary_path: str, pdb_dir: str | Path,
                     image_base: int = 0) -> int:
        """Set the search path and map ``binary_path`` at the image's own
        base. Caller must hold ``_lock``; returns the base dbghelp
        actually used — pass THAT back to ``_unload_module`` and compute
        every RVA against it. Kept as the export-only fallback used when
        no PDB is reachable (``ensure_pdb`` raised) — dbghelp then serves
        just the image's export table."""
        return self._load_locked(binary_path, str(pdb_dir), image_base, 0)

    def _load_locked(self, image_path: str, search_path: str,
                     image_base: int, image_size: int) -> int:
        """SymLoadModuleExW at a STABLE, per-image base, returning the
        base dbghelp actually used.

        The base is the image's PE ``ImageBase`` (or
        ``_DEFAULT_LOAD_BASE`` when that is 0), never a per-call scratch
        value: dbghelp keeps one module slot per image and rebases it to
        the newest requested base, so scratch bases make
        ``Address - <my base>`` drift by the scratch step whenever any
        other load lands between this load and the query. With a stable
        base every load converges on the same value and the math is
        deterministic. Caller must hold ``_lock``."""
        self._set_search_path(search_path)
        base = image_base or _DEFAULT_LOAD_BASE
        loaded = self._dll.SymLoadModuleExW(
            self._handle, None, str(image_path), None, base, image_size,
            None, 0)
        if not loaded:
            # A module already resident exactly at `base` (a leaked or
            # foreign load sharing the session) makes SymLoadModuleExW
            # fail; reuse it instead of raising — same module, same base.
            if self._module_at_locked(base):
                return base
            raise SymbolError(
                f"SymLoadModuleExW({image_path}) failed: "
                f"{ctypes.get_last_error()}")
        return int(loaded)

    def _module_at_locked(self, base: int) -> bool:
        """True when a module sits exactly at ``base``. Caller must hold
        ``_lock``."""
        info = _IMAGEHLP_MODULEW64()
        info.SizeOfStruct = ctypes.sizeof(_IMAGEHLP_MODULEW64)
        return bool(self._dll.SymGetModuleInfoW64(
            self._handle, base, ctypes.byref(info))) and \
            int(info.BaseOfImage) == base

    def _load_pdb(self, pdb_path: str, image_size: int,
                  image_base: int = 0) -> int:
        """Same as :meth:`_load_module`, but the PDB file itself is passed
        as ``ImageName``, with the image's own base as ``BaseOfDll`` and
        its ``SizeOfImage`` as ``DllSize`` (fix plan §1 / Appendix A
        verified method).

        dbghelp cannot read the CodeView record of a pry VA-layout dump,
        so a dump loaded as a module only ever yields exports; loading the
        matching PDB file as the module gives full names and types.
        ``image_size == 0`` marks the export-only fallback: the caller
        passed the dumped image itself (``ensure_pdb`` raised), and the
        load is exactly :meth:`_load_module`'s.

        Caller must hold ``_lock``; returns the base dbghelp actually
        used — every address computation and the ``_unload_module`` call
        must use that value, not the requested one."""
        if not image_size:
            return self._load_module(pdb_path, Path(pdb_path).parent,
                                     image_base)
        return self._load_locked(pdb_path, str(Path(pdb_path).parent),
                                 image_base, image_size)

    def _module_info_locked(self, base: int) -> dict[str, Any]:
        """SymGetModuleInfoW64 load-state snapshot for the mapped module.

        Returns ``{symbol_source, pdb_path, type_info, num_syms}`` where
        ``symbol_source`` is ``"pdb"`` (SymPdb/SymCv/SymDia), ``"export"``
        (SymExport) or ``"none"``. Caller must hold ``_lock``."""
        info = _IMAGEHLP_MODULEW64()
        info.SizeOfStruct = ctypes.sizeof(_IMAGEHLP_MODULEW64)
        if not self._dll.SymGetModuleInfoW64(
                self._handle, base, ctypes.byref(info)):
            return {"symbol_source": "none", "pdb_path": "",
                    "type_info": False, "num_syms": 0}
        return {
            "symbol_source": _SYM_TYPE_SOURCE.get(int(info.SymType), "none"),
            "pdb_path": str(info.LoadedPdbName or ""),
            "type_info": bool(info.TypeInfo),
            "num_syms": int(info.NumSyms),
        }

    def _unload_module(self, base: int) -> None:
        self._dll.SymUnloadModule64(self._handle, base)

    def resolve(self, pdb_path: str, names: list[str],
                image_size: int, image_base: int = 0) -> dict[str, Any]:
        """name -> RVA for the module mapped from ``pdb_path``.

        ``pdb_path`` is the cached PDB file, ``image_size`` the image's
        SizeOfImage and ``image_base`` its PE ImageBase (the verified
        fix), or the dumped image with ``image_size=0`` on the
        export-only fallback. RVAs are computed against the base
        dbghelp actually loaded at, so they are 0-relative PE RVAs. The
        result carries a reserved ``symbol_source`` key ("pdb" | "export"
        | "none") next to the ``name -> rva`` entries."""
        with self._lock:
            base = self._load_pdb(pdb_path, image_size, image_base)
            try:
                src = self._module_info_locked(base)["symbol_source"]
                out: dict[str, Any] = {}
                for name in names:
                    sym = _SYMBOL_INFOW()
                    sym.SizeOfStruct = _SYM_INFO_SIZEOF
                    sym.MaxNameLen = _MAX_SYM_NAME
                    if self._dll.SymFromNameW(self._handle, name, ctypes.byref(sym)):
                        out[name] = sym.Address - base
                out["symbol_source"] = src
                return out
            finally:
                self._unload_module(base)

    def enumerate(self, pdb_path: str, image_size: int, image_base: int = 0,
                  *, undecorate: bool = True) -> dict[str, Any]:
        """List every address-bearing symbol in a PDB (or image exports)."""
        with self._lock:
            base = self._load_pdb(pdb_path, image_size, image_base)
            # The dev-host dbghelp.dll defaults to 0x2 (SYMOPT_UNDNAME);
            # temporarily clearing it for IDA must not affect resolve().
            options = self._dll.SymGetOptions()
            rows: list[dict[str, Any]] = []
            callback_error: Exception | None = None

            def collect(ptr, _size, _context):
                nonlocal callback_error
                try:
                    sym = ptr.contents
                    # The callback owns a variable-sized buffer: sym.Name is
                    # declared as 256 wchar_t but names may be much longer.
                    name = ctypes.wstring_at(
                        ctypes.addressof(sym) + _SYMBOL_INFOW.Name.offset,
                        sym.NameLen).rstrip("\0")
                    rows.append({"name": name, "rva": int(sym.Address) - base,
                                 "size": int(sym.Size),
                                 "tag": _SYMTAG_NAMES.get(
                                     int(sym.Tag), str(sym.Tag))})
                    return 1
                except Exception as exc:  # ctypes callbacks cannot raise
                    callback_error = exc
                    return 0

            cb = _ENUM_CB(collect)  # keep alive through the native call
            try:
                self._dll.SymSetOptions(
                    (options | 0x2) if undecorate else (options & ~0x2))
                info = self._module_info_locked(base)
                ok = self._dll.SymEnumSymbolsW(
                    self._handle, base, "*", cb, None)
                if callback_error is not None:
                    raise SymbolError(f"SymEnumSymbolsW callback: {callback_error}")
                if not ok and ctypes.get_last_error() not in (0, 259):
                    raise SymbolError(
                        f"SymEnumSymbolsW failed: {ctypes.get_last_error()}")
                return {"symbols": _dedupe_symbols(rows),
                        "symbol_source": info["symbol_source"],
                        "num_syms": info["num_syms"]}
            finally:
                self._dll.SymSetOptions(options)
                self._unload_module(base)

    def lookup(self, pdb_path: str, rva: int,
               image_size: int, image_base: int = 0) -> dict[str, Any]:
        """VA->symbol: nearest symbol at-or-before ``rva`` plus the
        displacement. Returns ``{found, name, rva, displacement,
        symbol_source}`` — ``found`` False when no symbol covers the
        address. ``pdb_path``/``image_size``/``image_base`` as in
        :meth:`resolve`."""
        with self._lock:
            base = self._load_pdb(pdb_path, image_size, image_base)
            try:
                src = self._module_info_locked(base)["symbol_source"]
                sym = _SYMBOL_INFOW()
                sym.SizeOfStruct = _SYM_INFO_SIZEOF
                sym.MaxNameLen = _MAX_SYM_NAME
                disp = ctypes.c_uint64(0)
                ok = self._dll.SymFromAddrW(self._handle, base + rva,
                                            ctypes.byref(disp),
                                            ctypes.byref(sym))
                if not ok:
                    return {"found": False, "rva": rva,
                            "symbol_source": src}
                name = sym.Name[: sym.NameLen] if sym.NameLen else ""
                return {
                    "found": True,
                    "name": name,
                    "rva": sym.Address - base,
                    "displacement": int(disp.value),
                    "symbol_source": src,
                }
            finally:
                self._unload_module(base)

    def module_info(self, pdb_path: str, image_size: int,
                    image_base: int = 0) -> dict[str, Any]:
        """Load-state snapshot (SymGetModuleInfoW64) for a module mapped
        from ``pdb_path``/``image_size``/``image_base`` as in
        :meth:`resolve`."""
        with self._lock:
            base = self._load_pdb(pdb_path, image_size, image_base)
            try:
                return self._module_info_locked(base)
            finally:
                self._unload_module(base)

    # ------------------------------------------------------------------
    # Type walk (SymGetTypeFromNameW + SymGetTypeInfo)
    # ------------------------------------------------------------------

    def _ti_u32(self, base: int, type_id: int, which: int) -> int:
        out = ctypes.c_uint32(0)
        if not self._dll.SymGetTypeInfo(self._handle, base, type_id,
                                        which, ctypes.byref(out)):
            raise SymbolError(
                f"SymGetTypeInfo({which}) failed: {ctypes.get_last_error()}")
        return int(out.value)

    def _ti_u64(self, base: int, type_id: int, which: int) -> int:
        out = ctypes.c_uint64(0)
        if not self._dll.SymGetTypeInfo(self._handle, base, type_id,
                                        which, ctypes.byref(out)):
            raise SymbolError(
                f"SymGetTypeInfo({which}) failed: {ctypes.get_last_error()}")
        return int(out.value)

    def _ti_wstr(self, base: int, type_id: int, which: int) -> str:
        ptr = ctypes.c_wchar_p()
        if not self._dll.SymGetTypeInfo(self._handle, base, type_id,
                                        which, ctypes.byref(ptr)):
            raise SymbolError(
                f"SymGetTypeInfo({which}) failed: {ctypes.get_last_error()}")
        try:
            return ptr.value or ""
        finally:
            if ptr.value:
                self._kernel32.LocalFree(
                    ctypes.cast(ptr, ctypes.c_void_p))

    def _ti_children(self, base: int, type_id: int, count: int) -> list[int]:
        """TI_FINDCHILDREN: {Count, Start, ChildId[Count]} over a UDT."""
        if count <= 0:
            return []
        buf = (ctypes.c_uint32 * (2 + count))()
        buf[0] = count
        buf[1] = 0
        if not self._dll.SymGetTypeInfo(self._handle, base, type_id,
                                        _TI_FINDCHILDREN,
                                        ctypes.byref(buf)):
            raise SymbolError(
                f"SymGetTypeInfo(TI_FINDCHILDREN) failed: "
                f"{ctypes.get_last_error()}")
        return [int(buf[2 + i]) for i in range(count)]

    def _describe_type(self, base: int, type_id: int, depth: int) -> dict[str, Any]:
        """One-level type description for a member — pointer/array/typedef
        are unwrapped so the rendered name is C-shaped."""
        try:
            tag = self._ti_u32(base, type_id, _TI_GET_SYMTAG)
        except SymbolError:
            return {"type_id": type_id, "tag": "?"}
        out: dict[str, Any] = {"type_id": type_id,
                               "tag": _SYMTAG_NAMES.get(tag, str(tag))}
        try:
            out["size"] = self._ti_u64(base, type_id, _TI_GET_LENGTH)
        except SymbolError:
            pass
        try:
            name = self._ti_wstr(base, type_id, _TI_GET_SYMNAME)
            if name:
                out["name"] = name
        except SymbolError:
            pass
        if tag == 14:  # pointer — name the pointee, don't recurse members
            try:
                pointee = self._ti_u32(base, type_id, _TI_GET_TYPEID)
                sub = self._describe_type(base, pointee, depth + 1) \
                    if depth < 4 else {}
                out["points_to"] = sub.get("name") or sub.get("tag") or \
                    f"type_id {pointee}"
            except SymbolError:
                pass
        elif tag == 15:  # array — element type + count
            try:
                out["count"] = self._ti_u64(base, type_id, _TI_GET_COUNT)
            except SymbolError:
                pass
            try:
                elem = self._ti_u32(base, type_id, _TI_GET_TYPE)
                sub = self._describe_type(base, elem, depth + 1) \
                    if depth < 4 else {}
                out["element"] = sub.get("name") or sub.get("tag") or \
                    f"type_id {elem}"
            except SymbolError:
                pass
        elif tag == 16:  # base_type — bt* name
            try:
                bt = self._ti_u32(base, type_id, _TI_GET_BASETYPE)
                out["base"] = _BT_NAMES.get(bt, f"bt{bt}")
            except SymbolError:
                pass
        elif tag == 17 and depth < 4:  # typedef — unwrap to the aliased type
            try:
                aliased = self._ti_u32(base, type_id, _TI_GET_TYPEID)
                sub = self._describe_type(base, aliased, depth + 1)
                if sub.get("name"):
                    out["alias_for"] = sub["name"]
            except SymbolError:
                pass
        return out

    def type_layout(self, pdb_path: str, type_name: str,
                    image_size: int, image_base: int = 0,
                    max_depth: int = 3) -> dict[str, Any]:
        """Walk a named type's member layout out of its PDB — no IDA.

        Returns ``{name, size, tag, members: [{name, offset, size,
        type, bit_position?, bit_length?, children?}], symbol_source}``.
        Pointer and array members carry their pointee/element name; UDT
        members recurse up to ``max_depth``.
        ``pdb_path``/``image_size``/``image_base`` as in :meth:`resolve`.
        """
        with self._lock:
            base = self._load_pdb(pdb_path, image_size, image_base)
            try:
                src = self._module_info_locked(base)["symbol_source"]
                sym = _SYMBOL_INFOW()
                sym.SizeOfStruct = _SYM_INFO_SIZEOF
                sym.MaxNameLen = _MAX_SYM_NAME
                if not self._dll.SymGetTypeFromNameW(
                        self._handle, base, type_name, ctypes.byref(sym)):
                    return {"ok": False, "kind": "type_not_found",
                            "error": f"type {type_name!r} not in PDB for "
                                     f"{pdb_path!r}",
                            "gle": ctypes.get_last_error(),
                            "symbol_source": src}
                res = self._walk_udt(base, sym.TypeIndex, type_name,
                                     max_depth)
                res["symbol_source"] = src
                return res
            finally:
                self._unload_module(base)

    def _walk_udt(self, base: int, type_id: int, name: str,
                  depth: int) -> dict[str, Any]:
        tag = self._ti_u32(base, type_id, _TI_GET_SYMTAG)
        size = self._ti_u64(base, type_id, _TI_GET_LENGTH)
        out: dict[str, Any] = {
            "ok": True, "name": name,
            "tag": _SYMTAG_NAMES.get(tag, str(tag)),
            "size": size, "members": [],
        }
        if tag == 12:  # enum — members are (name, value) constants
            count = self._ti_u32(base, type_id, _TI_GET_CHILDRENCOUNT)
            for cid in self._ti_children(base, type_id, count):
                cname = self._ti_wstr(base, cid, _TI_GET_SYMNAME)
                var = _VARIANT_I64()
                if self._dll.SymGetTypeInfo(self._handle, base, cid,
                                            _TI_GET_VALUE,
                                            ctypes.byref(var)):
                    val: Any = int(var.val)
                else:
                    val = None
                out["members"].append({"name": cname, "value": val})
            out["member_count"] = len(out["members"])
            return out
        if tag != 11:  # not a UDT — describe it but don't walk children
            out.update(self._describe_type(base, type_id, 0))
            out["ok"] = True
            out["name"] = name
            return out
        if depth <= 0:
            out["truncated"] = True
            return out
        count = self._ti_u32(base, type_id, _TI_GET_CHILDRENCOUNT)
        members: list[dict[str, Any]] = []
        for cid in self._ti_children(base, type_id, count):
            try:
                kind = self._ti_u32(base, cid, _TI_GET_DATAKIND)
            except SymbolError:
                kind = _DATAKIND_MEMBER  # assume member when unanswerable
            if kind not in (_DATAKIND_MEMBER, _DATAKIND_STATIC_MEMBER):
                continue  # methods, vtables, base-class pseudo-members
            try:
                mname = self._ti_wstr(base, cid, _TI_GET_SYMNAME)
            except SymbolError:
                mname = ""
            entry: dict[str, Any] = {"name": mname}
            try:
                entry["offset"] = self._ti_u32(base, cid, _TI_GET_OFFSET)
            except SymbolError:
                pass
            try:
                mtype = self._ti_u32(base, cid, _TI_GET_TYPE)
                desc = self._describe_type(base, mtype, 1)
                entry["size"] = desc.get("size", 0)
                if desc.get("name"):
                    entry["type"] = desc["name"]
                if "points_to" in desc:
                    entry["type"] = f"{desc['points_to']}*"
                if "element" in desc:
                    entry["type"] = (
                        f"{desc['element']}[{desc.get('count', '?')}]")
                if desc.get("tag") == "udt" and depth - 1 > 0:
                    nested = self._walk_udt(base, mtype,
                                            desc.get("name", ""), depth - 1)
                    if nested.get("members"):
                        entry["children"] = nested["members"]
                # Bitfields: TI_GET_BITPOSITION + member TI_GET_LENGTH
                # is the bit length, not the container size.
                try:
                    bitpos = self._ti_u32(base, cid, _TI_GET_BITPOSITION)
                    bitlen = self._ti_u64(base, cid, _TI_GET_LENGTH)
                    if bitlen and bitlen < entry.get("size", 0) * 8:
                        entry["bit_position"] = bitpos
                        entry["bit_length"] = bitlen
                except SymbolError:
                    pass
            except SymbolError:
                pass
            members.append(entry)
        out["members"] = members
        out["member_count"] = len(members)
        return out


_instance: DbgHelp | None = None
_enum_cache: OrderedDict[tuple, dict[str, Any]] = OrderedDict()
_enum_cache_lock = threading.Lock()


def _dbghelp() -> DbgHelp:
    global _instance
    if _instance is None:
        _instance = DbgHelp()
    return _instance


def _module_source(binary_path: str | Path, cache_dir: str | Path = "",
                   allow_download: bool = True,
                   servers: list[str] | None = None) -> tuple[str, int, int]:
    """(module path, SizeOfImage, ImageBase) for a :class:`DbgHelp` load.

    Normal path: the cached PDB file is loaded AS the module — dbghelp
    cannot read the CodeView record of a pry VA-layout dump, but a PDB
    mapped at the image's own base with the image's ``SizeOfImage``
    resolves names and types with 0-relative PE RVAs. Fallback, only when
    ``ensure_pdb`` raises (no PDB reachable): the dumped image itself
    with ``image_size=0``, which :meth:`DbgHelp._load_module` serves from
    the export table only."""
    try:
        base = _image_base(binary_path)
    except SymbolError:
        base = 0
    try:
        pdb = ensure_pdb(binary_path, cache_dir, allow_download, servers)
    except SymbolError:
        return str(binary_path), 0, base
    return str(pdb), _size_of_image(binary_path), base


def resolve_rvas(binary_path: str | Path, names: list[str], cache_dir: str | Path = "",
                 allow_download: bool = True,
                 servers: list[str] | None = None) -> dict[str, Any]:
    """name -> RVA for the given binary. Missing names are simply absent.

    The result carries a reserved ``symbol_source`` key ("pdb" |
    "export" | "none") reporting what dbghelp actually loaded."""
    if not names:
        return {}
    module, size, base = _module_source(binary_path, cache_dir,
                                        allow_download, servers)
    return _dbghelp().resolve(module, names, size, base)


def enumerate_symbols(binary_path: str | Path, cache_dir: str | Path = "",
                      allow_download: bool = True,
                      servers: list[str] | None = None, *,
                      undecorate: bool = True) -> dict[str, Any]:
    """Cached full PDB enumeration; export-only when the PDB is unavailable."""
    module, size, base = _module_source(binary_path, cache_dir,
                                        allow_download, servers)
    key = (module, os.path.getmtime(module), size, base, undecorate)
    with _enum_cache_lock:
        if key in _enum_cache:
            _enum_cache.move_to_end(key)
            return _enum_cache[key]
        result = _dbghelp().enumerate(module, size, base,
                                      undecorate=undecorate)
        _enum_cache[key] = result
        if len(_enum_cache) > 6:
            _enum_cache.popitem(last=False)
        return result


def lookup_rva(binary_path: str | Path, rva: int, cache_dir: str | Path = "",
               allow_download: bool = True,
               servers: list[str] | None = None) -> dict[str, Any]:
    """RVA -> nearest symbol + displacement (SymFromAddrW).

    The result carries ``symbol_source`` like :func:`resolve_rvas`."""
    module, size, base = _module_source(binary_path, cache_dir,
                                        allow_download, servers)
    return _dbghelp().lookup(module, rva, size, base)


def type_layout(binary_path: str | Path, type_name: str,
                cache_dir: str | Path = "", allow_download: bool = True,
                servers: list[str] | None = None,
                max_depth: int = 3) -> dict[str, Any]:
    """Named-type member layout straight from the PDB — no IDA needed.
    Public MSDL PDBs carry kernel type info, so this works on ntoskrnl
    et al. without a cached dump_layout. The result carries
    ``symbol_source`` like :func:`resolve_rvas`."""
    module, size, base = _module_source(binary_path, cache_dir,
                                        allow_download, servers)
    return _dbghelp().type_layout(module, type_name, size, base,
                                  max_depth=max_depth)


def module_info(binary_path: str | Path, cache_dir: str | Path = "",
                allow_download: bool = True,
                servers: list[str] | None = None) -> dict[str, Any]:
    """Load-state snapshot: ``{symbol_source, pdb_path, type_info,
    num_syms}`` (SymGetModuleInfoW64) for the image's symbols.

    Total by design: any dbghelp/load failure degrades to the
    ``symbol_source: "none"`` state rather than raising, so ``info``
    reporting never fails on a load hiccup."""
    try:
        module, size, base = _module_source(binary_path, cache_dir,
                                            allow_download, servers)
        return _dbghelp().module_info(module, size, base)
    except SymbolError:
        return {"symbol_source": "none", "pdb_path": "",
                "type_info": False, "num_syms": 0}
