"""bin_manage(action='dotnet') and the metadata reader under it.

T1 builds metadata by hand, with its own table layouts, and damages it. T2
reads real files on Windows and compares them with what .NET Framework's own
reflection says (Windows PowerShell, ReflectionOnlyLoadFrom: no code of the
file runs), and compares a module in a running process with its file.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import _pebuild
import pytest
from _multi_fakes import _build_ctx_and_server, _RichFakeAgentClient

from pry.analysis import dotnet, pe
from pry.analysis.pe import PeError
from pry.caller import CLIENT_ID

WINDOWS = Path(os.environ.get("SystemRoot", r"C:\Windows"))
FRAMEWORK = WINDOWS / "Microsoft.NET" / "Framework64" / "v4.0.30319"
FIXTURES = Path(__file__).parents[2] / "build" / "clrhost" / "fixture"
MARKER = bytes.fromhex(
    "8b1202b96a612038727b930214d7a032" "13f5b9e6efae3318ee3b2dce24b36aae")


# ------------------------------------------------------------- the builder --

class Meta:
    """Metadata by hand. Row layouts are written out here, not taken from the
    reader: "s" is a #Strings index, "b" a #Blob one, "g" a #GUID one."""

    LAYOUT = {
        0x00: "Hsggg", 0x01: "Hss", 0x02: "IssHHH", 0x04: "Hsb",
        0x06: "IHHsbH", 0x08: "HHs", 0x0A: "Hsb", 0x0C: "HHb", 0x1A: "s",
        0x1B: "b", 0x1C: "HHsH", 0x20: "IHHHHIbss", 0x23: "HHHHIbssb",
        0x26: "Isb", 0x28: "IIsH", 0x29: "HH",
    }

    def __init__(self) -> None:
        self.strings = bytearray(b"\0")
        self.blobs = bytearray(b"\0")
        self.us = bytearray(b"\0")
        self.guids = b""
        self.rows: dict[int, list[tuple]] = {}
        self.layout = dict(self.LAYOUT)
        self.wide = 0                    # heap size bits: 1 #Strings, 2, 4
        self.tables_name = b"#~"
        self.extra_streams: list[tuple[bytes, bytes]] = []

    def s(self, text: str | bytes) -> int:
        raw = text.encode() if isinstance(text, str) else text
        self.strings += raw + b"\0"
        return len(self.strings) - len(raw) - 1

    def b(self, raw: bytes) -> int:
        at = len(self.blobs)
        n = len(raw)
        self.blobs += (bytes([n]) if n < 0x80 else
                       struct.pack(">H", n | 0x8000) if n < 0x4000 else
                       struct.pack(">I", n | 0xC0000000)) + raw
        return at

    def literal(self, text: str) -> int:
        at = len(self.us)
        raw = text.encode("utf-16-le") + b"\0"
        self.us += (bytes([len(raw)]) if len(raw) < 0x80
                    else struct.pack(">H", len(raw) | 0x8000)) + raw
        return at

    def add(self, table: int, *row) -> int:
        self.rows.setdefault(table, []).append(row)
        return len(self.rows[table])

    def tables(self) -> bytes:
        heaps = str.maketrans({
            "s": "I" if self.wide & 1 else "H",
            "g": "I" if self.wide & 2 else "H",
            "b": "I" if self.wide & 4 else "H"})
        body = b""
        for table in sorted(self.rows):
            fmt = struct.Struct("<" + self.layout[table].translate(heaps))
            body += b"".join(fmt.pack(*r) for r in self.rows[table])
        return struct.pack(
            "<IBBBBQQ", 0, 2, 0, self.wide, 1,
            sum(1 << t for t in self.rows), 0) + b"".join(
            struct.pack("<I", len(self.rows[t])) for t in sorted(self.rows)
        ) + body

    def build(self) -> bytes:
        return root([(self.tables_name, self.tables()),
                     (b"#Strings", bytes(self.strings)),
                     (b"#US", bytes(self.us)), (b"#GUID", self.guids),
                     (b"#Blob", bytes(self.blobs)), *self.extra_streams])


def root(streams, *, version=b"v4.0.30319\0\0", place=None) -> bytes:
    """The metadata root. *place* overrides (offset, size) by stream name."""
    names = [n + b"\0" * (4 - len(n) % 4) for n, _ in streams]
    head = 16 + len(version) + 4 + sum(8 + len(n) for n in names)
    table, body = b"", b""
    for (name, data), padded in zip(streams, names):
        data = data.ljust((len(data) + 3) & ~3, b"\0")
        at = (place or {}).get(name, (head + len(body), len(data)))
        table += struct.pack("<II", *at) + padded
        body += data
    return (b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(version)) + version
            + struct.pack("<HH", 0, len(streams)) + table + body)


def sample() -> Meta:
    m = Meta()
    m.guids = bytes(range(16))
    m.add(0x00, 0, m.s("App.dll"), 1, 0, 0)
    corlib = m.add(0x23, 4, 0, 0, 0, 0, m.b(bytes.fromhex(
        "b77a5c561934e089")), m.s("mscorlib"), 0, 0) << 2 | 2
    system = m.s("System")
    refs = {n: m.add(0x01, corlib, m.s(n), system) for n in
            ("Object", "Enum", "ValueType", "MulticastDelegate")}
    lists = m.add(0x01, corlib, m.s("List`1"),
                  m.s("System.Collections.Generic"))
    target = m.add(0x01, corlib, m.s("TargetFrameworkAttribute"),
                   m.s("System.Runtime.Versioning"))
    app = m.s("App")
    obj = refs["Object"] << 2 | 1
    # flags, name, namespace, extends, first field, first method
    m.add(0x02, 0, m.s("<Module>"), 0, 0, 1, 1)
    program = m.add(0x02, 0x180, m.s("Program"), app, obj, 1, 1)
    outer = m.add(0x02, 0x1, m.s("Outer"), app, obj, 1, 5)
    inner = m.add(0x02, 0x2, m.s("Inner"), 0, obj, 1, 6)
    m.add(0x02, 0x101, m.s("Color"), app, refs["Enum"] << 2 | 1, 2, 7)
    m.add(0x02, 0x101, m.s("Point"), app, refs["ValueType"] << 2 | 1, 4, 7)
    m.add(0x02, 0x101, m.s("Done"), app,
          refs["MulticastDelegate"] << 2 | 1, 5, 7)
    m.add(0x02, 0xA1, m.s("IThing"), app, 0, 5, 9)
    m.add(0x29, inner, outer)
    for name in ("cache", "value__", "Red", "X"):
        m.add(0x04, 6, m.s(name), m.b(b"\x06\x08"))
    # rva, impl flags, flags, name, signature, first parameter
    main = m.add(0x06, 0x2050, 0, 0x96, m.s("Main"),
                 m.b(b"\x00\x01\x01\x1d\x0e"), 1)
    beep = m.add(0x06, 0, 0x80, 0x2096, m.s("Beep"),
                 m.b(b"\x00\x02\x02\x09\x09"), 1)
    m.add(0x06, 0x2060, 0, 0x91, m.s("Map"), m.b(
        b"\x10\x02\x01\x15\x12" + bytes([lists << 2 | 1]) + b"\x01\x1e\x01"
        b"\x10\x15\x12" + bytes([lists << 2 | 1]) + b"\x01\x1e\x00"), 1)
    m.add(0x06, 0x2070, 0, 0x91, m.s("Grid"), m.b(
        b"\x05\x02\x0f\x01\x14\x0d\x02\x00\x02\x00\x00\x12"
        + bytes([inner << 2])), 1)
    m.add(0x06, 0x2080, 0, 0x1886, m.s(".ctor"), m.b(b"\x20\x00\x01"), 1)
    m.add(0x06, 0x2090, 0, 0x86, m.s("Get"), m.b(b"\x20\x00\x0e"), 1)
    m.add(0x06, 0, 3, 0x1886, m.s(".ctor"), m.b(b"\x20\x02\x01\x1c\x18"), 1)
    m.add(0x06, 0, 0x1000, 0x86, m.s("Invoke"), m.b(b"\x20\x00\x01"), 1)
    m.add(0x06, 0, 0, 0x5C6, m.s("Do"), m.b(b"\x20\x00\x01"), 1)
    ctor = m.add(0x0A, target << 3 | 1, m.s(".ctor"), m.b(b"\x20\x01\x01\x0e"))
    moniker = b".NETCoreApp,Version=v10.0"
    m.add(0x0C, 1 << 5 | 14, ctor << 3 | 3, m.b(
        b"\x01\x00" + bytes([len(moniker)]) + moniker + b"\x00\x00"))
    user32 = m.add(0x1A, m.s("user32.dll"))
    m.add(0x1C, 0x145, beep << 1 | 1, m.s("MessageBeep"), user32)
    key = bytes.fromhex("00000000000000000400000000000000")   # the ECMA key
    m.add(0x20, 0x8004, 1, 2, 3, 4, 1, m.b(key), m.s("App"), 0)
    m.add(0x28, 0, 1, m.s("App.icon"), 0)
    m.add(0x28, 12, 2, m.s("App.text"), 0)
    linked = m.add(0x26, 1, m.s("extra.bin"), 0)
    m.add(0x28, 0, 1, m.s("extra"), linked << 2)
    m.literal("hello \u00e9")
    m.literal("x" * 3000)
    m.entry = 0x06000000 | main          # type: ignore[attr-defined]
    assert program == 2
    return m


RESOURCES = struct.pack("<I", 5) + b"icon!\0\0\0" + struct.pack("<I", 4) + \
    b"text"


def dotnet_pe(md: bytes, *, flags=1, entry=0, native=b"", machine="x64",
              resources=RESOURCES, tail=b"", header=None) -> bytes:
    """A PE whose .data section holds a .NET header and *md*."""
    rva = 0x3000
    parts = [bytes(72), md.ljust((len(md) + 7) & ~7, b"\0"),
             resources.ljust((len(resources) + 7) & ~7, b"\0"), native, tail]
    at = [rva]
    for part in parts:
        at.append(at[-1] + len(part))
    parts[0] = header or struct.pack(
        "<IHHIIIIIIIIIIIIIIII", 72, 2, 5, at[1], len(md), flags, entry,
        at[2] if resources else 0, len(resources), 0, 0, 0, 0, 0, 0, 0, 0,
        *((at[3], len(native)) if native else (0, 0)))[:72]
    data = bytearray(_pebuild.build(machine=machine,
                                    data=b"".join(parts)).data)
    parsed = pe.parse(bytes(data))
    assert parsed.sections[-1].va == rva
    dirs = parsed.e_lfanew + 24 + (112 if machine == "x64" else 96)
    struct.pack_into("<II", data, dirs + 14 * 8, rva, 72)
    return bytes(data)


def mapped(file: bytes) -> bytes:
    """*file* as the loader maps it."""
    img = pe.parse(file)
    out = bytearray(img.size_of_image)
    out[:0x400] = file[:0x400]
    for s in img.sections:
        raw = file[s.raw_off:s.raw_off + min(s.raw_size, s.vsize)]
        out[s.va:s.va + len(raw)] = raw
    return bytes(out)


def load(data: bytes, layout: str = "file") -> dotnet.DotnetImage:
    net = dotnet.parse(pe.parse(data, layout=layout))
    assert net is not None
    return net


def names(net: dotnet.DotnetImage, category: str) -> list[str]:
    return [r["name"] for r in net.listing(category).rows]


def everything(net: dotnet.DotnetImage | None) -> None:
    """Every answer the reader can give."""
    if net is None:
        return
    net.summary()
    for category in dotnet.CATEGORIES[1:]:
        try:
            net.listing(category)
        except PeError:
            pass


def within(seconds: float, fn):
    """The result of *fn*, which has to come in time. In a thread, so that a
    loop without end fails the test instead of stopping the run."""
    box: list = []

    def run() -> None:
        try:
            box.append((fn(), None))
        except BaseException as exc:      # noqa: BLE001 - raised below
            box.append((None, exc))

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(seconds)
    assert box, f"no answer within {seconds} s"
    value, exc = box[0]
    if exc is not None:
        raise exc
    return value


# ------------------------------------------------------- T1: well-formed ----

@pytest.mark.parametrize("machine", ["x64", "x86"])
@pytest.mark.parametrize("layout", ["file", "image"])
def test_summary(layout, machine):
    m = sample()
    data = dotnet_pe(m.build(), flags=0x9, entry=m.entry, machine=machine)
    net = load(mapped(data) if layout == "image" else data, layout)
    out = net.summary()
    assert net.problems == [] and net.notes == []
    streams = out.pop("streams")
    assert [s["name"] for s in streams] == \
        ["#~", "#Strings", "#US", "#GUID", "#Blob"]
    assert out == {
        "kind": "il",
        "assembly": {"name": "App", "version": "1.2.3.4",
                     "culture": "neutral",
                     # the well-known token of the ECMA key
                     "public_key_token": "b77a5c561934e089"},
        "module": "App.dll",
        "mvid": "03020100-0504-0706-0809-0a0b0c0d0e0f",
        "runtime_version": "v4.0.30319",
        "target_framework": ".NETCoreApp,Version=v10.0",
        "flags": ["il_only", "strong_name_signed"],
        "entry_point": {"token": "0x06000001", "method": "App.Program.Main"},
        "counts": {"types": 8, "methods": 9, "fields": 4, "pinvoke": 1,
                   "resources": 3, "assembly_references": 1,
                   "type_references": 6, "member_references": 1},
    }


def test_types():
    rows = load(dotnet_pe(sample().build())).listing("types").rows
    assert [(r["token"], r["name"], r["kind"], r["base"], r["methods"],
             r["fields"]) for r in rows] == [
        ("0x02000001", "<Module>", "class", "", 0, 0),
        ("0x02000002", "App.Program", "class", "System.Object", 4, 0),
        ("0x02000003", "App.Outer", "class", "System.Object", 1, 0),
        ("0x02000004", "App.Outer+Inner", "class", "System.Object", 1, 1),
        ("0x02000005", "App.Color", "enum", "System.Enum", 0, 2),
        ("0x02000006", "App.Point", "struct", "System.ValueType", 0, 1),
        ("0x02000007", "App.Done", "delegate", "System.MulticastDelegate",
         2, 0),
        ("0x02000008", "App.IThing", "interface", "", 1, 0)]
    assert rows[1]["flags"] == "private abstract sealed"
    assert rows[3]["flags"] == "nested public"


def test_methods():
    rows = load(dotnet_pe(sample().build())).listing("methods").rows
    assert [(r["type"], r["signature"], r["code"]) for r in rows] == [
        ("App.Program", "System.Void Main(System.String[])", "il"),
        ("App.Program", "System.Boolean Beep(System.UInt32, System.UInt32)",
         "pinvoke"),
        ("App.Program",
         "System.Collections.Generic.List`1<!!1> "
         "Map``2(System.Collections.Generic.List`1<!!0>&)", "il"),
        ("App.Program", "System.Void* Grid(System.Double[,], "
                        "App.Outer+Inner, ...)", "il"),
        ("App.Outer", "System.Void .ctor()", "il"),
        ("App.Outer+Inner", "System.String Get()", "il"),
        ("App.Done", "System.Void .ctor(System.Object, System.IntPtr)",
         "runtime"),
        ("App.Done", "System.Void Invoke()", "internal_call"),
        ("App.IThing", "System.Void Do()", "none")]
    assert rows[0]["flags"] == "public static"
    assert rows[8]["flags"] == "public virtual abstract"
    assert (rows[0]["token"], rows[0]["rva"]) == ("0x06000001", 0x2050)


@pytest.mark.parametrize("layout", ["file", "image"])
def test_native_methods(layout):
    """Marked as machine code: that is only believed where nothing speaks
    against it, for anybody can set the mark on a method with IL."""
    prologue, tiny = bytes.fromhex("4883ec28"), b"\x12\x02\x17\x58\x2a"
    fat = b"\x03\x30\x08\x00\x04\x00\x00\x00"
    cases = [(prologue, 0x85, 0x2096, "native"), (tiny, 0x85, 0x2096, "marked_native"),
             (fat, 0x85, 0x2096, "marked_native"), (bytes(8), 0x85, 0x2096, "marked_native"),
             (b"\x33\xc0\xc3", 0x85, 0x2096, "native"),       # xor eax, eax; ret
             (prologue, 0x81, 0x96, "marked_native"), (prologue, 0x80, 0x2096, "pinvoke"),
             (None, 0x85, 0x2096, "marked_native"), (b"", 0x85, 0x2096, "pinvoke")]
    m = sample()
    first = len(m.rows[0x06])
    probe = dotnet_pe(m.build(), flags=0)
    code = pe.parse(probe).sections[0]
    data, places = bytearray(probe), []
    for number, (raw, *_rest) in enumerate(cases):
        place = code.va + 16 * number
        places.append(0x7000000 if raw is None else place if raw else 0)
        at = code.raw_off + 16 * number
        data[at:at + len(raw or b"")] = raw or b""
    for (raw, impl, flags, _want), rva in zip(cases, places):
        m.add(0x06, rva, impl, flags, m.s("Native"), m.b(b"\x00\x00\x01"), 1)
    for il_only in (0, 1):
        file = bytearray(dotnet_pe(m.build(), flags=il_only))
        file[code.raw_off:code.raw_off + code.raw_size] = \
            data[code.raw_off:code.raw_off + code.raw_size]
        net = load(mapped(bytes(file)) if layout == "image" else bytes(file), layout)
        got = [row["code"] for row in net.listing("methods").rows[first:]]
        assert got == [want if not (il_only and want == "native")
                       else "marked_native" for *_, want in cases]


@pytest.mark.parametrize("layout", ["file", "image"])
def test_the_other_categories(layout):
    data = dotnet_pe(sample().build())
    net = load(mapped(data) if layout == "image" else data, layout)
    assert net.listing("pinvoke").rows == [{
        "token": "0x06000002", "method": "Beep", "type": "App.Program",
        "dll": "user32.dll", "entry_point": "MessageBeep",
        "convention": "winapi", "charset": "unicode",
        "set_last_error": True}]
    own, ref = net.listing("assemblies").rows
    assert (own["role"], own["name"]) == ("self", "App")
    assert (ref["role"], ref["name"], ref["version"],
            ref["public_key_token"]) == ("reference", "mscorlib", "4.0.0.0",
                                         "b77a5c561934e089")
    icon, text, extra = net.listing("resources").rows
    for row, want in ((icon, b"icon!"), (text, b"text")):
        assert net.img.read_rva(row["rva"], row["size"]) == want
    assert (icon["flags"], text["flags"]) == ("public", "private")
    assert extra["stored_in"] == "file extra.bin" and "rva" not in extra
    hello, long = net.listing("strings").rows
    assert hello == {"token": "0x70000001", "value": "hello \u00e9",
                     "length": 7}
    assert (len(long["value"]), long["length"], long["truncated"]) == \
        (dotnet.MAX_TEXT, 3000, True)


def _same_rows(net: dotnet.DotnetImage, want: dotnet.DotnetImage) -> None:
    for category in dotnet.CATEGORIES[1:]:
        got, expected = net.listing(category).rows, want.listing(category).rows
        for row in got + expected:       # what comes first in the section
            if category == "resources" and "rva" in row:
                row["rva"] = 0
        # filler rows come behind the known ones
        assert got[:len(expected)] == expected, category


@pytest.mark.parametrize("wide", range(8))
def test_heap_index_widths(wide):
    m = sample()
    m.wide = wide
    _same_rows(load(dotnet_pe(m.build())), load(dotnet_pe(sample().build())))


@pytest.mark.parametrize("table, limit, before, after", [
    # HasCustomAttribute has 5 tag bits: wide from 2^11 rows
    (0x01, 0x800, {}, {0x0C: "IHb"}),
    # MemberRefParent: 3 bits
    (0x01, 0x2000, {0x0C: "IHb"}, {0x0A: "Isb"}),
    # ResolutionScope and TypeDefOrRef: 2 bits
    (0x01, 0x4000, {0x0C: "IHb", 0x0A: "Isb"},
     {0x01: "Iss", 0x02: "IssIHH"}),
    # MemberForwarded: 1 bit
    (0x04, 0x8000, {0x0C: "IHb"}, {0x1C: "HIsH"}),
    # plain indexes, wide from 2^16 rows
    (0x04, 0x10000, {0x0C: "IHb", 0x1C: "HIsH"}, {0x02: "IssHIH"}),
    (0x08, 0x10000, {0x0C: "IHb"}, {0x06: "IHHsbI"}),
    # CustomAttributeType: 3 bits
    (0x0A, 0x2000, {0x0C: "IHb"}, {0x0C: "IIb"}),
    # Implementation and ResolutionScope: 2 bits
    (0x23, 0x4000, {0x0C: "IHb"}, {0x01: "Iss", 0x28: "IIsI"}),
])
def test_row_index_widths(table, limit, before, after):
    """With one row less than *limit* an index has 2 bytes, then 4. What
    follows it in the stream is only read right when the width is right."""
    want = load(dotnet_pe(sample().build()))
    filler = {0x01: (6, 0, 0), 0x04: (0, 0, 0), 0x0A: (1 << 3 | 1, 0, 0),
              0x08: (0, 0, 0), 0x23: (0,) * 9}[table]
    for count, layout in ((limit - 1, before), (limit, {**before, **after})):
        m = sample()
        m.layout.update(layout)
        m.rows[table] = m.rows.get(table, [])
        m.rows[table] += [filler] * (count - len(m.rows[table]))
        net = load(dotnet_pe(m.build()))
        assert net.summary()["target_framework"] == \
            ".NETCoreApp,Version=v10.0", count
        assert net.problems == []
        if table == 0x04:                # the last type owns the filler
            fields = net.listing("types").rows[-1]["fields"]
            assert fields == count - 4
            net.meta._starts[4][-1] = 5
        _same_rows(net, want)


def test_uncompressed_tables_with_a_method_pointer_table():
    """A #- stream lists methods through MethodPtr."""
    m = sample()
    m.tables_name = b"#-"
    m.layout[0x05] = "H"
    count = len(m.rows[0x06])
    for i in range(count):
        m.add(0x05, count - i)           # the reverse order
    rows = load(dotnet_pe(m.build())).listing("methods").rows
    # Do was the 9th and only method of IThing; slot 9 now names method 1
    assert rows[0]["type"] == "App.IThing"
    assert rows[8]["type"] == "App.Program"


# ------------------------------------------------------------- T1: kinds ----

def native_pe(*, exports=(), bundle=None, where="data") -> bytes:
    marked = struct.pack("<Q", bundle or 0) + MARKER if bundle is not None \
        else b""
    built = _pebuild.build(
        code=b"\xC3" + bytes(15) + (marked if where == "text" else b""),
        exports={name: 0 for name in exports},
        data=bytes(24) + (marked if where == "data" else b"") + bytes(8))
    return built.data + (bytes(16) + marked if where == "overlay" else b"")


@pytest.mark.parametrize("data, kind", [
    (dotnet_pe(sample().build(), flags=1), "il"),
    (dotnet_pe(sample().build(), flags=0x10), "mixed"),
    (dotnet_pe(sample().build(), flags=4, native=b"RTR\0" + bytes(60)),
     "readytorun"),
    (dotnet_pe(sample().build(), flags=4, native=b"NGE\0" + bytes(60)),
     "ngen"),
    # a tool that writes app hosts holds the marker, and is not one
    (dotnet_pe(sample().build(), tail=bytes(8) + MARKER), "il"),
    (native_pe(bundle=0), "apphost"),
    (native_pe(bundle=0x1234), "single_file"),
    (native_pe(bundle=0x1234, where="text"), "none"),
    (native_pe(bundle=0x1234, where="overlay"), "none"),
    (native_pe(exports=["DotNetRuntimeDebugHeader"]), "nativeaot"),
    (native_pe(exports=["RTR_HEADER"]), "readytorun"),
    (native_pe(exports=["main"]), "none"),
], ids=["il", "mixed", "readytorun", "ngen", "il that holds the marker",
        "apphost", "single_file", "marker in the code",
        "marker behind the image", "nativeaot", "composite", "native"])
@pytest.mark.parametrize("layout", ["file", "image"])
def test_kinds(data, kind, layout):
    img = pe.parse(mapped(data) if layout == "image" else data, layout=layout)
    assert dotnet.image_kind(img) == kind
    assert dotnet.is_il_only(img) is (kind == "il")
    net = dotnet.parse(img)
    assert (net.summary()["kind"] if net else "none") == kind


def test_the_marker():
    assert dotnet.BUNDLE_MARKER == MARKER == \
        hashlib.sha256(b".net core bundle\n").digest()


def single_file(files: list[tuple[str, int, bytes, int]], *, major=6,
                count: int | None = None) -> bytes:
    """A host with *files* (name, type, content, compressed size) behind it."""
    size = len(native_pe(bundle=1))
    body, entries = b"", b""
    for name, kind, content, packed in files:
        entries += struct.pack("<QQ", size + len(body), len(content))
        entries += struct.pack("<Q", packed) if major >= 6 else b""
        raw = name.encode()
        length = bytes([len(raw)]) if len(raw) < 0x80 else \
            bytes([len(raw) & 0x7F | 0x80, len(raw) >> 7])
        entries += bytes([kind]) + length + raw
        body += content[:packed] if packed else content
    header = struct.pack("<III", major, 0,
                         len(files) if count is None else count) + b"\x03id1"
    header += bytes(40) if major >= 2 else b""
    return native_pe(bundle=size + len(body)) + body + header + entries


@pytest.mark.parametrize("major", [1, 2, 6])
def test_bundled_files(major):
    long = "d/" * 100 + "x.dll"
    data = single_file([("App.dll", 1, b"MZapp", 0),
                        ("App.runtimeconfig.json", 4, b"{}", 0),
                        (long, 1, b"MZ" * 50, 60 if major == 6 else 0)],
                       major=major)
    net = load(data)
    assert net.summary()["kind"] == "single_file" and not net.problems
    app, config, last = net.listing("assemblies").rows
    assert (app["name"], app["type"], app["role"]) == \
        ("App.dll", "assembly", "bundled")
    assert data[app["file_offset"]:][:app["size"]] == b"MZapp"
    assert config["type"] == "runtimeconfig_json"
    assert last["name"] == long
    assert last.get("compressed_size") == (60 if major == 6 else None)


def test_a_bundle_is_not_mapped_in_the_process():
    data = single_file([("App.dll", 1, b"MZapp", 0)])
    live = load(mapped(data), "image")
    assert live.summary() == load(data).summary()
    assert live.problems == []
    with pytest.raises(PeError, match="not mapped"):
        live.listing("assemblies")


@pytest.mark.parametrize("data", [
    native_pe(bundle=1 << 40), native_pe(bundle=0x80),
    single_file([("App.dll", 1, b"MZapp", 0)], count=5),
    single_file([("App.dll", 1, b"MZapp", 0)], count=0xFFFFFFFF),
    single_file([("App.dll", 1, b"MZapp", 0)])[:-3],
    single_file([("App.dll", 1, b"MZapp", 0)], major=7),
    single_file([("App.dll", 1, b"MZapp", 1 << 50)]),
], ids=["far away", "in the header", "5 files", "4 billion files", "cut",
        "version 7", "a huge file"])
def test_a_damaged_bundle_is_reported(data):
    net = load(data)
    assert within(2, net.summary)["kind"] == "single_file"
    assert net.problems
    with pytest.raises(PeError):
        net.listing("assemblies")


# ----------------------------------------------------------- T1: damaged ----

def _streams(m: Meta) -> list[tuple[bytes, bytes]]:
    return [(b"#~", m.tables()), (b"#Strings", bytes(m.strings)),
            (b"#Blob", bytes(m.blobs))]


def _damaged() -> dict[str, tuple[bytes, str]]:
    """name -> (metadata, category that must raise; "" = parsing must)."""
    good = sample().build()
    out = {"no signature": (b"XXXX" + good[4:], ""),
           "empty": (b"", ""),
           "only a signature": (b"BSJB", ""),
           "huge version": (good[:12] + b"\xff\xff\xff\xff" + good[16:], ""),
           "65535 streams": (good[:30] + b"\xff\xff" + good[32:], ""),
           "no tables": (root(_streams(sample())[1:]), ""),
           "stream behind the end": (root(_streams(sample()), place={
               b"#Blob": (0x10, 0xFFFFFFF0)}), ""),
           "stream offset wraps": (root(_streams(sample()), place={
               b"#Blob": (0xFFFFFFF0, 0x20)}), ""),
           "both table streams": (root(
               [*_streams(sample()), (b"#-", bytes(32))]), "")}
    out["overlapping streams"] = (root(_streams(sample()), place={
        b"#Strings": (0x60, 0x200), b"#Blob": (0x100, 0x100)}), "")
    out["a stream over all others"] = (root(_streams(sample()), place={
        b"#Blob": (0, len(root(_streams(sample()))))}), "")
    out["empty #~"] = (root([(b"#~", b""), *_streams(sample())[1:]]), "")
    out["short #~"] = (root([(b"#~", bytes(20)), *_streams(sample())[1:]]), "")
    out["name without end"] = (good[:32] + good[32:40] + b"A" * 64, "")

    def tables(label: str, patch) -> None:
        raw = bytearray(sample().tables())
        patch(raw)
        out[label] = (root([(b"#~", bytes(raw)), *_streams(sample())[1:]]), "")

    tables("every table is there", lambda t: t.__setitem__(
        slice(8, 16), b"\xff" * 8))
    tables("4 billion rows", lambda t: t.__setitem__(
        slice(24, 28), b"\xff" * 4))
    tables("16 million rows", lambda t: t.__setitem__(
        slice(28, 32), b"\xff\xff\xff\x00"))
    tables("one row too many", lambda t: t.__setitem__(
        slice(28, 32), struct.pack("<I", len(t))))
    tables("cut row counts", lambda t: t.__delitem__(slice(30, None)))

    def rows(label: str, category: str, change) -> None:
        m = sample()
        change(m)
        out[label] = (m.build(), category)

    rows("methods of a later type first", "methods", lambda m: m.rows[
        0x02].insert(1, (0, 0, 0, 0, 1, 8)))
    rows("fields behind the last", "types", lambda m: m.rows[
        0x02].append((0, 0, 0, 0, 0xFFFF, 10)))
    return out


DAMAGED = _damaged()


@pytest.mark.parametrize("label", DAMAGED)
@pytest.mark.parametrize("layout", ["file", "image"])
def test_damaged_structures_raise_soon(label, layout):
    md, category = DAMAGED[label]
    data = dotnet_pe(md)
    img = pe.parse(mapped(data) if layout == "image" else data, layout=layout)
    if not category:
        with pytest.raises(PeError):
            within(2, lambda: dotnet.parse(img))
        return
    net = within(2, lambda: dotnet.parse(img))
    assert within(2, net.summary)["assembly"]["name"] == "App"
    assert net.problems == []            # the rest is still there
    with pytest.raises(PeError):
        within(2, lambda: net.listing(category))


@pytest.mark.parametrize("header", [
    bytes(72), b"\xff" * 72, struct.pack("<I", 8) + bytes(68),
    struct.pack("<IHHII", 72, 2, 5, 0x3048, 0xFFFFFFFF) + bytes(56),
    struct.pack("<IHHII", 72, 2, 5, 0xFFFFFFF0, 0x100) + bytes(56)],
    ids=["zeros", "ones", "8 bytes", "4 GB of metadata", "metadata outside"])
def test_a_damaged_net_header_raises(header):
    img = pe.parse(dotnet_pe(sample().build(), header=header))
    with pytest.raises(PeError):
        dotnet.parse(img)
    # nor does it stay hidden that there is a header
    assert dotnet.is_il_only(img) is False


def test_a_header_outside_the_image_raises():
    data = bytearray(dotnet_pe(sample().build()))
    at = pe.parse(bytes(data)).e_lfanew + 24 + 112 + 14 * 8
    for rva in (0x7FFFFFFF, len(data) + 0x10000, 0xFFFFFFFF):
        struct.pack_into("<I", data, at, rva)
        with pytest.raises(PeError):
            dotnet.parse(pe.parse(bytes(data)))


def test_every_cut_of_the_metadata():
    good = sample().build()

    def run() -> int:
        read = 0
        for end in range(len(good)):
            try:
                net = load(dotnet_pe(good[:end]))
            except PeError:
                continue
            everything(net)
            read += 1
        return read

    # the last stream ends the metadata, so nothing but the full length works
    assert within(60, run) == 0


def test_one_bad_row_does_not_hide_the_others():
    """What obfuscators do: add rows nobody uses that point nowhere."""
    m = sample()
    m.add(0x28, 0x7FFFFFFF, 1, m.s("junk"), 0)
    m.add(0x28, 0, 1, 0xFFF0, 0)
    m.add(0x28, 0, 1, m.s("gone"), 77 << 2 | 1)
    m.add(0x28, 0, 1, m.s("tag"), 7)
    m.add(0x02, 0, m.s("Odd"), 0, 500 << 2, 5, 10)
    m.add(0x1B, m.b(b"\x12" + bytes([1 << 2 | 2])))      # TypeSpec 1 is
    m.add(0x02, 0, m.s("Self"), 0, 1 << 2 | 2, 5, 10)    # defined by itself
    m.add(0x06, 0, 0, 0, m.s("NoBlob"), 0xFFF0, 1)
    m.add(0x06, 0, 0, 0, m.s("Element"), m.b(b"\x00\x00\x77"), 1)
    m.add(0x06, 0, 0, 0, m.s("Shape"), m.b(
        b"\x00\x00\x14\x08\x01\x60" + bytes(0x60) + b"\x00"), 1)
    m.add(0x1C, 0, 1 << 1, 0, 1)                         # for a field
    net = load(dotnet_pe(m.build()))
    net.summary()
    assert net.problems == []
    for category, good, bad in (("resources", 3, 4), ("types", 8, 2),
                                ("methods", 9, 3), ("pinvoke", 1, 1)):
        found = within(2, lambda c=category: net.listing(c))
        assert (len(found.rows), found.bad_rows) == (good + bad, bad)
        assert not any("problem" in r for r in found.rows[:good])
        assert all(r["problem"] and r["token"] for r in found.rows[good:])


# Types 1 to 8 are <Module>, Program, Outer, Inner (in Outer), Color, Point,
# Done and IThing. Outer has method 5, Inner method 6, and method 4 takes an
# Inner. Type 2, Program, has the methods 1 to 4 and the only P/Invoke.
@pytest.mark.parametrize("nested, names_, bad_types, bad_methods, why", [
    # Outer in itself: Inner is inside it
    ([(3, 3), (4, 3)], {}, {3, 4}, {4, 5, 6}, "nested in itself"),
    ([(4, 3), (5, 5)], {}, {5}, set(), "nested in itself"),
    ([(4, 3), (2, 5), (5, 2)], {}, {2, 5}, {1, 2, 3, 4}, "nested in itself"),
    # a circle, and a type behind each member of it
    ([(4, 5), (5, 4), (3, 4), (6, 5)],
     {3: "Inner+App.Outer", 4: "Inner", 6: "App.Color+App.Point"},
     {3, 4, 5, 6}, {4, 5, 6}, "nested in itself"),
    ([(2, 3), (3, 4), (4, 5), (5, 6), (6, 2)], {4: "Inner"},
     {2, 3, 4, 5, 6}, {1, 2, 3, 4, 5, 6}, "nested in itself"),
    ([(4, 999)], {4: "Inner"}, {4}, {4, 6}, "does not exist"),
    ([(4, 0)], {4: "Inner"}, {4}, {4, 6}, "does not exist"),
    ([(4, 3), (4, 5)], {4: "Inner"}, {4}, {4, 6}, "in two types"),
    ([(4, 5), (4, 3), (4, 5)], {4: "Inner"}, {4}, {4, 6}, "in two types"),
    ([(4, 3), (4, 3)], {}, set(), set(), ""),
    ([(4, 3), (999, 3), (0, 3)], {}, set(), set(), ""),
], ids=["in itself", "in itself, apart", "two types", "two types and others",
        "five types", "in none", "in row 0", "in two", "in two, one twice",
        "the same row twice", "a type that is not there"])
def test_a_bad_nesting_row_is_only_a_row(nested, names_, bad_types,
                                         bad_methods, why):
    """The types it concerns are marked and named without what encloses
    them; everything else is as in good metadata."""
    good = load(dotnet_pe(sample().build()))
    for rows in (nested, nested[::-1]):
        m = sample()
        m.rows[0x29] = rows
        net = load(dotnet_pe(m.build()))
        within(2, net.summary)
        assert net.problems == []
        types = within(2, lambda: net.listing("types"))
        want = {r["token"]: r for r in good.listing("types").rows}
        _only_these(types, want, 0x02, bad_types, why, {
            i: {"name": names_[i]} for i in names_})
        methods = within(2, lambda: net.listing("methods"))
        want = {r["token"]: r for r in good.listing("methods").rows}
        inner = names_.get(4, "App.Outer+Inner")
        _only_these(methods, want, 0x06, bad_methods, why, {
            4: {"signature": f"System.Void* Grid(System.Double[,], {inner}, "
                             "...)"},
            5: {"type": names_.get(3, "App.Outer")}, 6: {"type": inner}})
        beep, = net.listing("pinvoke").rows
        assert ("problem" in beep) is (2 in bad_types)
        beep.pop("problem", None)
        assert [beep] == good.listing("pinvoke").rows
        assert bool(net.notes) is (nested[1:2] == [(999, 3)])


def _only_these(found: dotnet.Listing, want: dict[str, dict], table: int,
                bad: set[int], why: str, other: dict[int, dict]) -> None:
    """*found* is *want*, but for the marked rows *bad*, which have the
    columns in *other*."""
    assert found.bad_rows == len(bad)
    assert len(found.rows) == len(want)
    for i, row in enumerate(found.rows, 1):
        expected = dict(want[f"0x{table:02x}{i:06x}"])
        if i in bad:
            assert why in row.pop("problem")
            expected.update(other.get(i, {}))
        assert row == expected


@pytest.mark.parametrize("count, link, marked", [
    # every type in the next one, the last in the first
    (3000, lambda i, n: (i + 1) % n, 3000),
    (50000, lambda i, n: (i + 1) % n, 50000),
    # in a chain without a circle: only the first 64 have their whole name
    (3000, lambda i, n: i - 1 if i else None, 3000 - 64),
    # all in one that is nested in itself
    (3000, lambda i, n: 0, 3000),
], ids=["circle", "huge circle", "chain", "star"])
def test_long_nesting(count, link, marked):
    good = load(dotnet_pe(sample().build()))
    m = sample()
    first = len(m.rows[0x02]) + 1
    m.wide = 1
    _many_types(m, [(2, m.s(f"T{i}"), 0, 0, 5, 10) for i in range(count)])
    if count < 0x4000:                   # only HasCustomAttribute is wide
        m.layout.update({0x02: "IssHHH", 0x0A: "Hsb"})
    m.rows[0x29] += [(first + i, first + link(i, count))
                     for i in range(count) if link(i, count) is not None]
    random.Random(1).shuffle(m.rows[0x29])
    net = load(dotnet_pe(m.build()))
    found = within(10, lambda: net.listing("types"))
    assert len(found.rows) == first - 1 + count
    assert found.bad_rows == marked
    # what was there before is untouched
    assert found.rows[:first - 1] == good.listing("types").rows
    for category in ("methods", "pinvoke"):
        assert within(10, lambda c=category: net.listing(c)) == \
            good.listing(category)
    # each marked type at least ends in its own name
    for i, row in enumerate(found.rows[first - 1:]):
        assert row["name"].split("+")[-1] == f"T{i}"
        assert row["name"].count("+") < 64
    if link(0, count) == 1:
        assert all("+" not in r["name"] for r in found.rows[first - 1:])
    if marked < count:
        whole = [r for r in found.rows[first - 1:] if "problem" not in r]
        assert whole[-1]["name"] == "+".join(f"T{i}" for i in range(64))


def _beyond(monkeypatch, limit: int, change=lambda m: None):
    """The sample, read with a small limit for tables that are read whole."""
    m = sample()
    change(m)
    monkeypatch.setattr(dotnet, "MAX_WHOLE", limit)
    return load(dotnet_pe(m.build()))


def test_types_behind_the_limit(monkeypatch):
    """Of 8 types 3 are read. Inner, type 4, may be nested in anything: its
    flags say that it is nested. The other types are not affected."""
    assert dotnet.MAX_LISTED <= dotnet.MAX_WHOLE     # so all listed are read
    net = _beyond(monkeypatch, 3)
    got = []
    for i in range(1, 9):
        net.meta.doubt = ""
        got.append((net.meta.type_name(i), "not known" in net.meta.doubt))
    assert got == [
        ("<Module>", False), ("App.Program", False), ("App.Outer", False),
        ("Inner", True), ("App.Color", False), ("App.Point", False),
        ("App.Done", False), ("App.IThing", False)]
    assert "3 of 8 rows" in net.limits[0] and "types" in net.limits[0]
    # method 5 belongs to type 3; whose the later ones are is not known
    methods = net.listing("methods").rows
    assert [r["type"] for r in methods] == ["App.Program"] * 4 + \
        ["App.Outer"] + [""] * 4
    assert ["problem" in r for r in methods] == \
        [False] * 3 + [True, False] + [True] * 4       # 4 takes an Inner
    assert methods[8]["signature"] == "System.Void Do()"
    beep, = net.listing("pinvoke").rows
    assert beep["type"] == "App.Program" and "problem" not in beep


def test_nested_rows_behind_the_limit(monkeypatch):
    """All 13 types are read, but only the first 13 of 36 links."""
    def change(m: Meta) -> None:
        for i in range(9, 13):           # types 9 to 12, in type 3
            m.add(0x02, 2, m.s(f"N{i}"), 0, 0, 5, 10)
            m.add(0x29, i, 3)
        m.add(0x02, 2, m.s("Deep"), 0, 0, 5, 10)
        m.rows[0x29].insert(0, (13, 12))

    good = _beyond(monkeypatch, 1000, change)
    want = good.listing("types").rows
    assert want[12]["name"] == "App.Outer+N12+Deep" and not good.limits
    m = sample()
    change(m)
    # The order is: Deep, Inner, Inner nine times more (the same row again is
    # no conflict), types 9 and 10, and behind the limit types 11 and 12.
    m.rows[0x29][2:2] = [(4, 3)] * 9
    m.rows[0x29] += [(4, 3)] * 21
    monkeypatch.setattr(dotnet, "MAX_WHOLE", 13)
    net = load(dotnet_pe(m.build()))
    rows = net.listing("types").rows
    assert "nested types" in net.limits[0] and len(net.limits) == 1
    assert rows[:10] == want[:10]        # up to N10 the links were read
    assert [r["name"] for r in rows[10:]] == ["N11", "N12", "N12+Deep"]
    assert all("not known" in r["problem"] for r in rows[10:])


def test_method_pointers_behind_the_limit(monkeypatch):
    def change(m: Meta) -> None:
        m.tables_name = b"#-"
        m.layout[0x05] = "H"
        for i in range(9):
            m.add(0x05, i + 1)

    want = _beyond(monkeypatch, 9, change).listing("methods").rows
    assert not any("problem" in r for r in want)
    net = _beyond(monkeypatch, 8, change)
    rows = net.listing("methods").rows
    assert rows[:8] == want[:8]
    assert rows[8]["type"] == "" and "not known" in rows[8]["problem"]
    assert len(net.limits) == 2


def _over_the_limit(circle: bool) -> bytes:
    """1,200,000 types, each in the next one; the last two methods belong to
    the last type."""
    count = 1_200_000
    m = sample()
    m.wide = 7
    m.layout.update({0x02: "IssIHH", 0x0A: "Isb", 0x0C: "IHb", 0x29: "II"})
    first, name = len(m.rows[0x02]), m.s("T")
    m.rows[0x02] += [(2, name, 0, 0, 5, 9)] * (count - first - 1) \
        + [(2, name, 0, 0, 5, 9)]
    m.rows[0x29] = [(i, i + 1) for i in range(first + 1, count)]
    if circle:
        m.rows[0x29].append((count, first + 1))
    m.rows[0x02][7] = (*m.rows[0x02][7][:5], 9)
    return dotnet_pe(m.build())


async def test_tool_with_tables_over_the_limit(tmp_path, monkeypatch):
    server = await _server(tmp_path, monkeypatch, {
        "long.dll": _over_the_limit(True)})
    good = load(dotnet_pe(sample().build()))
    out = {}
    for category in ("types", "methods", "pinvoke", "strings"):
        began = time.perf_counter()
        out[category] = answer = await _raw(
            server, action="dotnet", path="long.dll", category=category)
        assert time.perf_counter() - began < 20
        assert answer["ok"] is True
    for category in ("types", "methods", "pinvoke"):
        assert out[category]["coverage"]["status"] == "partial"
        assert "table_cap" in out[category]["coverage"]["limits"]
        assert "only the first 1000000 of 1200000 rows" in \
            " ".join(out[category]["warnings"])
    # the rows in front of the circle are right, Inner has lost its link
    rows = out["types"]["data"]["items"]
    assert [r["name"] for r in rows[:3]] == names(good, "types")[:3]
    assert "problem" not in rows[0] and rows[3]["name"] == "Inner"
    assert all(r["problem"] for r in rows[8:])
    rows = out["methods"]["data"]["items"]
    assert rows[0]["type"] == "App.Program" and "problem" not in rows[0]
    assert rows[8]["type"] == "" and "not known" in rows[8]["problem"]
    assert out["pinvoke"]["data"]["items"][0]["type"] == "App.Program"
    assert out["strings"]["coverage"]["status"] == "complete"


@pytest.mark.parametrize("category", ["types", "methods", "pinvoke",
                                      "resources", "assemblies", "strings"])
def test_a_listing_stays_in_its_memory(monkeypatch, category):
    """The measured peak against the limit. Texts are long or wide."""
    import tracemalloc
    m = sample()
    wide = [m.s("\U0001F600" + "a" * (i % 300)) for i in range(400)]
    many = range(30000)
    m.wide = 1
    if category == "types":
        _many_types(m, [(0, wide[i % 400], wide[-i % 399], 0, 5, 10)
                        for i in many])
    elif category in ("methods", "pinvoke"):
        m.layout.update({0x0C: "IIb", 0x1C: "HHsH", 0x0A: "Hsb"})
        m.layout.update({0x0A: "Isb"})
        m.rows[0x06] += [(0, 0, 0, wide[i % 400], 1, 1) for i in many]
        if category == "pinvoke":
            m.rows[0x1C] = [(0, 2 * (i % 30000) + 1, wide[i % 400], 1)
                            for i in many]
    elif category == "resources":
        m.rows[0x28] += [(0, 1, wide[i % 400], 0) for i in many]
        m.layout[0x0C] = "IHb"
    elif category == "assemblies":
        m.rows[0x23] += [(1, 2, 3, i % 9999, 0, 0, wide[i % 400], 0, 0)
                         for i in many]
        m.layout.update({0x0C: "IHb", 0x01: "Iss", 0x28: "IIsI"})
    else:
        for i in many:
            m.literal("\u4e00" + "b" * (i % 60))
    data = dotnet_pe(m.build())
    room = 6 << 20
    monkeypatch.setattr(dotnet, "MAX_MEMORY", len(data) + room)
    net = load(data)
    tracemalloc.start()
    try:
        found = net.listing(category)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert found.truncated and 1000 < len(found.rows) < 30000
    assert found.counted is (category != "strings")
    # not more than allowed, and what is charged is really used
    assert room * 0.4 < peak < room * 1.2, (peak, len(found.rows))


def test_a_type_specification_passes_the_doubt_on():
    """A generic base type that names a type with a bad enclosing type."""
    m = sample()
    m.rows[0x29].append((3, 3))
    spec = m.add(0x1B, m.b(b"\x15\x12\x15\x01\x12" + bytes([4 << 2])))
    fine = m.add(0x1B, m.b(b"\x15\x12\x15\x01\x08"))
    for base in (spec, spec, fine):
        m.add(0x02, 0, m.s("User"), 0, base << 2 | 2, 5, 10)
    rows = load(dotnet_pe(m.build())).listing("types").rows[8:]
    assert [r["base"].split("<")[1] for r in rows] == \
        ["App.Outer+Inner>", "App.Outer+Inner>", "System.Int32>"]
    assert ["problem" in r for r in rows] == [True, True, False]


def test_an_entry_point_in_a_type_nested_in_itself():
    m = sample()
    m.rows[0x29].append((2, 2))
    net = load(dotnet_pe(m.build(), entry=m.entry))
    assert net.summary()["entry_point"]["method"] == "App.Program.Main"
    assert len(net.problems) == 1 and "nested in itself" in net.problems[0]


def test_a_damaged_string_heap_keeps_what_came_before():
    m = sample()
    m.us += b"\xc0\xff\xff\xff" + bytes(8)
    found = load(dotnet_pe(m.build())).listing("strings")
    assert [r.get("length") for r in found.rows] == [7, 3000, None]
    assert "not read" in found.rows[-1]["problem"] and found.bad_rows == 1


def test_strings_end_with_the_work_budget(monkeypatch):
    """What was read before stays, and the count says it is not the count."""
    net = load(dotnet_pe(sample().build()))
    whole = net.listing("strings")
    assert (len(whole.rows), whole.total, whole.counted) == (2, 2, True)
    for budget, kept in ((0, 0), (20, 1), (60, 1), (5000, 2)):
        monkeypatch.setattr(net.meta, "refill",
                            lambda b=budget: setattr(net.meta, "_budget", b))
        found = net.listing("strings")
        assert found.rows == whole.rows[:kept]
        assert (found.total, found.counted) == (kept, kept == 2)
        assert found.truncated is (kept < 2) and not found.bad_rows


@pytest.mark.parametrize("entry", [b"\x01\x00", b"\x00"],
                         ids=["empty strings", "padding"])
def test_a_huge_string_heap_is_not_read_to_its_end(entry):
    m = sample()
    m.us += entry * 12_000_000
    net = load(dotnet_pe(m.build()))
    found = within(20, lambda: net.listing("strings"))
    assert found.counted is False and found.truncated
    assert found.rows[0]["value"] == "hello \u00e9"
    assert len(found.rows) <= found.total < 12_000_000


def test_the_last_of_two_streams_counts():
    m = sample()
    m.extra_streams = [(b"#GUID", b"\xff" * 16), (b"#junk", b"1234")]
    net = load(dotnet_pe(m.build()))
    assert net.summary()["mvid"] == "ffffffff-ffff-ffff-ffff-ffffffffffff"
    assert "twice" in net.notes[0]


def _slow_signatures(m: Meta) -> None:
    long = m.add(0x01, 6, m.s("L" * 990), 0) << 2 | 1
    sig = m.b(b"\x00\xd0\x00\x00\x00\x01"
              + (b"\x12" + struct.pack(">H", long | 0x8000)) * 60000)
    fn = m.b(b"\x00\x01\x01" + b"\x1b\x00\xd0\x00\x00\x00\x01"
             + (b"\x12" + struct.pack(">H", long | 0x8000)) * 60000)
    m.wide = 4
    m.layout.update({0x0A: "Isb", 0x0C: "IIb", 0x1C: "HIsH"})
    m.rows[0x06] += [(0, 0, 0, 0, sig, 1), (0, 0, 0, 0, fn, 1)] * 20000


def _many_types(m: Meta, rows: list[tuple]) -> None:
    """From 2^14 types on, three coded indexes are wide."""
    m.rows[0x02] += rows
    m.layout.update({0x02: "IssIHH", 0x0A: "Isb", 0x0C: "IHb"})


def _slow_generics(m: Meta) -> None:
    """Every TypeSpec names the one before it twice: 2^n types in all."""
    spec = m.add(0x1B, m.b(b"\x08"))
    for _ in range(30):
        ref = struct.pack(">H", (spec << 2 | 2) | 0x8000)
        spec = m.add(0x1B, m.b(
            b"\x15\x12\x05\x02" + (b"\x12" + ref) * 2))
    _many_types(m, [(0, 0, 0, spec << 2 | 2, 5, 10)] * 40000)


def _slow_names(m: Meta) -> None:
    """Every index into one long name is a name of its own."""
    at = m.s("N" * 60000)
    _many_types(m, [(0, at + i % 59000, at + i // 2, 0, 5, 10)
                    for i in range(50000)])


def _slow_scopes(m: Meta) -> None:
    """Type references that are nested in each other, in one long chain. The
    deepest come first, so that no name is ready when it is needed."""
    first = len(m.rows[0x01])
    m.rows[0x01] += [((first + i) << 2 | 3, 0, 0) for i in range(12000)]
    _many_types(m, [(0, 0, 0, (first + 12000 - i % 12000) << 2 | 1, 5, 10)
                    for i in range(50000)])


@pytest.mark.parametrize("change, category, ends", [
    (_slow_signatures, "methods", True), (_slow_generics, "types", False),
    (_slow_names, "types", True), (_slow_scopes, "types", True)])
def test_metadata_made_to_be_slow_ends(change, category, ends):
    m = sample()
    change(m)
    net = load(dotnet_pe(m.build()))
    found = within(20, lambda: net.listing(category))
    assert found.total > 40000 or category == "methods"
    assert found.truncated is ends       # the budget stops it
    assert len(found.rows) < found.total if ends else True
    assert net.summary()["counts"]       # that is another budget


def test_overlapping_sections_are_searched_once():
    data = bytearray(native_pe(exports=["main"])) + bytes(8 << 20)
    img = pe.parse(bytes(data))
    img.sections = [pe.Section(f"s{i}", 0x1000 * i, len(data), 0, len(data),
                               pe.SEC_W | pe.SEC_R) for i in range(96)]
    began = time.perf_counter()
    assert within(5, lambda: dotnet.image_kind(img)) == "none"
    assert time.perf_counter() - began < 1


def flip_bytes(data: bytes, start: int, size: int, rounds: int,
               limit: float) -> tuple[int, float]:
    """Change 1 to 8 bytes at random places, *rounds* times. Returns how many
    still parsed and the slowest round."""
    rnd = random.Random(20261225)
    read, slowest = 0, 0.0
    for _ in range(rounds):
        bad = bytearray(data)
        for _ in range(rnd.choice((1, 1, 2, 8))):
            # half of them in the first KB: streams, counts, first tables
            span = min(size, 1024) if rnd.random() < 0.5 else size
            bad[start + rnd.randrange(span)] = rnd.choice(
                (0, 1, 0x7F, 0x80, 0xFF, rnd.randrange(256)))
        img = pe.parse(bytes(bad))
        began = time.perf_counter()
        try:
            net = dotnet.parse(img)
            assert net is not None
            net.summary()
            for category in dotnet.CATEGORIES[1:]:
                try:
                    net.listing(category)
                except PeError:
                    pass
            read += 1
        except PeError:
            pass
        slowest = max(slowest, time.perf_counter() - began)
        assert slowest < limit
    return read, slowest


def test_random_bytes_in_hand_built_metadata():
    md = sample().build()
    data = dotnet_pe(md)
    start = data.index(b"BSJB")
    read, _ = within(120, lambda: flip_bytes(data, start, len(md), 2000, 5))
    assert 100 < read < 2000             # some end early, some do not


def test_random_bytes_in_a_real_assembly():
    path = FRAMEWORK / "System.Configuration.Install.dll"
    if not path.is_file():
        pytest.skip(f"{path} is missing")
    data = path.read_bytes()
    net = load(data)
    start = data.index(b"BSJB")
    read, _ = within(300, lambda: flip_bytes(
        data, start, net.cor[4], 2000, 10))
    assert 100 < read < 2000


# ------------------------------------------------------- T1: bin_manage -----

async def _server(tmp_path, monkeypatch, files: dict[str, bytes]):
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    for name, data in files.items():
        (tmp_path / "artifacts" / name).write_bytes(data)
    return server


async def _raw(server, **args) -> dict:
    """The whole envelope."""
    token = CLIENT_ID.set("peer-A")
    try:
        result = await server.call_tool("bin_manage", args)
    finally:
        CLIENT_ID.reset(token)
    return result.structured_content or json.loads(result.content[0].text)


async def test_tool_summary_and_info(tmp_path, monkeypatch):
    m = sample()
    server = await _server(tmp_path, monkeypatch, {
        "app.dll": dotnet_pe(m.build(), entry=m.entry),
        "native.dll": native_pe(exports=["main"])})
    out = await _raw(server, action="dotnet", path="app.dll")
    assert out["ok"] is True
    assert out["coverage"]["status"] == "complete"
    assert out["data"]["kind"] == "il"
    assert out["data"]["assembly"]["name"] == "App"
    assert out["data"]["counts"]["types"] == 8
    info = await _raw(server, action="info", path="app.dll")
    assert info["data"]["managed"] == out["data"]
    assert "coverage" not in info

    out = await _raw(server, action="dotnet", path="native.dll")
    assert out["ok"] is True and out["data"]["kind"] == "none"
    assert out["coverage"]["status"] == "complete"
    info = await _raw(server, action="info", path="native.dll")
    assert info["data"]["managed"] is None


async def test_tool_lists_page_and_filter(tmp_path, monkeypatch):
    server = await _server(tmp_path, monkeypatch,
                           {"app.dll": dotnet_pe(sample().build())})
    out = await _raw(server, action="dotnet", path="app.dll",
                     category="types", limit=3, verbosity="full")
    assert out["summary"]["item_total"] == 8
    assert out["data"]["category"] == "types"
    assert out["data"]["image_kind"] == "il"
    again = await _raw(server, action="dotnet", path="app.dll",
                       category="types", verbosity="full",
                       cursor=out["summary"]["next_cursor"])
    assert [r["name"] for r in out["data"]["items"] + again["data"]["items"]] \
        == names(load(dotnet_pe(sample().build())), "types")
    out = await _raw(server, action="dotnet", path="app.dll",
                     category="methods", filter="Outer+Inner",
                     fields=["name", "rva"])
    assert out["data"]["items"] == [{"name": "Grid", "rva": "0x2070"},
                                    {"name": "Get", "rva": "0x2090"}]
    out = await _raw(server, action="dotnet", path="app.dll", category="typo")
    assert out["error"]["kind"] == "bad_arg"
    assert "pinvoke" in out["error"]["hint"]


@pytest.mark.parametrize("category, text, found", [
    ("methods", "Program.Main", [1]),
    ("methods", "App.Program.Main", [1]),
    ("methods", "gram.ma", [1, 3]),              # any case; Main and Map
    ("methods", "App.Program.", [1, 2, 3, 4]),
    ("methods", "Outer..ctor", [5]),
    ("methods", "App.Done..ctor", [7]),
    ("methods", "App.Outer+Inner.Get", [6]),
    ("methods", "Inner.Get", [6]),
    ("pinvoke", "Program.Beep", [2]),
    ("pinvoke", "app.program.beep", [2]),
    # one column at a time, as before
    ("methods", "Get", [6]),
    ("methods", "Outer+Inner", [4, 6]),
    ("methods", "0x2050", [1]),
    ("pinvoke", "MessageBeep", [2]),
    # not there
    ("methods", "Program.Get", []),              # Inner has it
    ("methods", "Outer.Get", []),
    ("methods", "Program.Main.", []),
    ("methods", "Main.App", []),
    ("pinvoke", "Program.Main", []),
    # by column: a column holds what it held
    ("methods", {"type": "Program", "name": "Main"}, [1]),
    ("methods", {"name": "Program.Main"}, []),
    ("methods", {"type": "Program.Main"}, []),
    # only these two lists have a type and a member in one row
    ("types", "System.Object.App", []),
])
async def test_tool_finds_a_method_by_type_and_name(
        tmp_path, monkeypatch, category, text, found):
    data = dotnet_pe(sample().build())
    server = await _server(tmp_path, monkeypatch, {"app.dll": data})
    plain = await _raw(server, action="dotnet", path="app.dll",
                       category=category)
    out = await _raw(server, action="dotnet", path="app.dll",
                     category=category, filter=text)
    tokens = [f"0x06{i:06x}" for i in found]
    # the same rows as without a filter, no column more
    assert out["data"]["items"] == \
        [r for r in plain["data"]["items"] if r["token"] in tokens]
    assert [r["token"] for r in out["data"]["items"]] == tokens
    assert out["summary"]["item_total"] == len(found)
    assert out["coverage"]["status"] == "complete"


@pytest.mark.parametrize("category, spec, found", [
    ("methods", {"type": "Program", "name": "Ma"}, 2),
    ("methods", {"rva": 0x2050}, 1),
    ("types", {"kind": "enum"}, 1),
    ("types", {"kind": "enum", "name": "Program"}, 0),
    ("pinvoke", {"dll": "USER32", "set_last_error": True}, 1),
])
async def test_tool_takes_a_filter_as_json_text(tmp_path, monkeypatch,
                                                category, spec, found):
    server = await _server(tmp_path, monkeypatch,
                           {"app.dll": dotnet_pe(sample().build())})
    answers = [await _raw(server, action="dotnet", path="app.dll",
                          category=category, filter=f)
               for f in (spec, json.dumps(spec), f"\n {json.dumps(spec)} ")]
    for out in answers:
        assert out["summary"]["item_total"] == found
        assert out["data"] == answers[0]["data"]
        assert out["coverage"]["status"] == "complete"


async def test_tool_json_text_that_names_no_column(tmp_path, monkeypatch):
    server = await _server(tmp_path, monkeypatch,
                           {"app.dll": dotnet_pe(sample().build())})
    out = await _raw(server, action="dotnet", path="app.dll",
                     category="methods", filter='{"typ": "Program"}')
    assert out["coverage"]["status"] == "unknown"
    assert "typ" in out["warnings"][0]


async def test_tool_text_that_only_looks_like_json(tmp_path, monkeypatch):
    m = sample()
    for text in ("{0} of {1}", "{}", '{"a', "[1, 2]", "{" * 5000):
        m.literal(text)
    server = await _server(tmp_path, monkeypatch,
                           {"app.dll": dotnet_pe(m.build())})
    for text, found in (("{0} of", 1), ("{}", 1), ('{"a', 1), ("[1, 2]", 1),
                        ("{" * 100, 1)):
        out = await _raw(server, action="dotnet", path="app.dll",
                         category="strings", filter=text)
        assert out["summary"]["item_total"] == found, text
        assert out["coverage"]["status"] == "complete"


async def test_tool_says_what_an_unfinished_count_means(tmp_path, monkeypatch):
    m = sample()
    for i in range(20):
        m.literal(f"text {i}")
    server = await _server(tmp_path, monkeypatch,
                           {"app.dll": dotnet_pe(m.build())})
    args = {"action": "dotnet", "path": "app.dll", "category": "strings"}
    monkeypatch.setattr(dotnet, "MAX_LISTED", 5)
    out = await _raw(server, **args)
    assert out["summary"]["item_total"] == 5
    assert out["coverage"]["limits"] == ["row_cap"]
    assert "first 5 of 22 entries" in out["warnings"][0]

    fill = dotnet.Metadata.refill

    def small(self) -> None:
        fill(self)
        self._budget = 1200

    monkeypatch.setattr(dotnet.Metadata, "refill", small)
    out = await _raw(server, **args, filter="text 19")
    assert out["summary"]["item_total"] == 0
    assert out["coverage"]["status"] == "partial"
    assert out["coverage"]["limits"] == ["work_budget"]
    assert "first 5 of at least 1" in out["warnings"][0]
    assert "not known" in out["warnings"][0]


async def test_tool_pages_what_type_and_name_found(tmp_path, monkeypatch):
    server = await _server(tmp_path, monkeypatch,
                           {"app.dll": dotnet_pe(sample().build())})
    args = {"action": "dotnet", "path": "app.dll", "category": "methods",
            "filter": "Program.", "fields": ["name"], "limit": 3}
    out = await _raw(server, **args)
    assert out["data"]["items"] == \
        [{"name": n} for n in ("Main", "Beep", "Map")]
    assert out["summary"]["item_total"] == 4
    out = await _raw(server, **args, cursor=out["summary"]["next_cursor"])
    assert out["data"]["items"] == [{"name": "Grid"}]
    out = await _raw(server, **{**args, "summary": True})
    assert out["summary"]["item_total"] == 4 and not out["data"]["items"]


async def test_tool_says_when_it_did_not_see_everything(tmp_path, monkeypatch):
    m = sample()
    m.add(0x28, 0x7FFFFFFF, 1, m.s("junk"), 0)
    loop = sample()
    loop.rows[0x29].append((3, 3))
    server = await _server(tmp_path, monkeypatch, {
        "row.dll": dotnet_pe(m.build()), "loop.dll": dotnet_pe(loop.build()),
        "bad.dll": dotnet_pe(DAMAGED["overlapping streams"][0]),
        "app.exe": native_pe(bundle=0),
        "one.exe": single_file([("App.dll", 1, b"MZapp", 0)]),
        "aot.exe": native_pe(exports=["DotNetRuntimeDebugHeader"])})
    out = await _raw(server, action="dotnet", path="row.dll",
                     category="resources")
    assert out["coverage"] == {"scope": "static-analysis",
                               "status": "partial", "limits": ["bad_metadata"]}
    assert out["summary"]["item_total"] == 4 and out["warnings"]

    for category, count in (("types", 8), ("methods", 9), ("pinvoke", 1)):
        out = await _raw(server, action="dotnet", path="loop.dll",
                         category=category)
        assert out["summary"]["item_total"] == count
        assert out["coverage"]["status"] == \
            ("complete" if category == "pinvoke" else "partial")

    out = await _raw(server, action="dotnet", path="bad.dll")
    assert out["ok"] is False and out["error"]["kind"] == "pe_parse"
    assert "overlap" in out["error"]["error"]
    info = await _raw(server, action="info", path="bad.dll")
    assert info["ok"] is True and "overlap" in info["data"]["managed"]["problem"]

    for path, status in (("app.exe", "complete"), ("one.exe", "partial"),
                         ("aot.exe", "partial")):
        out = await _raw(server, action="dotnet", path=path, category="types")
        assert out["summary"]["item_total"] == 0
        assert out["coverage"]["status"] == status, path
        assert out["warnings"], path
    out = await _raw(server, action="dotnet", path="one.exe",
                     category="assemblies")
    assert out["coverage"]["status"] == "complete"
    assert out["summary"]["item_total"] == 1


async def test_native_code_verbs_warn_on_il(tmp_path, monkeypatch):
    pytest.importorskip("capstone")
    server = await _server(tmp_path, monkeypatch, {
        "il.dll": dotnet_pe(sample().build()),
        "r2r.dll": dotnet_pe(sample().build(), flags=4,
                             native=b"RTR\0" + bytes(60)),
        "ngen.dll": dotnet_pe(sample().build(), flags=4,
                              native=b"NGE\0" + bytes(60)),
        "mixed.dll": dotnet_pe(sample().build(), flags=0x10),
        "native.dll": native_pe(exports=["main"])})
    at = "0x1000"
    calls = [{"action": "funcs"}, {"action": "xrefs", "target": at},
             {"action": "cfg", "func": at}, {"action": "pseudo", "func": at},
             {"action": "disasm_func", "func": at}, {"action": "callgraph"},
             {"action": "paths", "func": at, "target": at}]
    for args in calls:
        for path, il in (("il.dll", True), ("r2r.dll", False),
                         ("ngen.dll", False), ("mixed.dll", False),
                         ("native.dll", False)):
            out = await _raw(server, path=path, **args)
            said = " ".join([*(out.get("warnings") or []),
                             str((out.get("error") or {}).get("hint"))])
            assert ("IL-only" in said) is il, (path, args, out)


class _Module(_RichFakeAgentClient):
    """One module in memory; reads that touch a hole fail."""

    data = b""
    holes: tuple[int, ...] = ()

    async def mem_modules(self, pid, kernel=False, *a, **kw):
        return [{"name": "app.dll", "path": r"C:\app\app.dll",
                 "base": 0x10000000, "size": len(self.data)}]

    async def mem_read(self, pid, addr, size, space="user", **kw):
        off = int(addr) - 0x10000000
        if any(off < h + 0x1000 and off + size > h for h in self.holes):
            raise RuntimeError("driver: DeviceIoControl gle=299")
        got = self.data[off:off + size]
        return (got, {}) if kw.get("want_meta") else got


async def _live(tmp_path, monkeypatch, client, module, pid, **args) -> dict:
    server = await _server(tmp_path, monkeypatch, {})
    monkeypatch.setattr("pry.session.AgentClient", client)
    token = CLIENT_ID.set("peer-A")
    try:
        await server.call_tool("target_manage", {"action": "connect"})
    finally:
        CLIENT_ID.reset(token)
    return await _raw(server, action="dotnet", module=module, pid=pid, **args)


async def test_live_module_with_holes(tmp_path, monkeypatch):
    m = sample()
    m.b(bytes(0x3000))                   # the metadata covers several pages
    data = dotnet_pe(m.build())
    want = load(data).summary()
    # .text ends at 0x2000, .rdata uses one byte of its page; behind .data
    # nothing is mapped: not one of these is a hole in the image
    end = pe.parse(data).sections[-1]
    end_page = (end.va + end.vsize + 0xFFF) & ~0xFFF

    class Gap(_Module):
        data = mapped(dotnet_pe(m.build())).ljust(end_page + 0x2000, b"\0")
        holes = (end_page, end_page + 0x1000)

    out = await _live(tmp_path / "a", monkeypatch, Gap, "app.dll", 1)
    assert out["coverage"]["status"] == "complete"
    assert out["data"]["mvid"] == want["mvid"]
    assert out["data"]["counts"] == want["counts"]

    class Heap(Gap):
        holes = (0x5000,)                # in the middle of #Blob

    out = await _live(tmp_path / "b", monkeypatch, Heap, "app.dll", 1)
    assert out["coverage"]["status"] == "partial"
    assert "memory_read_holes" in out["coverage"]["limits"]

    class Root(Gap):
        holes = (0x3000,)                # the .NET header and the tables

    out = await _live(tmp_path / "c", monkeypatch, Root, "app.dll", 1)
    assert out["ok"] is False and out["error"]["kind"] == "pe_parse"
    assert "could not be read from the process" in out["error"]["hint"]

    class Host(_Module):
        data = mapped(native_pe(bundle=0))
        holes = (0x3000,)                # where the marker is

    out = await _live(tmp_path / "d", monkeypatch, Host, "app.dll", 1)
    assert out["data"]["kind"] == "none"
    assert out["coverage"]["status"] == "unknown"


# ------------------------------------------- T2: against .NET's reflection --

JUDGE = r"""
param([string]$Path, [string]$Out)
$folder = Split-Path $Path
$find = [ResolveEventHandler]{ param($sender, $e)
  $file = Join-Path $folder ((New-Object Reflection.AssemblyName $e.Name).Name + '.dll')
  if (Test-Path $file) { return [Reflection.Assembly]::ReflectionOnlyLoadFrom($file) }
  return [Reflection.Assembly]::ReflectionOnlyLoad($e.Name) }
[AppDomain]::CurrentDomain.add_ReflectionOnlyAssemblyResolve($find)
$a = [Reflection.Assembly]::ReflectionOnlyLoadFrom($Path)
$all = [Reflection.BindingFlags]'Public,NonPublic,Static,Instance,DeclaredOnly'
$w = New-Object IO.StreamWriter $Out
$w.WriteLine("assembly`t" + $a.ManifestModule.ModuleVersionId + "`t" + $a.FullName)
$w.WriteLine("file`t" + $a.Location)
$methods = @($a.ManifestModule.GetMethods($all))
foreach ($t in $a.ManifestModule.GetTypes()) {   # not those of other files
  $w.WriteLine(("type`t0x{0:x8}`t{1}" -f $t.MetadataToken, $t.FullName))
  $methods += $t.GetMethods($all); $methods += $t.GetConstructors($all)
}
foreach ($m in $methods) { $w.WriteLine(("method`t0x{0:x8}`t{1}" -f $m.MetadataToken, $m.Name)) }
foreach ($r in $a.GetManifestResourceNames()) { $w.WriteLine("resource`t`t$r") }
foreach ($r in $a.GetReferencedAssemblies()) { $w.WriteLine("reference`t`t" + $r.FullName) }
$w.Close()
"""


def _full_name(row: dict) -> str:
    return (f"{row['name']}, Version={row['version']}, "
            f"Culture={row['culture']}, "
            f"PublicKeyToken={row['public_key_token'] or 'null'}")


async def test_the_search_that_found_nothing(tmp_path, monkeypatch):
    path = FRAMEWORK / "System.Windows.Forms.dll"
    if not path.is_file():
        pytest.skip(f"{path} is missing")
    server = await _server(tmp_path, monkeypatch,
                           {"forms.dll": path.read_bytes()})
    for text in ("TextBox.set_Text", "System.Windows.Forms.TextBox.set_Text"):
        out = await _raw(server, action="dotnet", path="forms.dll",
                         category="methods", filter=text)
        assert ("System.Windows.Forms.TextBox", "set_Text") in \
            [(r["type"], r["name"]) for r in out["data"]["items"]]


@pytest.mark.parametrize("name", [
    "System.Windows.Forms.dll", "mscorlib.dll", "System.EnterpriseServices.dll",
    "net48-x64", "net48-x86"])
def test_against_reflection(tmp_path, name):
    if sys.platform != "win32":
        pytest.skip("needs Windows PowerShell")
    path = FRAMEWORK / name if name.endswith(".dll") \
        else FIXTURES / name / "pry-clr-fixture.exe"
    if not path.is_file():
        pytest.skip(f"{path} is missing"
                    + ("" if name.endswith(".dll")
                       else ": run scripts/build_clr_fixture.ps1"))
    script, answer = tmp_path / "judge.ps1", tmp_path / "judge.txt"
    script.write_text(JUDGE, encoding="utf-8-sig")
    done = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
         str(script), "-Path", str(path), "-Out", str(answer)],
        capture_output=True, text=True, timeout=300)
    assert done.returncode == 0 and not done.stderr, done.stderr[:2000]
    said: dict[str, list[list[str]]] = {}
    for line in answer.read_text("utf-8").splitlines():
        what, *rest = line.split("\t")
        said.setdefault(what, []).append(rest)
    # reflection prefers a copy from the assembly cache: read the one it read
    net = load(Path(said["file"][0][0]).read_bytes())

    summary = net.summary()
    assert net.problems == []
    mvid, full = said["assembly"][0]
    own, *refs = net.listing("assemblies").rows
    assert (summary["mvid"], _full_name(own)) == (mvid, full)
    assert sorted(map(_full_name, refs)) == \
        sorted(r[1] for r in said.get("reference", []))
    assert names(net, "resources") == \
        [r[1] for r in said.get("resource", [])]

    types = {r["token"]: r["name"] for r in net.listing("types").rows}
    methods = {r["token"]: r["name"] for r in net.listing("methods").rows}
    assert len(types) == summary["counts"]["types"]
    assert len(methods) == summary["counts"]["methods"]
    # Rows of the file that GetTypes() leaves out: <Module>, which holds
    # global functions and is no real type, and in mscorlib the runtime's own
    # __TransparentProxy, which it hides together with its constructor.
    hidden_types, hidden_methods = {"<Module>"}, set()
    if name == "mscorlib.dll":
        hidden_types.add("System.Runtime.Remoting.Proxies.__TransparentProxy")
        hidden_methods.add(".ctor")
    theirs = {token: _unescape(n) for token, n in said["type"]}
    assert {n for t, n in types.items() if t not in theirs} == hidden_types
    assert theirs == {t: n for t, n in types.items() if t in theirs}
    theirs = {token: n for token, n in said["method"]}
    missing = {t: n for t, n in methods.items() if t not in theirs}
    assert set(missing.values()) == hidden_methods
    assert len(missing) == len(hidden_methods)
    assert theirs == {t: n for t, n in methods.items() if t in theirs}


def _unescape(name: str) -> str:
    """Reflection puts a backslash before ``,+[]&*\\`` inside a name."""
    out, i = "", 0
    while i < len(name):
        i += name[i] == "\\"
        out += name[i]
        i += 1
    return out


# -------------------------------------------- T2: running process and file --

@pytest.mark.parametrize("variant, module", [
    ("net48-x64", "pry-clr-fixture.exe"), ("net48-x86", "pry-clr-fixture.exe"),
    ("net10-x64", "pry-clr-fixture.dll"), ("net10-x86", "pry-clr-fixture.dll"),
    ("net10-x64", "pry-clr-fixture.exe"),
    ("net10-x64", "System.Private.CoreLib.dll"),
    ("net10-x64-single", "pry-clr-fixture.exe")])
async def test_live_module_equals_its_file(tmp_path, monkeypatch, variant,
                                           module):
    program = FIXTURES / variant / "pry-clr-fixture.exe"
    if sys.platform != "win32" or not program.is_file():
        pytest.skip(f"{program} is missing: run scripts/build_clr_fixture.ps1")
    from mem._heap_target import RpmClient
    process = subprocess.Popen(
        [str(program), "--widgets", "10"], stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        pid = json.loads(process.stdout.readline())["pid"]
        reader = RpmClient(pid)

        class Client(_RichFakeAgentClient):
            async def mem_modules(self, pid, kernel=False, *a, **kw):
                return await reader.mem_modules(pid)

            async def mem_read(self, pid, addr, size, space="user", **kw):
                got = await reader.mem_read(pid, int(addr), int(size), space)
                return (got, {}) if kw.get("want_meta") else got

        live = await _live(tmp_path, monkeypatch, Client, module, pid)
        reader.close()
    finally:
        try:
            process.communicate(b"\n", timeout=20)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
    assert live["ok"] is True, live
    server = await _server(tmp_path / "file", monkeypatch, {
        "it.bin": (program.parent / module).read_bytes()})
    file = await _raw(server, action="dotnet", path="it.bin")
    assert live["data"] == file["data"]
    assert live["coverage"] == file["coverage"]
    assert live["coverage"]["status"] == "complete"
    assert file["data"]["kind"] == {
        "net48-x64": "il", "net48-x86": "il", "net10-x86": "il",
        "net10-x64-single": "single_file"}.get(variant) or {
        "pry-clr-fixture.dll": "il", "pry-clr-fixture.exe": "apphost",
        "System.Private.CoreLib.dll": "readytorun"}[module]


def test_a_real_single_file_app():
    path = FIXTURES / "net10-x64-single" / "pry-clr-fixture.exe"
    if not path.is_file():
        pytest.skip(f"{path} is missing: run scripts/build_clr_fixture.ps1")
    data = path.read_bytes()
    net = load(data)
    summary = net.summary()
    assert summary["kind"] == "single_file" and net.problems == []
    assert 0 < summary["bundle_header_offset"] < len(data)
    files = {r["name"]: r for r in net.listing("assemblies").rows}
    row = files["pry-clr-fixture.dll"]
    assert row["type"] == "assembly" and "compressed_size" not in row
    inside = load(data[row["file_offset"]:][:row["size"]])
    assert inside.summary()["assembly"]["name"] == "pry-clr-fixture"
    # the same program that was not bundled
    plain = FIXTURES / "net10-x64" / "pry-clr-fixture.dll"
    if plain.is_file():
        assert names(inside, "types") == names(load(plain.read_bytes()),
                                               "types")
