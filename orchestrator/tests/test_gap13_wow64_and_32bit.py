"""Item 13 — 32-bit (WOW64) targets, end to end.

The session that produced this ran four escalating payloads into a
32-bit steamservice.exe — down to a 6-byte ``mov eax,0x1337; ret`` that
cannot fault and decodes identically in either mode — and every one came
back with six ``ok: true`` steps and then ``ok: false`` /
``"unknown error"`` / ``kind: "unknown"`` / ``class: "internal"``. The
blob had never executed.

Diagnosed here, with the fixes each one gets:

* **The agent refused, and the orchestrator threw the reason away.**
  ``CallUser`` has refused every WOW64 pid since the repo's first commit
  (``git log -S "WOW64 pid not supported"`` → ``0f8a828``), and
  ``call_function`` delivers that message as ``r["error"]``. ``inject``
  stamped its call step ``ok`` from ``timed_out`` alone and built an
  envelope with ``ok: false`` and **no kind and no error**, which the
  builder renders as "unknown error" / internal. Fixed: the call step
  reflects the agent's own ``ok`` and its message is the error, with a
  classified kind.
* **A 32-bit target can be served.** The marshalling stub is x64 code,
  but ``direct_entry`` starts the thread at the blob itself and the
  WOW64 layer brings it up in 32-bit mode — so the stub path is refused
  with ``wow64_unsupported`` and direct_entry is allowed
  (``inject_version >= 2``). The refusal happens BEFORE the first
  allocation.
* **Live 32-bit modules parse.** The agent's PE walker accepted PE32+
  only, so ``exports`` on a WOW64 module failed "not PE32+" as an
  internal error; the orchestrator now classifies that walk's failures.
* **``module!export`` resolves off the live image** instead of demanding
  a downloaded artifact.
* **ROP decoding follows the image width**, and the x64-only emulated
  validator refuses a 32-bit image instead of answering about
  instructions it never ran.

Live WOW64 verification needs an agent rebuild + redeploy to the lab and
is NOT covered here — see the report.
"""
from __future__ import annotations

import json
import struct
from typing import Any

import _pefixture as fx
import pytest

from pry.mcp._envelope import envelope_from_result
from pry.mcp._error_class import classify
from pry.mcp.error_maps import KNOWN_KINDS
from pry.mcp.tools.mem import inject as I
from pry.mcp.tools.mem import probes as P

SYSWOW64 = "C:\\Windows\\SysWOW64\\"
SYSTEM32 = "C:\\Windows\\System32\\"


class _Client:
    """Minimal inject fake: records every primitive, lets the call step
    answer whatever the test needs."""

    def __init__(self, *, wow64=False, modules=None, inject_version=2,
                 call=None, module_error=None):
        self.calls: list[tuple] = []
        self._inject_version = inject_version
        self._call = call if call is not None else {
            "ok": True, "exit_code": 0x1337, "return_value": 0,
            "last_error": 0, "timed_out": False, "exception": False,
            "thread_tid": 4242, "stub_va": 0}
        self._module_error = module_error
        if modules is not None:
            self._modules = modules
        else:
            root = SYSWOW64 if wow64 else SYSTEM32
            self._modules = [
                {"name": "ntdll.dll", "path": SYSTEM32 + "ntdll.dll",
                 "base": 0x7FFE0000000, "size": 0x200000},
                {"name": "kernel32.dll", "path": root + "kernel32.dll",
                 "base": 0x76330000, "size": 0x100000},
            ]

    async def status(self):
        return {"inject_version": self._inject_version,
                "agent_version": "0.0.2+test"}

    async def mem_modules(self, pid, kernel=False, **_kw):
        self.calls.append(("modules", pid))
        if self._module_error:
            raise RuntimeError(self._module_error)
        return list(self._modules)

    async def verify_mitigations(self, pids, **_kw):
        self.calls.append(("mitigations", tuple(pids)))
        return {"ok": True, "rows": [{"pid": pids[0], "dynamic_code": {}}]}

    async def mem_alloc(self, pid, size, protect, kernel):
        self.calls.append(("alloc", pid, size, protect, kernel))
        return 0x1F2C0000

    async def mem_write(self, pid, address, data, *a, **kw):
        self.calls.append(("write", pid, address, len(data)))
        return {"written_bytes": len(data)}

    async def mem_protect(self, pid, address, size, protect):
        self.calls.append(("protect", pid, address, size, protect))
        return {"old_protect": 0x04}

    async def mem_free(self, pid, address, kernel):
        self.calls.append(("free", pid, address, kernel))
        return {"ok": True}

    async def call_function(self, **kw):
        self.calls.append(("call", kw.get("target_va"), kw.get("flags")))
        return dict(self._call)

    def names(self):
        return [c[0] for c in self.calls]


class _Ctx:
    class cfg:
        class security:
            allow_function_call = True

        @staticmethod
        def spill_dir():
            import pathlib
            import tempfile
            return pathlib.Path(tempfile.mkdtemp())


async def _inject(c, **kw) -> dict:
    kw.setdefault("pid", 10196)
    # b8 37 13 00 00 c3 — mov eax,0x1337; ret. The session's conclusive
    # probe: 6 bytes, identical in x86 and x64, cannot fault.
    kw.setdefault("data_hex", "b837130000c3")
    return json.loads(await I.handle_inject(_Ctx(), c, **kw))


def _envelope(body: dict) -> dict:
    """What the operator actually sees — the handler dict through the
    envelope builder."""
    return envelope_from_result(dict(body), tool="memory_manage",
                                action="inject")


# ------------------------------------ the agent's error is the error ----


async def test_refusal_is_never_unknown_error():
    """The reported shape, exactly: all steps ok then a generic internal
    error. The agent's own words must come through with a real kind."""
    msg = "call: WOW64 pid not supported (x64-stub)"
    c = _Client(call={"ok": False, "error": msg, "exit_code": 0,
                      "timed_out": False, "exception": False,
                      "thread_tid": 0, "return_value": 0})
    body = await _inject(c, direct_entry=True)
    assert body["ok"] is False
    assert msg in body["error"]
    assert body["kind"] == "wow64_unsupported"

    env = _envelope(body)
    assert env["ok"] is False
    assert env["error"]["kind"] == "wow64_unsupported"
    # _guard stamps class/retryable from the kind on the way out.
    assert classify(env["error"]["kind"]) == ("unavailable", False)
    assert "unknown error" not in json.dumps(env)


async def test_refused_call_step_is_not_marked_ok():
    """It used to stamp itself ok because it only looked at timed_out."""
    c = _Client(call={"ok": False, "error": "call: OpenProcess (5) denied",
                      "timed_out": False, "exception": False})
    body = await _inject(c)
    call_step = next(s for s in body["steps"] if s["step"] == "call")
    assert call_step["ok"] is False
    assert "OpenProcess" in call_step["error"]
    assert body["kind"] == "call_failed"
    assert "OpenProcess" in body["error"]
    # ...and the page does not leak behind the refusal.
    assert body["freed"] is True
    assert "free" in c.names()


@pytest.mark.parametrize("err, kind", [
    ("call: WOW64 pid: the stub is x64 code", "wow64_unsupported"),
    ("call: target not executable (0)", "call_failed"),
    ("call: direct_entry takes at most 1 arg (bare thread start)",
     "bad_arg"),
    ("call: CreateRemoteThread (direct) (87) bad parameter", "call_failed"),
])
async def test_refusals_are_classified(err, kind):
    c = _Client(call={"ok": False, "error": err, "timed_out": False})
    body = await _inject(c)
    assert body["kind"] == kind, body
    assert err in body["error"]


async def test_timeout_also_carries_a_kind():
    """ok=false with no kind was the same hole for a timed-out call."""
    c = _Client(call={"ok": True, "timed_out": True, "exception": False,
                      "thread_tid": 991, "exit_code": 0, "killed": False})
    body = await _inject(c, timeout_ms=1500)
    assert body["ok"] is False
    assert body["kind"] == "wait_timeout"
    assert "1500" in body["error"]
    env = _envelope(body)
    assert env["error"]["kind"] == "wait_timeout"
    assert classify(env["error"]["kind"]) == ("transient", True)
    # The live-thread hint survives into the error block.
    assert "STILL RUNNING" in env["error"]["hint"]


# ---------------------------------------------- the WOW64 preflight ----


async def test_wow64_kind_is_registered():
    assert "wow64_unsupported" in KNOWN_KINDS
    assert classify("wow64_unsupported") == ("unavailable", False)


async def test_wow64_stub_path_refused_before_any_allocation():
    c = _Client(wow64=True)
    body = await _inject(c, direct_entry=False)
    assert body["ok"] is False
    assert body["kind"] == "wow64_unsupported"
    assert "options={'direct_entry': true}" in body["hint"]
    # Nothing was mutated in the target — the whole point of a preflight.
    assert "alloc" not in c.names()
    assert c.names() == ["modules"]


async def test_wow64_on_an_old_agent_names_the_rebuild():
    c = _Client(wow64=True, inject_version=1)
    body = await _inject(c, direct_entry=True)
    assert body["kind"] == "wow64_unsupported"
    assert "inject_version=1" in body["error"]
    assert "redeploy" in body["hint"]
    assert "alloc" not in c.names()


async def test_wow64_direct_entry_runs_and_warns():
    """The shape that works: one arg, thread starts at 32-bit code."""
    c = _Client(wow64=True, inject_version=2)
    body = await _inject(c, direct_entry=True, arg=0x200000)
    assert body["ok"] is True, body
    assert body["wow64"] is True
    assert body["direct_entry"] is True
    assert body["stub_used"] is False
    assert body["exit_code"] == 0x1337
    assert any("WOW64" in w and "32-bit code" in w
               for w in body["warnings"]), body["warnings"]
    assert c.names() == ["modules", "mitigations", "alloc", "write",
                         "protect", "call", "free"]


async def test_non_wow64_is_unaffected():
    c = _Client(wow64=False)
    body = await _inject(c, direct_entry=True)
    assert body["ok"] is True, body
    assert body["wow64"] is False
    assert not any("WOW64" in w for w in body.get("warnings", []))


async def test_unknown_wow64_proceeds_with_a_warning():
    """A failed probe must never be read as "64-bit" — proceed and let
    the agent be the backstop, but say the verdict is unknown."""
    c = _Client(module_error="Modules: access denied (5)")
    body = await _inject(c, direct_entry=True)
    assert body["ok"] is True, body
    assert body["wow64"] is None
    assert any("could not tell whether the target is WOW64" in w
               for w in body["warnings"]), body["warnings"]
    step = next(s for s in body["steps"] if s["step"] == "wow64")
    assert step["wow64"] is None
    assert "access denied" in step["detail"]


async def test_wow64_detection_reads_the_module_paths():
    assert await I._is_wow64(_Client(wow64=True), 1) == (
        True, "kernel32.dll is under SysWOW64")
    ok, how = await I._is_wow64(_Client(wow64=False), 1)
    assert ok is False and "SysWOW64" in how
    unknown, how = await I._is_wow64(_Client(modules=[]), 1)
    assert unknown is None and "empty" in how


# ------------------------------- live 32-bit module walk (bug 2) ----


@pytest.mark.parametrize("msg, kind, needle", [
    ("parse exports failed: not PE32+", "pe_parse", "dump_module"),
    ("parse imports failed: unknown optional-header magic 0x010b",
     "pe_parse", "dump_module"),
    ("module 'nope.dll' not found in pid 10196", "module_not_found",
     "action='list'"),
    ("parse exports failed: read DOS header", "pe_parse", "paged out"),
    ("Modules: ReadProcessMemory failed (299)", "read_failed", ""),
])
def test_pe_walk_failures_are_classified(msg, kind, needle):
    """"not PE32+" is a fact about the target, not an internal error."""
    out = P._pe_walk_error("exports", "KERNEL32.DLL", 10196, msg)
    assert out["kind"] == kind, out
    assert msg in out["error"]
    assert out["module"] == "KERNEL32.DLL"
    if needle:
        assert needle in out["hint"], out
    cls, retryable = classify(kind)
    assert cls != "internal"
    assert retryable is False


class _ExpFake:
    """Fake for the exports/imports probes."""

    def __init__(self, *, error=None, rows=None):
        self._error = error
        self._rows = rows or []

    async def mem_exports(self, pid, module, kernel=False, **_kw):
        if self._error:
            raise RuntimeError(self._error)
        return list(self._rows)

    async def mem_imports(self, pid, module, kernel=False, **_kw):
        if self._error:
            raise RuntimeError(self._error)
        return list(self._rows)


class _PCtx:
    class cfg:
        @staticmethod
        def mcp_max_items():
            return 500


async def test_exports_on_a_32bit_module_is_not_internal():
    body = json.loads(await P.handle_exports(
        _PCtx(), _ExpFake(error="parse exports failed: not PE32+"),
        pid=10196, module="KERNEL32.DLL", name="", kernel_lookup=False,
        filter="", summary=False, fields=None, limit=0, offset=0,
        max_results=0))
    assert body["ok"] is False
    assert body["kind"] == "pe_parse"
    env = envelope_from_result(dict(body), tool="memory_manage",
                              action="exports")
    assert classify(env["error"]["kind"])[0] != "internal"


async def test_imports_shares_the_classification():
    body = json.loads(await P.handle_imports(
        _PCtx(), _ExpFake(error="parse imports failed: not PE32+"),
        pid=10196, module="KERNEL32.DLL", name="", kernel_lookup=False,
        filter="", summary=False, fields=None, limit=0, offset=0,
        max_results=0))
    assert body["kind"] == "pe_parse"


# --------------------------- module!export off the live image (bug 3) ----


class _ResolveFake:
    def __init__(self, *, exports=None, export_error=None):
        self._exports = exports if exports is not None else [
            {"name": "LoadLibraryA", "rva": 0x1F70, "ordinal": 657,
             "forwarder": ""},
            {"name": "AcquireSRWLockShared", "rva": 0x2000,
             "ordinal": 12, "forwarder": "ntdll.RtlAcquireSRWLockShared"},
        ]
        self._export_error = export_error

    async def mem_modules(self, pid, kernel=False, **_kw):
        return [{"name": "kernel32.dll",
                 "path": SYSWOW64 + "kernel32.dll",
                 "base": 0x76330000, "size": 0x100000}]

    async def mem_exports(self, pid, module, kernel=False, **_kw):
        if self._export_error:
            raise RuntimeError(self._export_error)
        return list(self._exports)


class _RCtx:
    class cfg:
        @staticmethod
        def artifacts_dir():
            import pathlib
            import tempfile
            return pathlib.Path(tempfile.mkdtemp())

        @staticmethod
        def pdb_cache_dir():
            import pathlib
            import tempfile
            return pathlib.Path(tempfile.mkdtemp())

        class symbols:
            allow_download = False
            servers = None


async def _resolve(c, value: str, **kw) -> dict:
    from pry.mcp.tools.mem import resolve as R
    kw.setdefault("pid", 10196)
    kw.setdefault("address", 0)
    kw.setdefault("module", "")
    kw.setdefault("space", "user")
    kw.setdefault("kernel", False)
    kw.setdefault("path", "")
    return json.loads(await R.handle_resolve(_RCtx(), c, value=value, **kw))


async def test_live_export_resolves_without_a_local_image():
    """The refusal that made no sense: the module is mapped right there."""
    body = await _resolve(_ResolveFake(), "kernel32!LoadLibraryA")
    assert body["ok"] is True, body
    assert body["va"] in (0x76331F70, hex(0x76331F70))
    assert body["symbol_source"] == "export"
    assert body["resolved_from"] == "module!export (live image)"
    assert any("EXPORT TABLE" in w for w in body["warnings"])


async def test_live_export_resolve_honours_an_addend():
    body = await _resolve(_ResolveFake(), "kernel32!LoadLibraryA+0x10")
    assert body["va"] in (0x76331F80, hex(0x76331F80))
    assert body["addend"] in (0x10, "0x10")


async def test_live_export_flags_a_forwarder():
    body = await _resolve(_ResolveFake(),
                          "kernel32!AcquireSRWLockShared")
    assert body["ok"] is True, body
    assert body["forwarder"] == "ntdll.RtlAcquireSRWLockShared"
    assert any("FORWARDER" in w for w in body["warnings"])


async def test_internal_symbol_names_both_paths():
    body = await _resolve(_ResolveFake(), "kernel32!SomeInternalThing")
    assert body["ok"] is False
    assert body["kind"] == "symbol_not_found"
    assert "not an export" in body["error"]
    assert "dump_module" in body["hint"]
    assert "symbols_manage" in body["hint"]


async def test_export_walk_failure_is_reported_with_the_raw_remedy():
    body = await _resolve(
        _ResolveFake(export_error="parse exports failed: not PE32+"),
        "kernel32!LoadLibraryA")
    assert body["ok"] is False
    assert body["kind"] == "module_not_found"
    assert "not PE32+" in body["error"]
    assert "action='exports'" in body["hint"]


# ----------------------------------- ROP decoder width (bug 4) ----


def _x86_pe(code: bytes) -> bytes:
    """The x64 fixture rewritten to a PE32 i386 header — enough for the
    width decision (machine + optional-header magic)."""
    data = bytearray(fx.build_pe(code=code))
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<H", data, nt + 4, 0x014C)    # Machine = i386
    struct.pack_into("<H", data, nt + 24, 0x10B)    # PE32 magic
    return bytes(data)


def _view(data: bytes):
    from pry.analysis import pe as _pe
    from pry.analysis.engine import ImageView
    return ImageView(_pe.parse(data, layout="file"))


def test_gadget_scan_decodes_at_the_image_width():
    """0x40 is `inc eax` in x86 and a REX prefix in x64, so the same two
    bytes are two instructions or one depending on the mode. Decoding a
    pe32 image as x64 produced plausible-looking, wrong gadgets."""
    from pry.analysis import rop as _rop
    code = b"\x40\xc3" + b"\x90" * 8          # inc eax ; ret
    v32 = _view(_x86_pe(code))
    v64 = _view(fx.build_pe(code=code))
    assert (v32.bits, v64.bits) == (32, 64)

    rows32 = _rop.query(_rop.build_index(v32))
    rows64 = _rop.query(_rop.build_index(v64))
    text32 = " | ".join(r.get("text", "") for r in rows32)
    text64 = " | ".join(r.get("text", "") for r in rows64)
    assert "inc eax" in text32, text32
    assert "inc eax" not in text64, text64


def test_gadget_emulation_refuses_a_32bit_image():
    """Decoding follows the image; EMULATING does not, and a confident
    verdict about instructions that were never run is worse than a
    refusal."""
    from pry.analysis import rop_emu as _remu
    v32 = _view(_x86_pe(b"\x40\xc3" + b"\x90" * 8))
    with pytest.raises(ValueError, match="x64-only"):
        _remu.validate_chain(v32, [fx.IMAGE_BASE + fx.TEXT_RVA])


async def test_chain_check_surfaces_not_supported(tmp_path):
    """...and the tool layer classifies it as unavailable, not bad_arg:
    the caller cannot fix it by rewording the call."""
    from pry.mcp.tools import bin_engine as _be
    v32 = _view(_x86_pe(b"\x40\xc3" + b"\x90" * 8))

    class _C:
        class cfg:
            @staticmethod
            def mcp_max_items():
                return 500

    body = json.loads(_be._rop_dispatch(
        _C(), v32, "chain_check", b"", fx.IMAGE_BASE,
        list_kw={"tool": "bin_manage", "action": "chain_check",
                 "limit": 0, "offset": 0, "fields": (), "filter": "",
                 "summary": False, "global_cap": 500},
        target="", chain=[fx.IMAGE_BASE + fx.TEXT_RVA], expected_json="",
        ending="", category="", reg="", bad_bytes="", max_len=0,
        max_gadget_bytes=0, scan_budget=0, unique=False, refresh=False))
    assert body["ok"] is False
    assert body["kind"] == "not_supported"
    assert classify("not_supported")[0] == "unavailable"


# ------------------------------- yara rule_path containment (bug 5) ----


async def test_yara_rule_path_is_contained(tmp_path, monkeypatch):
    """A rule file is read from artifacts/, never from an arbitrary host
    path: compile errors echo the rule text back, which would make
    rule_path a general local-file read primitive."""
    from test_gap10_yara_engine import _call, _server
    outside = tmp_path / "outside.yar"
    outside.write_text("rule x { strings: $a = { 55 } condition: $a }",
                       encoding="utf-8")
    server = await _server(tmp_path, monkeypatch)
    body = await _call(server, "file_manage", {
        "action": "yara", "remote_path": r"C:\x.sys",
        "rule_path": str(outside)})
    assert body["ok"] is False
    assert body["kind"] == "bad_arg"
    assert "under artifacts/" in body["error"]
    assert "ingest" in body["hint"]


async def test_yara_rule_path_under_artifacts_works(tmp_path, monkeypatch):
    from test_gap10_yara_engine import _call, _server
    server = await _server(tmp_path, monkeypatch)
    rule = tmp_path / "artifacts" / "prologue.yar"
    rule.write_text(
        "rule p { strings: $a = { 55 8B EC 83 EC ?? 53 56 } "
        "condition: $a }", encoding="utf-8")
    body = await _call(server, "file_manage", {
        "action": "yara", "remote_path": r"C:\x.sys",
        "rule_path": "prologue.yar"})
    assert body["ok"] is True, body
    assert body["count"] == 1
    assert body["engine"]


def test_no_unknown_kind_is_introduced():
    """Every kind this file asserts on is registered."""
    for kind in ("wow64_unsupported", "call_failed", "wait_timeout",
                 "pe_parse", "module_not_found", "symbol_not_found",
                 "read_failed", "not_supported", "bad_arg"):
        assert kind in KNOWN_KINDS, kind
        assert classify(kind)[0] != "internal", kind


_ = Any  # typing import kept for the fakes' signatures
