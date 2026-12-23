"""Review fixes: static analysis, emulation, IDA/Ghidra lifecycle verbs,
crash-dump driver rows and the child-window walk.

Each block pins an answer that used to look complete (or successful) when
it was not.
"""
from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import struct
import sys
import threading

import _pebuild
import _pefixture as fx
import pytest
import test_bin_memory_salvage as salv
from _multi_fakes import _build_ctx_and_server

from pry.caller import CLIENT_ID
from pry.mcp.tools import bin_engine as _be

#: the fixture PE: ``call .text+0x10; ret; int3…; pop rax; ret``
_CODE = (b"\xE8" + struct.pack("<i", 0x10 - 5) + b"\xC3"
         + b"\xCC" * (0x10 - 6) + b"\x58\xC3")
_TEXT_VA = fx.IMAGE_BASE + fx.TEXT_RVA


async def _raw(server, tool: str, args: dict) -> dict:
    """The full envelope (coverage / warnings live beside ``data``)."""
    token = CLIENT_ID.set("peer-review")
    try:
        result = await server.call_tool(tool, args)
    finally:
        CLIENT_ID.reset(token)
    body = getattr(result, "structured_content", None)
    if body is None:
        text = result.content[0].text if result.content else ""
        body = json.loads(text) if text else {}
    return body


def _flat(body: dict) -> dict:
    out: dict = {}
    if isinstance(body.get("data"), dict):
        out.update(body["data"])
    if isinstance(body.get("error"), dict):
        out.update(body["error"])
    out["ok"] = body.get("ok")
    return out


async def _call(server, tool: str, args: dict) -> dict:
    return _flat(await _raw(server, tool, args))


def _fixture_pe() -> bytes:
    return fx.build_pe(code=_CODE,
                       imports={"KERNEL32.dll": ["CreateFileW"]},
                       exports={"DrvMain": fx.TEXT_RVA})


@pytest.fixture(autouse=True)
def _clean_bin_state():
    def _reset():
        _be._AJOBS.clear()
        _be._ANALYSIS_CACHE.clear()
        _be._GADGET_CACHE.clear()
        _be._AJOB_SEQ[0] = 0
    _reset()
    yield
    _reset()


async def _bin_server(tmp_path, monkeypatch):
    pytest.importorskip("capstone")
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    art = tmp_path / "artifacts"
    (art / "fix.sys").write_bytes(_fixture_pe())
    return ctx, server, art


async def _wait_ready(server, job_id: str) -> None:
    for _ in range(400):
        st = await _call(server, "bin_manage", {"action": "analyze_status",
                                                "job_id": job_id})
        if st["status"] != "running":
            assert st["status"] == "ready", st
            return
        await asyncio.sleep(0.01)
    raise AssertionError("analysis job never finished")


# ------------------------------------------------ 1: refresh=true ----

_FUNCS = {"action": "funcs", "path": "fix.sys"}


async def test_refresh_on_a_small_image_answers_in_the_same_call(
        tmp_path, monkeypatch):
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    out = await _call(server, "bin_manage", {**_FUNCS, "refresh": True})
    assert out["ok"] is True and out.get("items"), out
    assert out["cached"] is False
    assert not _be._AJOBS


async def test_refresh_reissue_instruction_works_when_followed(
        tmp_path, monkeypatch):
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    monkeypatch.setattr(_be, "_ENGINE_SYNC_MAX", 0)
    first = await _call(server, "bin_manage", {**_FUNCS, "refresh": True})
    assert first["analyze_id"] == "a0001", first
    assert "WITHOUT refresh=true" in first["hint"]
    await _wait_ready(server, "a0001")
    out = await _call(server, "bin_manage", _FUNCS)
    assert out["ok"] is True and out.get("items"), out
    assert list(_be._AJOBS) == ["a0001"]


async def test_repeated_refresh_joins_the_rebuild_and_hides_the_stale_one(
        tmp_path, monkeypatch):
    from pry.analysis import engine as _eng
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    monkeypatch.setattr(_be, "_ENGINE_SYNC_MAX", 0)
    started = await _call(server, "bin_manage", _FUNCS)
    await _wait_ready(server, started["analyze_id"])
    assert (await _call(server, "bin_manage", _FUNCS)).get("items")

    gate = threading.Event()
    real = _eng.Engine.analyze

    def _slow(self, *a, **kw):
        gate.wait(10)
        return real(self, *a, **kw)

    monkeypatch.setattr(_eng.Engine, "analyze", _slow)
    try:
        one = await _call(server, "bin_manage", {**_FUNCS, "refresh": True})
        two = await _call(server, "bin_manage", {**_FUNCS, "refresh": True})
        assert one["analyze_id"] == two["analyze_id"] == "a0002", (one, two)
        # Without refresh=, the pre-refresh inventory must not come back
        # while its replacement is still building.
        plain = await _call(server, "bin_manage", _FUNCS)
        assert plain.get("kind") != "funcs" and "items" not in plain, plain
        assert plain["analyze_id"] == "a0002"
    finally:
        gate.set()
    await _wait_ready(server, "a0002")
    assert (await _call(server, "bin_manage", _FUNCS)).get("items")
    assert list(_be._AJOBS) == ["a0001", "a0002"]


async def test_lost_result_hint_says_to_repeat_without_refresh(
        tmp_path, monkeypatch):
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    monkeypatch.setattr(_be, "_ENGINE_SYNC_MAX", 0)
    started = await _call(server, "bin_manage", _FUNCS)
    await _wait_ready(server, started["analyze_id"])
    _be._ANALYSIS_CACHE.clear()
    _be._AJOBS["a0001"]["analysis"] = None
    out = await _call(server, "bin_manage", _FUNCS)
    assert out["kind"] == "analysis_incomplete", out
    assert "refresh=true" in out["hint"]
    assert "WITHOUT refresh=true" in out["hint"]
    st = await _call(server, "bin_manage", {"action": "analyze_status",
                                            "job_id": "a0001"})
    assert "WITHOUT refresh=true" in st["hint"]


async def test_truncated_miss_hint_does_not_ask_for_refresh(
        tmp_path, monkeypatch):
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    out = await _call(server, "bin_manage", {
        "action": "cfg", "path": "fix.sys", "func": "NoSuchFunction",
        "max_instructions": 1})
    assert out["kind"] == "analysis_incomplete", out
    assert "max_instructions=" in out["hint"]
    assert "refresh=true" not in out["hint"]


# ------------------------------------------- 2: partial is labelled ----

def _string_blob(n_ascii: int) -> bytes:
    return (b"".join(b"s%05dxx\x00" % i for i in range(n_ascii))
            + b"\x00" * (len(b"".join(b"s%05dxx\x00" % i
                                      for i in range(n_ascii))) & 1)
            + "secretwidestring".encode("utf-16le") + b"\x00\x00")


def test_find_strings_shares_the_cap_between_encodings():
    from pry.analysis import extract as ex
    data = _string_blob(50)
    stats: dict = {}
    rows = ex.find_strings(data, cap=10, stats=stats)
    assert len(rows) == 10 and stats["capped"] is True
    assert any(r["kind"] == "utf16" for r in rows)
    stats = {}
    assert len(ex.find_strings(data, cap=51, stats=stats)) == 51
    assert stats["capped"] is False


async def test_strings_filter_finds_a_string_past_the_cap(
        tmp_path, monkeypatch):
    _ctx, server, art = await _bin_server(tmp_path, monkeypatch)
    (art / "blob.bin").write_bytes(_string_blob(20001))
    for needle, kind in (("secretwidestring", "utf16"),
                         ("s20000xx", "ascii")):
        body = await _raw(server, "bin_manage", {
            "action": "strings", "path": "blob.bin", "filter": needle})
        rows = body["data"]["items"]
        assert [r["kind"] for r in rows] == [kind], body
        assert (body.get("coverage") or {}).get("status") != "partial"


async def test_strings_cap_is_reported(tmp_path, monkeypatch):
    _ctx, server, art = await _bin_server(tmp_path, monkeypatch)
    (art / "blob.bin").write_bytes(_string_blob(20001))
    body = await _raw(server, "bin_manage", {
        "action": "strings", "path": "blob.bin"})
    assert body["coverage"]["status"] == "partial", body.get("coverage")
    assert "string_cap" in body["coverage"]["limits"]
    assert any("filter=" in w for w in body["warnings"])
    assert body["data"]["truncated"] is True


@pytest.mark.parametrize("args", [
    {"action": "strings"},
    {"action": "pattern_scan", "pattern": "58 C3"},
])
async def test_memory_holes_are_reported(tmp_path, monkeypatch, args):
    pytest.importorskip("capstone")
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    monkeypatch.setattr("pry.session.AgentClient", salv._HoledMemFake)
    await _call(server, "target_manage", {"action": "connect"})
    body = await _raw(server, "bin_manage", {
        **args, "source": "memory", "module": "holed.sys", "kernel": True})
    assert body["ok"] is True, body
    assert body["coverage"]["status"] == "partial", body.get("coverage")
    assert "memory_read_holes" in body["coverage"]["limits"]
    assert body["data"]["salvage"]["holes"], body["data"]
    assert any("zero-filled" in w for w in body["warnings"])


@pytest.mark.parametrize("args", [
    {"action": "funcs"},
    {"action": "xrefs", "target": hex(_TEXT_VA + 0x10)},
    {"action": "callgraph"},
    {"action": "cfg", "func": hex(_TEXT_VA)},
    {"action": "disasm_func", "func": hex(_TEXT_VA)},
    {"action": "paths", "target": hex(_TEXT_VA + 0x10)},
    {"action": "pseudo", "func": hex(_TEXT_VA)},
    {"action": "irp_surface"},
    {"action": "ioctl_surface"},
    {"action": "audit"},
    {"action": "diff", "compare_path": "fix.sys"},
])
async def test_truncated_inventory_is_labelled(tmp_path, monkeypatch, args):
    from pry.analysis import engine as _eng
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    if args["action"] == "diff":
        monkeypatch.setattr(_eng, "ANALYSIS_BUDGET", 1)
    body = await _raw(server, "bin_manage", {
        "path": "fix.sys", "max_instructions": 1, **args})
    assert body["ok"] is True, body
    assert body["coverage"]["status"] == "partial", body.get("coverage")
    assert "instruction_budget" in body["coverage"]["limits"]
    assert any("PARTIAL" in w for w in body["warnings"]), body


async def test_complete_inventory_carries_no_warning(tmp_path, monkeypatch):
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    for action in ("funcs", "callgraph"):
        body = await _raw(server, "bin_manage", {"action": action,
                                                 "path": "fix.sys"})
        assert not body.get("warnings"), body
        assert (body.get("coverage") or {}).get("status") != "partial"


async def test_single_function_mode_labels_its_truncation(
        tmp_path, monkeypatch):
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    monkeypatch.setattr(_be, "_ENGINE_SYNC_MAX", 0)
    # two blocks, so a budget of 1 stops the walk between them
    (_art / "two.sys").write_bytes(fx.build_pe(
        code=b"\x85\xc9\x74\x01\xc3\xc3", exports={"DrvMain": fx.TEXT_RVA}))
    body = await _raw(server, "bin_manage", {
        "action": "cfg", "path": "two.sys", "func": hex(_TEXT_VA),
        "max_instructions": 1})
    assert body["data"]["mode"] == "single_function", body
    assert body["coverage"]["status"] == "partial", body


async def test_truncated_gadget_scan_is_labelled(tmp_path, monkeypatch):
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    body = await _raw(server, "bin_manage", {
        "action": "gadgets", "path": "fix.sys", "scan_budget": 1})
    assert body["data"]["truncated"] is True, body
    assert body["coverage"]["status"] == "partial", body.get("coverage")
    assert "scan_budget" in body["coverage"]["limits"]
    assert body["warnings"]


# ----------------------------------------------- 3: examples (bin) ----

def _example(text: str) -> dict:
    """``tool(action='x', k=v)`` → the argument dict."""
    call = ast.parse(text, mode="eval").body
    return {kw.arg: ast.literal_eval(kw.value) for kw in call.keywords}


async def test_every_bin_help_example_runs(tmp_path, monkeypatch):
    pytest.importorskip("unicorn")
    from pry.mcp.tools.bin import _BIN_ACTION_HELP
    _ctx, server, art = await _bin_server(tmp_path, monkeypatch)
    data = _fixture_pe()
    sha = hashlib.sha256(data).hexdigest()
    for name in ("SteamService.dll", "old.sys"):
        (art / name).write_bytes(data)
    (art / "dumps").mkdir(exist_ok=True)
    # its own digest, so analyze has to queue a job for analyze_status
    (art / "dumps" / "big.sys").write_bytes(data + b"\x00")
    failed = {}
    for verb, entry in _BIN_ACTION_HELP.items():
        args = _example(entry["example"])
        # placeholders: the digest, and a live module we do not have
        if args.pop("module", None):
            args.pop("pid")
            args["sha256"] = "..."
        if args.get("sha256") == "...":
            args["sha256"] = sha
        body = await _raw(server, "bin_manage", args)
        if body.get("ok") is not True:
            failed[verb] = body.get("error")
    assert not failed, failed


async def test_gadget_check_takes_the_documented_address(
        tmp_path, monkeypatch):
    pytest.importorskip("unicorn")
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    out = await _call(server, "bin_manage", {
        "action": "gadget_check", "path": "fix.sys",
        "address": hex(_TEXT_VA + 0x10)})
    assert out["ok"] is True, out


async def test_func_and_target_accept_an_rva(tmp_path, monkeypatch):
    """The examples say func='0x1000': an RVA, as single-function mode
    already reads it."""
    _ctx, server, _art = await _bin_server(tmp_path, monkeypatch)
    out = await _call(server, "bin_manage", {
        "action": "disasm_func", "path": "fix.sys", "func": "0x1000"})
    assert out["ok"] is True, out
    xr = await _call(server, "bin_manage", {
        "action": "xrefs", "path": "fix.sys", "target": "0x1010"})
    assert xr["items"], xr


# ------------------------------------------- 4: triage driver rows ----

def test_triage_driver_timestamp_and_checksum_slots(tmp_path):
    """0x88 is the PE TimeDateStamp, 0x80 the CheckSum."""
    import test_minidump as tm

    from pry.minidump import read_triage_stack
    raw = bytearray(tm._kernel_triage_dump(
        drivers=((r"\SystemRoot\System32\drivers\a.sys",
                  0xFFFFF80010000000, 0x5000),)))
    base = raw.find(struct.pack("<Q", 0xFFFFF80010000000)) - 0x38
    struct.pack_into("<I", raw, base + 0x80, 0x0001B2C3)    # CheckSum
    struct.pack_into("<I", raw, base + 0x88, 0x65A1B2C3)    # TimeDateStamp
    dmp = tmp_path / "t.dmp"
    dmp.write_bytes(bytes(raw))
    res = read_triage_stack(str(dmp))
    row = res["drivers"][0]
    assert (row["timestamp"], row["checksum"]) == (0x65A1B2C3, 0x0001B2C3)


# ---------------------------------------------------- 5: emulators ----

@pytest.fixture()
def _emu_sessions():
    from pry import emulate as em
    for sid in list(em.EMU_SESSIONS):
        em.close_session(sid)
    yield em
    for sid in list(em.EMU_SESSIONS):
        em.close_session(sid)


def _exe(source: str, imports: dict | None = None) -> bytes:
    """A PE64 exe whose entry point is *source*; ``{Name}`` in the source
    is the IAT slot VA of that import."""
    def code(lay):
        text = source
        for key, va in lay.iat.items():
            text = text.replace("{" + key.split("!")[1] + "}", hex(va))
        return _pebuild.asm(text, "x64", lay.text_va)

    built = _pebuild.build(code=code, imports=imports or {}, dll=False,
                           image_base=0x140000000)
    img = bytearray(built.data)
    struct.pack_into("<I", img, 0xA8, _pebuild.TEXT_RVA)  # entry point
    return bytes(img)


async def _emu_server(tmp_path, monkeypatch, *, engine="speakeasy"):
    pytest.importorskip("keystone")
    pytest.importorskip(engine)
    _ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)

    async def emu(action, **kw):
        return await _call(server, "emulate_manage",
                           {"action": action, **kw})

    out = await emu("create", engine=engine)
    assert out["ok"] is True, out
    sid = out["session_id"]

    async def op(action, **kw):
        return await emu(action, session_id=sid, **kw)

    return op


async def _load_exe(op, tmp_path, image: bytes, **kw) -> dict:
    path = tmp_path / "t.exe"
    path.write_bytes(image)
    return await op("load_pe", path=str(path), **kw)


async def test_speakeasy_reports_a_run_that_died(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    loaded = await _load_exe(op, tmp_path, _exe(
        "sub rsp, 0x28; call qword ptr [{GetCurrentProcessId}]; "
        "mov rax, qword ptr [0x18]; ret",
        {"kernel32.dll": ["GetCurrentProcessId"]}))
    assert loaded["ok"] is True, loaded
    assert loaded["image_base"] == "0x140000000", loaded
    assert loaded["entry"] == "0x140001000", loaded
    out = await op("run")
    assert out["halt_reason"] == "invalid_read", out
    assert out["end_ip"] == out["errors"][0]["pc"] == "0x14000100a", out
    assert out["errors"][0]["address"] == "0x18", out
    assert len(out["api_calls"]) == 1, out
    # The next run goes on there: it has made no call of its own.
    out = await op("run")
    assert out["start_ip"] == "0x14000100a" and not out["api_calls"], out


async def test_speakeasy_clean_return_is_ok(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    assert (await op("load_shellcode", bytes_hex="31c0c3"))["ok"] is True
    for _ in range(2):
        out = await op("run")
        assert out["halt_reason"] == "ok", out
        assert not out.get("errors") and "end_ip" not in out, out


async def test_speakeasy_finds_a_file_by_its_artifact_name(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    dumps = tmp_path / "artifacts" / "dumps"
    dumps.mkdir()
    (dumps / "t.exe").write_bytes(_exe("ret"))
    out = await op("load_pe", path="dumps/t.exe")
    assert out["ok"] is True and out["arch"] == "x64", out


async def test_speakeasy_api_calls_can_be_paged_and_filtered(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    await _load_exe(op, tmp_path, _exe(
        "sub rsp, 0x28; mov ebx, 300; l: mov ecx, ebx; "
        "call qword ptr [{Sleep}]; dec ebx; jne l; "
        "call qword ptr [{GetCurrentProcessId}]; add rsp, 0x28; ret",
        {"kernel32.dll": ["Sleep", "GetCurrentProcessId"]}))
    out = await op("run")
    assert out["api_calls_total"] == 301, out
    page = await op("api_calls", offset=298)
    assert len(page["items"]) == 3, page
    page = await op("api_calls", filter="GetCurrent")
    assert len(page["items"]) == 1, page
    assert "kernel32.GetCurrentProcessId()" in page["items"][0], page


async def test_speakeasy_fault_and_instruction_cap_are_not_ok(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    await op("load_shellcode", bytes_hex="0f0b")           # ud2
    assert (await op("run"))["halt_reason"] == "invalid_instruction"
    await op("load_shellcode", bytes_hex="ebfe")           # jmp $
    assert (await op("run", max_ins=20))["halt_reason"] == "instruction_limit"


async def test_speakeasy_run_and_map_need_something_loaded(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    assert (await op("run"))["ok"] is False
    out = await op("map", address="0x10000000", size=0x1000)
    assert out["ok"] is False, out


@pytest.mark.parametrize("engine", ["speakeasy", "unicorn"])
async def test_code_is_assembled_for_the_arch_of_the_session(
        tmp_path, monkeypatch, _emu_sessions, engine):
    _ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    made = await _call(server, "emulate_manage", {
        "action": "create", "arch": "x86", "engine": engine})
    base = {"session_id": made["session_id"]}
    # `inc eax` is one byte on x86, and a prefix on x64
    out = await _call(server, "emulate_manage", {
        **base, "action": "load_shellcode",
        "code": "mov eax, 5; inc eax; mov ecx, [0]; ret"})
    assert out["ok"] is True, out
    out = await _call(server, "emulate_manage", {**base, "action": "run"})
    assert out["halt_reason"] == "invalid_read", out
    assert out["final_regs"]["eax"] == "0x6", out
    # both engines give addresses the same way
    assert out["errors"][0]["pc"] == out["end_ip"], out
    assert out["errors"][0]["address"] == "0x0", out


async def test_code_after_a_32_bit_program_is_the_sessions_again(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    loaded = await _load_exe(op, tmp_path, _pebuild.build(
        machine="x86", dll=False, image_base=0x400000).data)
    assert loaded["arch"] == "x86", loaded
    loaded = await op("load_shellcode",
                      code="mov eax, 6; again: dec eax; jne again; ret")
    assert loaded["arch"] == "x64", loaded
    out = await op("run", max_ins=1000)
    assert out["halt_reason"] == "ok" and out["return_value"] == "0x0", out


async def test_speakeasy_gets_its_command_line(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    image = _exe("sub rsp, 0x28; call qword ptr [{GetCommandLineA}]; "
                 "add rsp, 0x28; ret",
                 {"kernel32.dll": ["GetCommandLineA"]})
    body = await _load_exe(op, tmp_path, image, cmdline="t.exe --alpha")
    assert body["ok"] is True and "not_applied" not in body, body
    out = await op("run")
    assert out["halt_reason"] == "ok", out
    got = await op("mem_read", address=out["exit_code"], size=14)
    assert bytes.fromhex(got["bytes_hex"]) == b"t.exe --alpha\0", got


async def test_speakeasy_shellcode_loads_at_its_entry(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    out = await op("load_shellcode", bytes_hex="c3", entry="0x20010")
    assert out["ok"] is True and out["entry"] == "0x20010", out


async def test_speakeasy_map_and_unmap_are_real(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    await op("load_shellcode", bytes_hex="c3")
    at = "0x10000000"
    assert (await op("map", address=at, size=0x2000))["ok"] is True
    assert (await op("mem_write", address=at, bytes_hex="aabb"))["ok"] is True
    assert (await op("map", address=at, size=0x1000))["ok"] is False
    assert (await op("map", address="0x20000100", size=0x10))["ok"] is False
    assert (await op("unmap", address=at, size=0x1000))["ok"] is False
    assert (await op("unmap", address=at, size=0x2000))["ok"] is True
    assert (await op("mem_read", address=at, size=2))["ok"] is False
    assert (await op("unmap", address=at, size=0x2000))["ok"] is False


async def test_speakeasy_hooks_from_before_the_load_work(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch)
    hooked = await op("hook_add", kind="api", api="kernel32!GetCurrentP*",
                      hook_action="return", return_value="0x99")
    await _load_exe(op, tmp_path, _exe(
        "sub rsp, 0x28; call qword ptr [{GetCurrentProcessId}]; "
        "add rsp, 0x28; ret", {"kernel32.dll": ["GetCurrentProcessId"]}))
    out = await op("run")
    assert out["final_regs"]["rax"] == "0x99", out
    assert [e["kind"] for e in out["events"]] == ["api_call"], out
    assert (await op("hook_remove", hook_id=hooked["hook_id"]))["removed"]
    assert (await op("run"))["final_regs"]["rax"] != "0x99"
    assert (await op("hook_remove", hook_id=hooked["hook_id"]))["ok"] is False
    out = await op("hook_add", api="kernel32!Sleep", hook_action="retrun")
    assert out["ok"] is False and "log | skip | return" in str(out), out


async def test_unicorn_reload_resets_the_instruction_pointer(
        tmp_path, monkeypatch, _emu_sessions):
    op = await _emu_server(tmp_path, monkeypatch, engine="unicorn")
    await op("load_shellcode", bytes_hex="9090")
    await op("run", max_ins=2)
    out = await op("load_shellcode", bytes_hex="b807000000")
    regs = (await op("regs"))["regs"]
    assert int(regs["rip"], 0) == int(out["entry"], 0), (regs, out)


async def test_every_emulate_help_example_runs(
        tmp_path, monkeypatch, _emu_sessions):
    pytest.importorskip("speakeasy")
    pytest.importorskip("keystone")
    from pry.emulate import base as _base
    monkeypatch.setattr(_base, "_SESSION_SEQ", [0])
    _ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "x.sys").write_bytes(_exe("ret"))
    help_ = (await _call(server, "emulate_manage",
                         {"action": "actions"}))
    examples = {k: _example(v["example"])
                for k, v in help_["actions"].items()}
    # A mapping has to exist before the examples that touch it.
    order = ["create", "load_shellcode", "load_pe", "run", "step",
             "api_calls", "regs",
             "set_regs", "map", "mem_write", "mem_read", "unmap",
             "hook_add", "hook_remove", "list", "close"]
    subst = {"set_regs": {"regs_json": '{"rax":"0x1"}'},
             "mem_read": {"address": "0x50000000"}}
    failed = {}
    for verb in order:
        args = {**examples[verb], **subst.get(verb, {})}
        out = await _call(server, "emulate_manage", args)
        if out.get("ok") is not True:
            failed[verb] = out
    assert not failed, failed
    # snapshot/restore are unicorn-only: check their ids on that engine
    made = await _call(server, "emulate_manage",
                       {"action": "create", "engine": "unicorn"})
    for verb in ("snapshot", "restore"):
        out = await _call(server, "emulate_manage",
                          {**examples[verb], "session_id": made["session_id"]})
        assert out["ok"] is True, out


class _SeedClient:
    async def mem_read(self, pid, addr, size, view, **kw):
        return b"\x41" * size, {"read_bytes": size, "first_bad_offset": 0}

    async def debug_regs(self):
        return {}


async def test_seed_from_target_honours_address_and_size(
        tmp_path, monkeypatch, _emu_sessions):
    pytest.importorskip("unicorn")
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    ctx.session.require_client = lambda _name="": _SeedClient()
    made = await _call(server, "emulate_manage",
                       {"action": "create", "engine": "unicorn"})
    sid = made["session_id"]
    seed = {"action": "seed_from_target", "session_id": sid, "pid": 4}
    speakeasy = await _call(server, "emulate_manage", {"action": "create"})
    out = await _call(server, "emulate_manage",
                      {**seed, "session_id": speakeasy["session_id"],
                       "address": "0x7ff600000123", "size": 64})
    assert out["ok"] is False and "engine='unicorn'" in str(out), out
    out = await _call(server, "emulate_manage",
                      {**seed, "address": "0x7ff600000123", "size": 64})
    assert out["ok"] is True and out["regions_loaded"] == 1, out
    got = await _call(server, "emulate_manage", {
        "action": "mem_read", "session_id": sid,
        "address": "0x7ff600000123", "size": 4})
    assert got["bytes_hex"] == "41414141", got
    bad = await _call(server, "emulate_manage", {**seed, "size": 64})
    assert bad["ok"] is False and bad["kind"] == "bad_arg", bad
    body = await _raw(server, "emulate_manage", seed)
    assert any("nothing was seeded" in w for w in body["warnings"]), body


# ----------------------------------------- 3: IDA / Ghidra examples ----

_FAKE_SHIM = r"""
import json, sys
TOOLS = ["idb_open", "idb_list", "idb_close", "ida_log", "ida_job_list",
         "ida_job_status", "ida_job_cancel", "ida_result",
         "ghidra_open", "ghidra_list", "ghidra_close", "ghidra_log",
         "ghidra_job_list", "ghidra_job_status", "ghidra_job_cancel",
         "ghidra_result"]
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "id" not in msg:
        continue
    method = msg.get("method", "")
    params = msg.get("params", {}) or {}
    if method == "initialize":
        result = {"protocolVersion": "2024-11-05", "capabilities": {},
                  "serverInfo": {"name": "fake"}}
    elif method == "tools/list":
        result = {"tools": [{"name": n, "description": n} for n in TOOLS]}
    else:
        name = params.get("name")
        text = json.dumps([] if name.endswith("_list") and
                          name.startswith(("idb", "ghidra_l"))
                          else {"tool": name})
        result = {"content": [{"type": "text", "text": text}],
                  "isError": False}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"],
                                 "result": result}) + "\n")
    sys.stdout.flush()
"""


async def _re_server(tmp_path, monkeypatch, kind: str):
    """*kind* 'ida' | 'ghidra' with a fake shim and no open session."""
    ctx, server = await _build_ctx_and_server(tmp_path, monkeypatch)
    fake = tmp_path / "fake_shim.py"
    fake.write_text(_FAKE_SHIM, encoding="utf-8")
    command = [sys.executable, str(fake)]
    if kind == "ida":
        from pry.ida_bridge import IdaBridge, IdaConfigLite
        bridge = IdaBridge(IdaConfigLite(command=command),
                           tmp_path / "artifacts")
        ctx.bridge = bridge
    else:
        from pry.ghidra_bridge import GhidraBridge, GhidraConfigLite
        ctx.cfg.ghidra.enabled = True
        bridge = GhidraBridge(GhidraConfigLite(command=command),
                              tmp_path / "artifacts")
        ctx.gbridge = bridge
    from pry.mcp.tools import build_server
    return bridge, build_server(ctx)


@pytest.mark.parametrize("kind", ["ida", "ghidra"])
async def test_sessionless_verbs_work_with_nothing_open(
        tmp_path, monkeypatch, kind):
    bridge, server = await _re_server(tmp_path, monkeypatch, kind)
    tool = f"{kind}_manage"
    try:
        body = await _raw(server, tool, {"action": "health"})
        assert body["ok"] is True, body
        assert body["data"]["shim_alive"] is True, body
        for verb, args in (
                (f"{kind}_log", {}), ("log", {}),
                (f"{kind}_job_list", {}), ("job_list", {}),
                (f"{kind}_job_status", {"job_id": "j1"}),
                (f"{kind}_job_cancel", {"job_id": "j1"}),
                (f"{kind}_result", {"job_id": "j1"})):
            body = await _raw(server, tool, {"action": verb,
                                             "args_json": args})
            assert body["ok"] is True, (verb, body)
    finally:
        await bridge.stop()


@pytest.mark.parametrize("kind, address_arg", [
    ("ida", "address"), ("ghidra", "name_or_address")])
def test_bridge_help_examples_name_real_tools_and_args(kind, address_arg):
    import importlib
    from pathlib import Path
    module = importlib.import_module(f"pry.mcp.tools.{kind}")
    help_ = getattr(module, f"_{kind.upper()}_ACTION_HELP")
    bridge = importlib.import_module(f"pry.{kind}_bridge")
    cls = getattr(bridge, "IdaBridge" if kind == "ida" else "GhidraBridge")
    job = _example(help_[f"{kind}_job_start"]["example"])["args_json"]
    assert job["tool"] in cls.ACTION_TOOLS.values(), job
    assert address_arg in json.loads(job["args_json"]), job
    dec = _example(help_["<passthrough>"]["example"])
    assert address_arg in json.loads(dec["args_json"]), dec
    # an open without name= is called after the file's stem
    for opener, follow in (("open_async", "open_status"),
                           ("open", "close")):
        path = _example(help_[opener]["example"])["path"]
        assert _example(help_[follow]["example"])["name"] == Path(path).stem


# --------------------------------------- 6: cut-off child window walk ----

@pytest.mark.parametrize("where", ["payload", "nested"])
async def test_truncated_child_walk_is_partial(tmp_path, monkeypatch, where):
    import test_window_tree as wt
    child = {"hwnd": "0x2", "class_name": "Edit"}
    top = {"hwnd": "0x1", "pid": 7, "class_name": "Top", "children": [child]}
    payload = {"processes": [{"pid": 7, "process_name": "a.exe",
                              "windows": [top]}],
               "top_level_walk": {"find_window_ex_incomplete": False}}
    if where == "payload":          # where the agent emits it today
        payload["children_truncated"] = True
    else:
        child["children_truncated"] = True
    client = wt._VersionedClient(walk_version=3, list_windows={
        "ok": True, "windows_json": json.dumps(payload)})
    _ctx, server = await wt._build(tmp_path, monkeypatch, client)
    body = await wt._call_raw(server, {
        "action": "windows", "name": "user", "include_children": True})
    cov = wt._coverage_of(body)
    assert cov.get("status") == "partial", body
    assert "truncated" in cov.get("limits", []), body
    assert body.get("warnings"), body
    if where == "nested":
        assert "children_truncated" in json.dumps(body["data"]), body
