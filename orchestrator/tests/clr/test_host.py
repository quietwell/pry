"""One helper process, played by ``_fake_host.py``: calls, cancellation, and
every way it can fail."""
from __future__ import annotations

import asyncio
import os
import struct
import time
from pathlib import Path

import grpc
import pytest

from clr import _fake_host
from clr._fake_host import gone as _gone, is_running
from pry.agent_client._errors import AgentRpcError
from pry.clr import host as host_module
from pry.clr.errors import ClrError
from pry.clr.host import ClrHost
from pry.clr.memory import MemoryService

PAGE = 0x1000


pytestmark = pytest.mark.skipif(os.name != "nt", reason="the helper runs on Windows only")


class Rig:
    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.hosts: list[ClrHost] = []

    async def start(self, arch: str = "x64", **options) -> ClrHost:
        _fake_host.configure(self.folder, **options)
        host = await ClrHost.start(self.folder / f"win-{arch}" / "pry-clrhost.exe")
        self.hosts.append(host)
        return host

    def pids(self) -> list[int]:
        return _fake_host.pids(self.folder)


@pytest.fixture
async def rig(monkeypatch, tmp_path):
    rig = Rig(_fake_host.install(monkeypatch, tmp_path))
    yield rig
    for host in rig.hosts:
        await host.close()
    assert not [pid for pid in rig.pids() if is_running(pid)]
    assert not _fake_host.temp_folders(rig.folder)


def _memory(read=None, **kw) -> MemoryService:
    async def pattern(address: int, size: int, left: float) -> bytes:
        assert address % PAGE == size % PAGE == 0
        return b"".join(bytes([page & 0xFF]) * PAGE
                        for page in range(address // PAGE, (address + size) // PAGE))

    return MemoryService(read or pattern, **{"timeout_s": 5.0, **kw})


async def _call(host: ClrHost, op: str, args: dict | None = None, *, memory=None,
                timeout_s: float = 10.0) -> dict:
    return await host.call(op, args or {}, memory=memory, timeout_s=timeout_s)


async def _fails(awaitable, kind: str) -> str:
    with pytest.raises(ClrError) as caught:
        await awaitable
    assert caught.value.kind == kind, caught.value
    return str(caught.value)


async def test_the_stand_in_does_not_break_in_silence(rig):
    """A mistake in a test shows at once, and not as a call that takes all its time."""
    host = await rig.start()
    text = await _fails(_call(host, "read", {}, timeout_s=60), "clr_helper_lost")
    assert "exited with code 70" in text and "KeyError" in text


async def test_what_many_stand_ins_note_at_once_is_all_there(rig):
    hosts = await asyncio.gather(*(rig.start() for _ in range(8)))
    for n in range(5):
        await asyncio.gather(*(_call(host, "echo", {"n": n}) for host in hosts))
    told = _fake_host.calls(rig.folder, "echo")
    assert len(set(rig.pids())) == 8 and {row["pid"] for row in told} == set(rig.pids())
    assert [row["args"]["n"] for row in told] == sorted([*range(5)] * 8)


# --------------------------------------------------------------------- start ----

async def test_start_and_close(rig):
    host = await rig.start()
    assert host.hello == {"protocol": 1, "version": "0.0.4", "arch": "x64",
                          "clrmd": "4.2.751201"}
    pid, = rig.pids()
    assert host.alive and is_running(pid)
    began = time.monotonic()
    await host.close()
    assert time.monotonic() - began < 1.5            # it left by itself
    assert not host.alive and not is_running(pid)
    await host.close()
    assert "was closed" in await _fails(_call(host, "echo"), "clr_helper_lost")


async def test_x86(rig):
    assert (await rig.start("x86")).hello["arch"] == "x86"


async def test_missing(tmp_path):
    with pytest.raises(ClrError) as caught:
        await ClrHost.start(tmp_path / "win-x86" / "pry-clrhost.exe")
    assert caught.value.kind == "clr_helper_missing"
    assert "x86" in str(caught.value) and "scripts/build_clrhost.ps1" in caught.value.hint


async def test_not_a_program(monkeypatch, rig):
    monkeypatch.setattr(host_module, "_command", lambda exe: [str(exe)])
    assert "did not start" in await _fails(rig.start(), "clr_helper_failed")


@pytest.mark.parametrize("how, says", [
    ("die", "exited with code 9; it wrote: cannot start"),
    ("text", "broke the protocol"),
    ("protocol", "speaks protocol 2"),
    ("arch", "'arm'"),
])
async def test_bad_start(rig, how, says):
    assert says in await _fails(rig.start(start=how), "clr_helper_failed")
    assert not is_running(rig.pids()[0])


async def test_silent_start(monkeypatch, rig):
    monkeypatch.setattr(host_module, "HELLO_S", 1.0)
    assert "said nothing" in await _fails(rig.start(start="silent"), "clr_helper_lost")
    assert not is_running(rig.pids()[0])


async def test_cancelled_start(rig):
    """It returns when the helper is gone."""
    starting = asyncio.create_task(rig.start(start="silent"))
    while not rig.pids():
        await asyncio.sleep(0.02)
    starting.cancel()
    with pytest.raises(asyncio.CancelledError):
        await starting
    assert not is_running(rig.pids()[0])


async def test_start_cancelled_again_and_again(rig):
    """Then it does not wait, and the helper goes all the same."""
    starting = asyncio.create_task(rig.start(start="silent"))
    while not rig.pids():
        await asyncio.sleep(0.02)
    for _ in range(3):
        starting.cancel()
        await asyncio.sleep(0.02)
    await asyncio.wait({starting})
    assert starting.cancelled() and is_running(rig.pids()[0])
    await _gone(rig.pids()[0])


async def test_a_cancelled_close_goes_on(rig):
    host = await rig.start(immortal=True)             # takes CLOSE_S
    closing = asyncio.create_task(host.close())
    for _ in range(3):
        await asyncio.sleep(0.02)
        closing.cancel()
    await asyncio.wait({closing})
    assert closing.cancelled() and is_running(rig.pids()[0])
    await host.close()                                # the same end, not a second one
    assert not is_running(rig.pids()[0])


@pytest.mark.parametrize("op", ["die", "hang", "garbage"])
async def test_no_folder_of_a_helper_that_did_not_leave_by_itself(rig, monkeypatch, op):
    monkeypatch.setattr(host_module, "CANCEL_S", 0.2)
    host = await rig.start()
    await _call(host, "echo")
    assert _fake_host.temp_folders(rig.folder)
    await _fails(_call(host, op, {"hex": "ff" * 12}, timeout_s=0.5),
                 "clr_helper_lost" if op == "die" else "clr_helper_failed")
    await host.close()
    assert not _fake_host.temp_folders(rig.folder)


async def test_small_environment(monkeypatch, rig):
    monkeypatch.setenv("PRY_SECRET", "token")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy:1")
    for arch, limit in (("x64", 2 << 30), ("x86", 1 << 30)):
        data = (await _call(await rig.start(arch), "env"))["data"]
        env = {name.upper(): value for name, value in data["env"].items()}
        assert "PRY_SECRET" not in env
        assert env["HTTPS_PROXY"] == "http://proxy:1"
        assert env["SYSTEMROOT"] == os.environ["SystemRoot"]
        assert env["DOTNET_ENABLEDIAGNOSTICS"] == "0"
        assert int(env["DOTNET_GCHEAPHARDLIMIT"], 16) == limit
        assert Path(data["cwd"]).name == f"win-{arch}"


# --------------------------------------------------------------------- calls ----

async def test_call(rig):
    host = await rig.start()
    result = await _call(host, "echo", {"name": "Größe", "address": "0x7ff800001000"})
    assert result["data"]["args"] == {"name": "Größe", "address": "0x7ff800001000"}
    assert (result["ok"], result["stop"], result["holes"]) == (True, "", 0)


async def test_nested_reads(rig):
    host = await rig.start()
    result = await _call(host, "read", {"reads": [
        [[0x11000, 4]], [[0x12FFC, 8], [0x15000, 2]], []]}, memory=_memory())
    assert result["data"]["answers"] == [
        [0, ["11111111"]], [0, ["1212121213131313", "1515"]], [0, []]]
    assert result["stop"] == "" and result["holes"] == 0


async def test_large_frames(rig):
    host = await rig.start()
    spans = [[0x1000000 * i, 0x20000] for i in range(1, 65)]
    result = await _call(host, "read", {"reads": [spans], "sizes": True},
                         memory=_memory(), timeout_s=30)
    assert result["data"]["answers"] == [[0, [0x20000] * 64]]       # 8 MiB in one DATA
    assert len((await _call(host, "large", {"size": 15 << 20}))["data"]["text"]) == 15 << 20


async def test_refused_bytes(rig):
    async def read(address, size, left):
        if address <= 0x12000 < address + size:
            raise RuntimeError("no")
        return b"\x11" * size

    result = await _call(await rig.start(), "read", {"reads": [
        [[0x11FFE, 4], [0x12000, 4], [0x13000, 2]]]}, memory=_memory(read))
    assert result["data"]["answers"] == [[0, ["1111", "", "1111"]]]
    assert result["stop"] == "" and result["holes"] == 1


async def test_budget_time_and_channel_stay_apart(rig):
    """Each ends the same walk early, each says so, and the helper lives on."""
    async def slow(address, size, left):
        await asyncio.sleep(0.02)
        return bytes(size)

    async def lost(address, size, left):
        if address >= 0x13000:
            raise AgentRpcError("unavailable", "gone", code=grpc.StatusCode.UNAVAILABLE)
        return bytes(size)

    host = await rig.start()
    walks = {"read_budget": _memory(max_bytes=5 * PAGE),
             "timeout": _memory(slow, timeout_s=0.3),
             "channel": _memory(lost)}
    pages = {}
    for stop, memory in walks.items():
        result = await _call(host, "walk", memory=memory)
        assert result["ok"] and result["stop"] == stop and result["holes"] == 0
        pages[stop] = result["data"]["pages"]
    assert pages["read_budget"] == 5 and pages["channel"] == 3 and pages["timeout"] > 0
    assert len(rig.pids()) == 1


@pytest.mark.parametrize("sent, gaps, holes", [
    ({}, {}, 0),
    ({"holes": 3}, {"refused": 3}, 3),                                 # an older helper
    ({"holes": 3, "gaps": {"gc": 1, "refused": 2, "cut": 0}}, {"gc": 1, "refused": 2}, 3),
    ({"holes": 3, "gaps": {"gc": 1}}, {"gc": 1, "refused": 2}, 3),     # one it cannot explain
    ({"holes": 0, "gaps": {"gc": 1}}, {"gc": 1}, 1)])
def test_gaps(sent, gaps, holes):
    result = host_module._checked(
        {"ok": True, "data": {}, "stop": "", "holes": 0, **sent}, "stack", False, None)
    assert (result["gaps"], result["holes"]) == (gaps, holes)


@pytest.mark.parametrize("results, lost", [
    ([], None), ([({}, None)], None), ([({"refused": 1}, None)], None),
    ([({"metadata": 1}, "a")], "a"), ([({"metadata": 1}, "a"), ({"metadata": 1}, "b")], "a+b"),
    ([({}, None), ({"metadata": 1}, "a")], "a"),
    ([({"metadata": 1}, "a"), ({"metadata": 1}, None)], None)])            # an older helper
def test_which_metadata_is_missing(results, lost):
    assert host_module.lost_in(*({"gaps": gaps, "lost": word} for gaps, word in results)) == lost


async def test_a_refusal_of_the_helper(rig):
    host = await rig.start(errors={"modules": ["clr_unsupported", "too old", "use 4.x"]})
    with pytest.raises(ClrError) as caught:
        await _call(host, "modules")
    assert (caught.value.kind, str(caught.value), caught.value.hint) == (
        "clr_unsupported", "too old", "use 4.x")
    assert (await _call(host, "echo"))["ok"]


@pytest.mark.parametrize("stop, kind", [
    (0, "no_clr"), (1, "bad_arg"), (2, "deadline_exceeded"), (3, "channel_unavailable")])
def test_no_clr_is_not_believed_after_a_cut(stop, kind):
    memory = _memory()
    memory.status = stop
    with pytest.raises(ClrError) as caught:
        host_module._checked({"ok": False, "kind": "no_clr"}, "open", False, memory)
    assert caught.value.kind == kind


def test_no_clr_is_not_believed_after_a_refusal():
    memory = _memory()
    memory.refused = 1
    with pytest.raises(ClrError) as caught:
        host_module._checked({"ok": False, "kind": "no_clr"}, "open", False, memory)
    assert caught.value.kind == "read_failed"


# ------------------------------------------------------ timeout and cancelling ----

async def test_timeout_returns_what_there_is(rig):
    host = await rig.start()
    began = time.monotonic()
    result = await _call(host, "think", timeout_s=0.3)
    assert time.monotonic() - began < 2
    assert result["stop"] == "timeout" and result["data"] == {"rows": [{"n": 1}]}
    assert (await _call(host, "echo"))["stop"] == ""
    assert len(rig.pids()) == 1


async def test_a_deaf_helper_is_killed(monkeypatch, rig):
    monkeypatch.setattr(host_module, "CANCEL_S", 0.4)
    host = await rig.start()
    began = time.monotonic()
    assert "did not stop within" in await _fails(
        _call(host, "hang", timeout_s=0.2), "clr_helper_failed")
    assert 0.5 < time.monotonic() - began < 3
    assert not host.alive and not is_running(rig.pids()[0])
    assert "did not stop within" in await _fails(_call(host, "echo"), "clr_helper_failed")


@pytest.mark.parametrize("op", ["think", "walk"])
async def test_cancelled_caller(rig, op):
    """The helper is told, answers, and takes the next call."""
    host = await rig.start()
    call = asyncio.create_task(_call(host, op, memory=_memory(timeout_s=60), timeout_s=60))
    await _reached(rig, op)
    began = time.monotonic()
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    assert (await _call(host, "echo"))["data"]["args"] == {}
    assert time.monotonic() - began < 2
    assert len(rig.pids()) == 1


async def _reached(rig: Rig, op: str) -> None:
    async with asyncio.timeout(10):
        while not _fake_host.calls(rig.folder, op):
            await asyncio.sleep(0.01)
    await asyncio.sleep(0.05)


async def test_cancelled_while_the_target_is_read(rig):
    """The helper waits for bytes that will never come; CANCEL frees it."""
    stuck = asyncio.Event()

    async def read(address, size, left):
        stuck.set()
        await asyncio.sleep(60)
        return b""

    host = await rig.start()
    call = asyncio.create_task(_call(host, "read", {"reads": [[[0x10000, 8]]]},
                                     memory=_memory(read, timeout_s=60), timeout_s=60))
    await stuck.wait()
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    assert (await _call(host, "echo", timeout_s=2))["ok"]


async def test_cancelled_again_and_again(rig):
    """As anyio does it: the caller cannot wait, the helper is told all the same."""
    host = await rig.start()
    call = asyncio.create_task(_call(host, "think", timeout_s=60))
    await _reached(rig, "think")
    for _ in range(5):
        call.cancel()
        await asyncio.sleep(0)
    assert call.cancelled()
    assert await host.settled()
    assert (await _call(host, "echo"))["ok"] and len(rig.pids()) == 1


async def test_cancelled_caller_of_a_deaf_helper(monkeypatch, rig):
    monkeypatch.setattr(host_module, "CANCEL_S", 0.4)
    host = await rig.start()
    call = asyncio.create_task(_call(host, "hang", timeout_s=60))
    await _reached(rig, "hang")
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    assert host.alive                     # it has its time to answer
    assert not await host.settled()
    assert not is_running(rig.pids()[0])


async def test_cancelled_during_the_grace_period(monkeypatch, rig):
    """The timeout has just cancelled the call; the caller leaving changes nothing."""
    monkeypatch.setattr(host_module, "CANCEL_S", 1.0)
    host = await rig.start()
    call = asyncio.create_task(_call(host, "hang", timeout_s=0.2))
    await _reached(rig, "hang")
    await asyncio.sleep(0.4)
    call.cancel()
    with pytest.raises(asyncio.CancelledError):
        await call
    assert host.alive
    assert not await host.settled()


async def test_cancelled_in_the_queue(rig):
    """A call that never began needs no CANCEL and does not disturb the first."""
    host = await rig.start()
    first = asyncio.create_task(_call(host, "think", {"s": 0.5}))
    await _reached(rig, "think")
    second = asyncio.create_task(_call(host, "echo", {"n": 2}))
    await asyncio.sleep(0.05)
    second.cancel()
    assert (await first)["stop"] == ""
    assert [c["op"] for c in _fake_host.calls(rig.folder)] == ["think"]


async def test_one_call_at_a_time(rig):
    host = await rig.start()
    await asyncio.gather(*(_call(host, "think", {"s": 0.1, "n": n}) for n in range(3)))
    assert [c["args"]["n"] for c in _fake_host.calls(rig.folder)] == [0, 1, 2]


async def test_a_bug_on_our_side_leaves_the_helper_usable(rig):
    async def read(address, size, left):
        raise ValueError("a bug")

    host = await rig.start()
    with pytest.raises(ValueError):
        await _call(host, "walk", memory=_memory(read))
    assert (await _call(host, "echo"))["ok"]


async def test_arguments_that_cannot_be_sent(rig):
    host = await rig.start()
    await _fails(_call(host, "echo", {"x": "y" * (17 << 20)}), "bad_arg")
    with pytest.raises(TypeError):
        await _call(host, "echo", {"x": b"bytes"})
    assert (await _call(host, "echo"))["ok"]


# ------------------------------------------------------------------ failures ----

async def test_exit_during_a_call(rig):
    host = await rig.start()
    assert "exited with code 3; it wrote: the last words" in await _fails(
        _call(host, "die"), "clr_helper_lost")
    assert not host.alive


@pytest.mark.parametrize("code, kind", [
    (1, "clr_helper_lost"), (0x7FFFFFFF, "clr_helper_lost"), (0, "clr_helper_failed"),
    (-0x80000000, "clr_helper_failed"), (0xC0000005 - (1 << 32), "clr_helper_failed")])
async def test_killed_or_crashed(rig, code, kind):
    """What the helper wrote does not count, only how it ended; and the second
    call is told the same as the first."""
    host = await rig.start()
    text = await _fails(_call(host, "die", {"code": code}), kind)
    assert text == await _fails(_call(host, "echo"), kind)
    await host.close()
    assert "exited with code" in await _fails(_call(host, "echo"), kind)


@pytest.mark.parametrize("code, says", [
    (0xC0000409, "(0xC0000409): Windows or .NET ended it"), (0xC0000374, "its heap was damaged"),
    (0xC0000005, "memory that is not there"), (0x80000003, "a state that cannot be"),
    (0xE0434352, None), (0xC00000FD, None)])
async def test_a_crash_is_explained(rig, code, says):
    """These come from the debugging DLL; an exception of ours has another code."""
    host = await rig.start()
    with pytest.raises(ClrError) as caught:
        await _call(host, "die", {"code": code - (1 << 32)})
    assert caught.value.kind == "clr_helper_failed" and "exited with code" in str(caught.value)
    assert (says or "exited") in str(caught.value)
    assert ("Microsoft's debugging DLL" in caught.value.hint) == (says is not None)


async def test_exit_during_a_read(rig):
    host = await rig.start()
    assert "exited with code 4" in await _fails(
        _call(host, "die_reading", memory=_memory()), "clr_helper_lost")


async def test_exit_between_calls(rig):
    host = await rig.start()
    os.kill(rig.pids()[0], 15)
    async with asyncio.timeout(5):
        while host.alive:
            await asyncio.sleep(0.02)
    assert "exited with code 15" in await _fails(_call(host, "echo"), "clr_helper_lost")


GARBAGE = {
    "text": b"Unhandled exception. System.Exception",
    "oversized": struct.pack("<IBBHI", (16 << 20) + 1, 2, 0, 0, 1),
    "unknown type": struct.pack("<IBBHI", 0, 6, 0, 0, 1),
    "reserved": struct.pack("<IBBHI", 0, 2, 0, 7, 1),
    "pry's own type": struct.pack("<IBBHI", 0, 4, 0, 0, 1),
    "second hello": struct.pack("<IBBHI", 2, 7, 0, 0, 0) + b"{}",
    "short read": struct.pack("<IBBHI", 3, 3, 0, 0, 1) + b"abc",
}


@pytest.mark.parametrize("data", GARBAGE.values(), ids=GARBAGE)
async def test_garbage(rig, data):
    host = await rig.start()
    await _fails(_call(host, "garbage", {"hex": data.hex()}, memory=_memory()),
                 "clr_helper_failed")
    assert not host.alive and not is_running(rig.pids()[0])


async def test_result_for_an_unknown_id(rig):
    host = await rig.start()
    assert "answered call 42 instead of 1" in await _fails(
        _call(host, "other_id"), "clr_helper_failed")
    assert not host.alive


async def test_reads_that_belong_to_no_call(rig):
    await _fails(_call(await rig.start(), "foreign_read", memory=_memory()),
                 "clr_helper_failed")
    await _fails(_call(await rig.start(), "read", {"reads": [[[0x10000, 8]]]}),
                 "clr_helper_failed")                      # a dump has no memory here


@pytest.mark.parametrize("result", [
    pytest.param("[" * 200000, id="deep"),
    "", "[]", "nonsense", "{}", '{"ok": 1}', '{"ok": false}',
    '{"ok": true, "stop": "", "holes": 0}',
    '{"ok": true, "data": {}, "holes": 0}',                # would look complete
    '{"ok": true, "data": {}, "stop": ""}',
    '{"ok": true, "data": {}, "stop": "tired", "holes": 0}',
    '{"ok": true, "data": {}, "stop": "", "holes": 0, "gaps": 1}',
    '{"ok": true, "data": {}, "stop": "", "holes": 0, "gaps": {"gc": "1"}}',
    '{"ok": true, "data": {}, "stop": "", "holes": 0, "gaps": {"gc": -1}}',
    '{"ok": true, "data": {}, "stop": "", "holes": 0, "gaps": {}, "lost": 1}',
])
async def test_malformed_result(rig, result):
    assert "malformed RESULT" in await _fails(
        _call(await rig.start(), "malformed", {"result": result}), "clr_helper_failed")


async def test_flooded_stderr(rig):
    host = await rig.start()
    assert (await _call(host, "flood"))["ok"]
    text = await _fails(_call(host, "die"), "clr_helper_lost")
    assert "ENDthe last words" in text and len(text) < 1200


async def test_close_during_a_call(rig):
    host = await rig.start()
    call = asyncio.create_task(_call(host, "hang", timeout_s=60))
    await _reached(rig, "hang")
    await host.close()
    assert "was closed" in await _fails(call, "clr_helper_lost")


async def test_close_of_a_helper_that_stays(monkeypatch, rig):
    """Its stdin closes and it does not care."""
    monkeypatch.setattr(host_module, "CLOSE_S", 0.3)
    host = await rig.start(immortal=True)
    await host.close()
    assert not is_running(rig.pids()[0])
