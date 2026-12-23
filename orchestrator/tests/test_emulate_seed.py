"""Mocked test for ``emulate.seed_from_target``.

Verifies the sequence of mem_read + debug_regs calls the seed action
makes, and that the resulting emulator state carries the seeded
registers + hydrated memory. No live target, no gRPC.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from pry import codegen as cg
from pry import emulate as em

pytestmark = pytest.mark.skipif(
    not cg.unicorn_available(),
    reason="unicorn not installed",
)


class _StubClient:
    """Minimal client implementing the surface `seed_from_target` reaches."""

    def __init__(self) -> None:
        # (pid, addr, size, view) -> bytes
        self.memory: dict[tuple[int, int, int, str], bytes] = {}
        # Recorded call log so tests can assert the order.
        self.calls: list[tuple[str, tuple, dict]] = []
        # tid -> reg dict
        self.regs: dict[int, dict[str, int]] = {}

    def prime_region(self, pid: int, addr: int, size: int, view: str,
                      data: bytes) -> None:
        self.memory[(pid, addr, size, view)] = data

    def prime_regs(self, tid: int, regs: dict[str, int]) -> None:
        self.regs[tid] = regs

    async def mem_read(self, pid, addr, size, view,
                        allow_fault=False, partial=False, want_meta=False,
                        timeout=None):
        self.calls.append(("mem_read", (pid, addr, size, view),
                            {"allow_fault": allow_fault,
                             "partial": partial,
                             "want_meta": want_meta}))
        key = (pid, addr, size, view)
        data = self.memory.get(key)
        if data is None:
            # Emulate an unmapped region: return an empty read + meta so
            # the seed helper knows to log a hole rather than hydrate.
            return (b"", {"read_bytes": 0, "first_bad_offset": 0}) if want_meta else b""
        if want_meta:
            return data, {"read_bytes": len(data), "first_bad_offset": 0}
        return data

    async def debug_regs(self):
        # Real contract: GetRegsRequest has no thread selector — the
        # agent reports the debugged context for the attached session.
        self.calls.append(("debug_regs", (), {}))
        return dict(self.regs.get(5678, {}))


@pytest.mark.asyncio
async def test_seed_pulls_regs_and_memory() -> None:
    s = em.create_session(arch="x64", engine="unicorn")
    client = _StubClient()
    client.prime_region(1234, 0x7FF600000000, 0x1000, "user", b"IMAGE" + b"\x00" * (0x1000 - 5))
    client.prime_region(1234, 0x2000, 0x1000, "user", b"HEAP" + b"\x00" * (0x1000 - 4))
    client.prime_regs(5678, {"rax": 0x1, "rip": 0x7FF600000000, "rsp": 0x10000})

    result = await em.seed_from_target(
        s, client=client,
        view="user", pid=1234,
        regions=[{"address": "0x7ff600000000", "size": 0x1000, "label": "image"},
                 {"address": 0x2000, "size": 0x1000, "label": "heap"}],
    )

    # The seed helper must issue two mem_reads AND a debug_regs.
    op_names = [c[0] for c in client.calls]
    assert op_names.count("mem_read") == 2
    assert "debug_regs" in op_names

    assert result["ok"] is True
    assert result["regions_loaded"] == 2
    assert result["bytes_seeded"] == 0x2000
    assert result["cursor"] == hex(0x7FF600000000)

    # Memory hydrated into the emulator?
    got = s.engine.mem_read(0x7FF600000000, 5)
    assert got == b"IMAGE"
    got = s.engine.mem_read(0x2000, 4)
    assert got == b"HEAP"
    # Regs written?
    regs = s.engine.read_regs()
    assert regs["rax"] == 1
    assert regs["rip"] == 0x7FF600000000
    # Cursor moved to rip.
    assert s.cursor == 0x7FF600000000

    em.close_session(s.id)


@pytest.mark.asyncio
async def test_seed_records_holes() -> None:
    s = em.create_session(arch="x64", engine="unicorn")
    client = _StubClient()
    # Only prime one region; the other returns empty.
    client.prime_region(1234, 0x4000, 0x1000, "user", b"OK" + b"\x00" * (0x1000 - 2))
    client.prime_regs(5678, {"rip": 0x4000})

    result = await em.seed_from_target(
        s, client=client, view="user", pid=1234,
        regions=[{"address": 0x4000, "size": 0x1000, "label": "good"},
                 {"address": 0x9000, "size": 0x1000, "label": "unmapped"}],
    )

    assert result["ok"] is True
    assert result["regions_loaded"] == 1  # only one region actually had data
    assert result["bytes_seeded"] == 0x1000
    # A hole was reported for the unmapped region.
    assert any(h.get("address") == hex(0x9000) for h in result["holes"])

    em.close_session(s.id)


@pytest.mark.asyncio
async def test_seeded_rip_is_where_the_run_starts() -> None:
    s = em.create_session(arch="x64", engine="unicorn")
    client = _StubClient()
    at = 0x7FF600000010
    code, _, _ = cg.assemble("mov eax, 7; hlt", "x64", address=at)
    client.prime_region(1, at, len(code), "user", code)
    client.prime_regs(5678, {"rip": at})
    await em.seed_from_target(s, client=client, view="user", pid=1,
                              regions=[{"address": at, "size": len(code)}])

    out = s.engine.run(max_ins=10)

    assert out["start_ip"] == at and out["halt_reason"] == "halted", out
    assert s.engine.read_regs()["rax"] == 7
    em.close_session(s.id)


@pytest.mark.asyncio
async def test_seed_writes_the_registers_it_can_and_names_the_rest() -> None:
    s = em.create_session(arch="x64", engine="unicorn")
    client = _StubClient()
    # `mxcsr_mask` is no register of unicorn; gs_base_low says nothing new
    client.prime_regs(5678, {"rax": 1, "mxcsr_mask": 2, "gs_base_low": 2,
                             "gs_base": 0x5000,
                             "rbx": 3, "warnings": ["no debug registers"]})

    result = await em.seed_from_target(s, client=client, view="user", pid=1,
                                       regions=[])

    assert result["regs_written"] == {"rax": 1, "gs_base": 0x5000, "rbx": 3}
    assert result["regs_skipped"] == ["mxcsr_mask"]
    assert result["warnings"] == ["no debug registers"]
    assert result["holes"] == []
    assert s.engine.read_regs()["rbx"] == 3
    em.close_session(s.id)


@pytest.mark.asyncio
async def test_seed_of_a_32_bit_session_uses_the_32_bit_names() -> None:
    s = em.create_session(arch="x86", engine="unicorn")
    client = _StubClient()
    client.prime_regs(5678, {"rax": 1, "rip": 0x401000, "rflags": 0x246,
                             "rbx": 1 << 40, "r8": 4})

    result = await em.seed_from_target(s, client=client, view="user", pid=1,
                                       regions=[])

    assert result["regs_written"] == {"eax": 1, "eip": 0x401000,
                                      "eflags": 0x246}
    assert result["regs_skipped"] == ["rbx", "r8"]
    assert result["cursor"] == hex(0x401000)
    assert s.engine.read_regs()["eip"] == 0x401000
    em.close_session(s.id)


@pytest.mark.asyncio
async def test_seed_region_that_cannot_be_mapped_is_a_hole(
        monkeypatch) -> None:
    s = em.create_session(arch="x64", engine="unicorn")
    client = _StubClient()
    client.prime_region(1, 0x4000, 0x1000, "user", b"A" * 0x1000)

    def _no_room(address, size):
        raise MemoryError("no room")

    monkeypatch.setattr(s.engine, "map_missing", _no_room)
    result = await em.seed_from_target(
        s, client=client, view="user", pid=1,
        regions=[{"address": 0x4000, "size": 0x1000}])

    assert result["regions_loaded"] == 0 and result["bytes_seeded"] == 0
    assert result["holes"] == [{"address": "0x4000", "requested": 0x1000,
                                "got": 0,
                                "error": "not mapped in the emulator: no room"}]
    em.close_session(s.id)


@pytest.mark.asyncio
async def test_seed_refuses_speakeasy_before_reading() -> None:
    s = em.create_session(arch="x64", engine="unicorn")
    engine, s.engine = s.engine, SimpleNamespace(kind="speakeasy", arch="x64")
    client = _StubClient()

    with pytest.raises(ValueError, match="engine='unicorn'"):
        await em.seed_from_target(
            s, client=client, view="user", pid=1,
            regions=[{"address": 0x4000, "size": 0x1000}])

    assert client.calls == []
    s.engine = engine
    em.close_session(s.id)


class _StoppedClient(_StubClient):
    """The debugger stands in a thread of pid 1234 with this TEB."""

    teb = 0x12FE000

    async def debug_cmd(self, command):
        assert command == "r @$teb"
        return {"output": "$teb=00000000`012fe000\n", "state": {"pid": 1234}}


@pytest.mark.asyncio
async def test_seeded_code_reaches_its_thread_block() -> None:
    """Windows code reads gs:[0x30] all the time; the agent says gs_base 0."""
    client = _StoppedClient()
    client.prime_region(1234, 0x4000, 0x1000, "user", bytes.fromhex(
        "65488b042530000000").ljust(0x1000, b"\xc3"))    # mov rax, gs:[0x30]
    client.prime_region(1234, client.teb, 0x2000, "user",
                        b"\0" * 0x30 + client.teb.to_bytes(8, "little")
                        + b"\0" * (0x2000 - 0x38))
    client.prime_regs(5678, {"rip": 0x4000, "rax": 1, "gs_base": 0,
                             "gs_base_low": 0, "fs_base": 0})
    s = em.create_session(arch="x64", engine="unicorn")
    out = await em.seed_from_target(
        s, client=client, view="user", pid=1234,
        regions=[{"address": 0x4000, "size": 0x1000}])
    assert out["regs_written"]["gs_base"] == client.teb, out
    assert not out["holes"] and "regs_skipped" not in out, out
    s.engine.step()
    assert s.engine.read_regs()["rax"] == client.teb
    em.close_session(s.id)


@pytest.mark.asyncio
async def test_registers_of_another_process_are_not_seeded() -> None:
    client = _StoppedClient()
    client.prime_region(99, 0x4000, 0x1000, "user", b"\xc3" * 0x1000)
    client.prime_regs(5678, {"rip": 0x7000, "rax": 1})
    s = em.create_session(arch="x64", engine="unicorn")
    out = await em.seed_from_target(
        s, client=client, view="user", pid=99,
        regions=[{"address": 0x4000, "size": 0x1000}])
    assert out["regions_loaded"] == 1 and not out["regs_written"], out
    assert "pid 1234, not 99" in str(out["holes"]), out
    em.close_session(s.id)
