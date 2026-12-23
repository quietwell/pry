"""``memory_manage(action='heap_attrib')`` over synthetic target memory: the
refusals, the verdicts and the ways an address ends up ``unknown``.

The memory holds a small ntdll image and one hand-built NT heap, so these run
on every host. ``test_heap_attrib_real.py`` reads real heaps.
"""
from __future__ import annotations

import asyncio
import json
import struct

import pytest

from mem.test_review_memory import env  # noqa: F401  (fixture: a real dispatcher)
from pry.heap import offsets
from pry.mcp.tools.mem import heap_attrib as ha
from pry.mcp.tools.mem import _action_help, heap_open

PAGE = 0x1000
NTDLL = 0x7FF800000000
HEAP = 0x10000000
VIRTUAL = 0x30000000
NODE = 0x20000000
ENCODING = 0x1122334455667788
BUSY, VIRTUAL_FLAG, LAST = 0x01, 0x08, 0x10

# the x64 layouts the NT walker needs (24H2)
FIELDS = {
    "_HEAP": {"Encoding": 0x80, "EncodeFlagMask": 0x7C, "Flags": 0x70,
              "SegmentList": 0x120, "VirtualAllocdBlocks": 0x110,
              "FrontEndHeap": 0x198, "Counters": 0x238},
    "_HEAP_COUNTERS": {"InBlockDeccomitSize": 0x68},
    "_HEAP_SEGMENT": {"SegmentSignature": 0x10, "SegmentListEntry": 0x18, "Heap": 0x28,
                      "BaseAddress": 0x30, "NumberOfPages": 0x38, "FirstEntry": 0x40,
                      "LastValidEntry": 0x48, "NumberOfUnCommittedPages": 0x50,
                      "UCRSegmentList": 0x60},
    "_HEAP_UCR_DESCRIPTOR": {"SegmentEntry": 0x10, "Address": 0x20, "Size": 0x28},
    "_HEAP_VIRTUAL_ALLOC_ENTRY": {"CommitSize": 0x20, "ReserveSize": 0x28,
                                  "BusyBlock": 0x30},
    "_HEAP_SUBSEGMENT": {"UserBlocks": 8, "BlockSize": 0x24, "BlockCount": 0x28,
                         "DelayFreeList": 0x10},
    "_HEAP_USERDATA_HEADER": {"SubSegment": 0, "Signature": 0x14, "EncodedOffsets": 0x18,
                              "BusyBitmap": 0x20},
    "_SEGMENT_HEAP": {"Signature": 0x10},
}
SIZES = {"_HEAP": 0x2C8, "_HEAP_SEGMENT": 0x70, "_HEAP_UCR_DESCRIPTOR": 0x30,
         "_HEAP_VIRTUAL_ALLOC_ENTRY": 0x40, "_HEAP_SUBSEGMENT": 0x40,
         "_HEAP_USERDATA_HEADER": 0x38, "_SEGMENT_HEAP": 0xA00}
RVAS = {"RtlpProcessHeaps": 0x2000, "RtlpLFHKey": 0x2100, "RtlpHpHeapGlobals": 0x2200}


class Memory:
    """Sparse target memory; a page nobody wrote cannot be read."""

    def __init__(self) -> None:
        self.pages: dict[int, bytearray] = {}

    def write(self, address: int, data: bytes) -> None:
        for i, byte in enumerate(data):
            page = self.pages.setdefault((address + i) & ~(PAGE - 1), bytearray(PAGE))
            page[(address + i) % PAGE] = byte

    def put(self, address: int, fmt: str, *values: int) -> None:
        self.write(address, struct.pack("<" + fmt, *values))

    def read(self, address: int, size: int) -> bytes:
        out = bytearray()
        while len(out) < size:
            at = address + len(out)
            page = self.pages.get(at & ~(PAGE - 1))
            if page is None:
                raise RuntimeError(f"ReadProcessMemory failed at {at:#x} (gle 299)")
            out += page[at % PAGE:at % PAGE + size - len(out)]
        return bytes(out)


def entry(mem: Memory, at: int, size: int, flags: int, unused: int = 0) -> None:
    """One NT heap block header, encoded as ntdll does it."""
    units = size // 16
    tag = (units & 0xFF) ^ (units >> 8) ^ flags
    value = units | flags << 16 | tag << 24 | unused << 56
    mem.put(at + 8, "Q", value ^ ENCODING)


def ntdll_image(mem: Memory, base: int = NTDLL) -> None:
    """The headers, the CodeView record and the page of each global."""
    head = bytearray(PAGE)
    head[:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x80)
    head[0x80:0x84] = b"PE\0\0"
    opt = 0x80 + 24
    struct.pack_into("<H", head, opt, 0x20B)
    struct.pack_into("<I", head, opt + 56, 0x200000)                # SizeOfImage
    struct.pack_into("<II", head, opt + 112 + 6 * 8, 0x400, 28)     # debug directory
    struct.pack_into("<III", head, 0x400 + 12, 2, 40, 0x500)        # CodeView
    mem.write(base, bytes(head))
    mem.write(base + 0x500,
              b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + b"ntdll.pdb\0")
    for rva in RVAS.values():
        mem.write(base + rva, bytes(0x20))


def heap_list(mem: Memory, heaps: list[int]) -> None:
    head = NTDLL + RVAS["RtlpProcessHeaps"]
    nodes = [NODE + i * 0x40 for i in range(len(heaps))]
    chain = [head, *nodes, head]
    for i, node in enumerate(chain[:-1]):
        mem.put(node, "Q", chain[i + 1])
    for node, heap in zip(nodes, heaps):
        mem.put(node + 0x10, "Q", heap)


FIRST = HEAP + 0x800
A = FIRST                 # busy, 0x40 long, 0x30 bytes asked for
B = A + 0x40              # free
C = B + 0x40              # the heap manager's own block
D = C + 0x80              # busy, last before the uncommitted range
UNCOMMITTED = HEAP + 0x2000
E = HEAP + 0x3000         # first block after it


def nt_heap(mem: Memory) -> None:
    """One heap: a segment of 4 pages with an uncommitted range inside, and one
    VirtualAlloc'd block."""
    mem.write(HEAP, bytes(2 * PAGE))
    mem.write(E, bytes(PAGE))
    mem.put(HEAP + 0x10, "I", 0xFFEEFFEE)
    mem.put(HEAP + 0x28, "Q", HEAP)
    mem.put(HEAP + 0x30, "QI", HEAP, 4)
    mem.put(HEAP + 0x40, "QQ", FIRST, HEAP + 4 * PAGE)
    ucr = HEAP + 0x400
    mem.put(HEAP + 0x60, "Q", ucr + 0x10)                  # UCRSegmentList
    mem.put(ucr + 0x10, "Q", HEAP + 0x60)
    mem.put(ucr + 0x20, "QQ", UNCOMMITTED, E - UNCOMMITTED)
    mem.put(HEAP + 0x70, "I", 0x2)
    mem.put(HEAP + 0x7C, "I", 0x100000)
    mem.put(HEAP + 0x88, "Q", ENCODING)
    mem.put(HEAP + 0x120, "Q", HEAP + 0x18)                # SegmentList
    mem.put(HEAP + 0x18, "Q", HEAP + 0x120)
    mem.put(HEAP + 0x110, "Q", VIRTUAL)                    # VirtualAllocdBlocks
    mem.write(VIRTUAL, bytes(PAGE))
    mem.put(VIRTUAL, "Q", HEAP + 0x110)
    mem.put(VIRTUAL + 0x20, "QQ", 0x1000, 0x2000)
    mem.put(VIRTUAL + 0x38, "Q", 0x100 ^ ENCODING)         # unused bytes
    entry(mem, A, 0x40, BUSY, unused=0x10)
    entry(mem, B, 0x40, 0)
    entry(mem, C, 0x80, BUSY | VIRTUAL_FLAG)
    entry(mem, D, UNCOMMITTED - D, BUSY | LAST, unused=0x10)
    entry(mem, E, 0x100, BUSY | LAST, unused=0x20)


class Client:
    """What the handler asks of a view."""

    def __init__(self, mem: Memory, modules: list[dict] | None = None) -> None:
        self.mem = mem
        self.reads = 0
        self.modules = modules if modules is not None else [
            {"name": "app.exe", "path": r"C:\app.exe", "base": 0x140000000, "size": PAGE},
            {"name": "ntdll.dll", "path": r"C:\Windows\System32\ntdll.dll",
             "base": str(NTDLL), "size": 0x200000}]

    async def mem_modules(self, pid, kernel=False):
        if isinstance(self.modules, Exception):
            raise self.modules
        return self.modules

    async def mem_read(self, pid, address, size, space="user", timeout=None):
        assert space == "user"
        self.reads += 1
        return self.mem.read(address, size)


class Ctx:
    def __init__(self, view_kind: str = "user") -> None:
        class Symbols:
            allow_download = False
            servers: list[str] = []

        class Cfg:
            symbols = Symbols()

            def pdb_cache_dir(self):
                return r"C:\cache"

            def mcp_max_items(self):
                return 256

        class Session:
            def view_kind_of(self, name):
                return view_kind

        self.cfg, self.session = Cfg(), Session()


@pytest.fixture()
def mem(monkeypatch) -> Memory:
    monkeypatch.setattr(offsets, "_from_pdb",
                        lambda *a: (FIELDS, SIZES, dict(RVAS)))
    memory = Memory()
    ntdll_image(memory)
    nt_heap(memory)
    heap_list(memory, [HEAP])
    return memory


def ask(client, vas, ctx=None, **kw) -> dict:
    return json.loads(asyncio.run(ha.handle_heap_attrib(
        ctx or Ctx(), client, pid=kw.pop("pid", 4321), vas=vas, **kw)))


def rows(body: dict) -> list[dict]:
    assert body["ok"] is True, body
    return body["data"]["items"]


def reasons(body: dict) -> list[tuple[str, str]]:
    return [(r["verdict"], r.get("reason", "")) for r in rows(body)]


# ------------------------------------------------------------ verdicts ----


def test_a_busy_block_and_the_offset_into_it(mem) -> None:
    body = ask(Client(mem), [hex(A + 0x10 + 5)])
    (row,) = rows(body)
    assert row == {
        "va": hex(A + 0x15), "va_int": A + 0x15, "verdict": "busy",
        "heap": hex(HEAP), "heap_int": HEAP, "heap_type": "nt", "executable": False,
        "segment_base": hex(HEAP), "segment_base_int": HEAP,
        "block": hex(A), "block_int": A, "block_size": 0x40,
        "user_base": hex(A + 0x10), "user_base_int": A + 0x10,
        "user_size": 0x30, "offset": 5, "via": "backend"}
    assert body["coverage"] == {"scope": "heap-info", "status": "complete",
                                "limits": []}
    assert "note" not in body["data"]


def test_one_row_per_address_in_input_order(mem) -> None:
    vas = [VIRTUAL + 0x40, B + 0x10, C + 0x10, HEAP + 0x10, UNCOMMITTED + 0x20,
           E + 0x200, 0x5000, B + 0x10]
    body = ask(Client(mem), vas)
    got = rows(body)
    assert [r["va_int"] for r in got] == vas
    assert [r["verdict"] for r in got] == [
        "busy", "free", "heap_internal", "heap_internal", "in_heap", "in_heap",
        "not_in_heap", "free"]
    virtual, free = got[0], got[1]
    assert (virtual["via"], virtual["block"], virtual["user_size"],
            virtual["offset"]) == ("virtual", hex(VIRTUAL), 0xF00, 0)
    assert "segment_base" not in virtual
    assert (free["block"], free["block_size"]) == (hex(B), 0x40)
    assert "user_base" not in free and "offset" not in free
    assert "block" not in got[4] and got[4]["heap"] == hex(HEAP)
    assert set(got[6]) == {"va", "va_int", "verdict"}
    note = body["data"]["note"]
    assert "JIT" in note and ".NET" in note and "VirtualAlloc" in note


def test_the_first_bytes_of_a_header_belong_to_the_block_before(mem) -> None:
    """A block's data may run into the next header's first 8 bytes."""
    (row,) = rows(ask(Client(mem), [B + 4]))
    assert (row["verdict"], row["block"]) == ("busy", hex(A))
    assert "offset" not in row          # past what was asked for


def test_a_virtual_block_that_starts_inside_its_reservation(mem) -> None:
    """ntdll places it a random number of pages in; ReserveSize counts from
    the 64 KiB boundary below."""
    moved = VIRTUAL + 0x2000
    mem.pages[moved] = mem.pages.pop(VIRTUAL)
    mem.put(HEAP + 0x110, "Q", moved)
    mem.put(moved + 0x28, "Q", 0x4000)                     # ReserveSize
    got = rows(ask(Client(mem), [VIRTUAL + 0x10, moved + 0x40, VIRTUAL + 0x3800,
                                 VIRTUAL + 0x4000, VIRTUAL + 0x5000]))
    assert [r["verdict"] for r in got] == [
        "in_heap", "busy", "in_heap", "not_in_heap", "not_in_heap"]
    assert got[1]["block"] == hex(moved)


def test_the_block_behind_an_uncommitted_range(mem) -> None:
    (row,) = rows(ask(Client(mem), [E + 0x10]))
    assert (row["verdict"], row["user_size"]) == ("busy", 0xE0)


def test_lfh_blocks_and_one_freed_by_another_thread(mem) -> None:
    """A subsegment of four 0x40 blocks; the third is freed but still busy in
    the bitmap because it waits on the delay-free list."""
    host = E + 0x100               # the backend block that holds the subsegment
    payload, sub = host + 0x10, 0x60000000
    first = payload + 0x40
    entry(mem, E, 0x100, BUSY, unused=0x20)                 # no longer the last
    entry(mem, host, 0x400, BUSY | VIRTUAL_FLAG | LAST)
    mem.put(payload, "Q", sub)
    mem.put(payload + 0x14, "I", 0xF0E0D0C0)
    mem.put(payload + 0x18, "I", (0x40 | 0x40 << 16) ^ (payload & 0xFFFFFFFF))
    mem.put(payload + 0x20, "QQ", 4, payload + 0x30)        # bitmap: size, buffer
    mem.put(payload + 0x30, "Q", 0b0111)
    mem.write(sub, bytes(0x40))
    mem.put(sub + 8, "Q", payload)                          # UserBlocks
    mem.put(sub + 0x24, "H", 4)                             # stride, in 16 bytes
    mem.put(sub + 0x28, "H", 4)                             # blocks
    mem.put(sub + 0x10, "H", 1)                             # DelayFreeList depth
    mem.put(sub + 0x18, "Q", first + 2 * 0x40 + 0x10)       # ... and its entry
    mem.put(first + 2 * 0x40 + 0x10, "Q", 0)
    mem.put(first + 15, "B", 0x10)
    mem.put(first + 0x40 + 15, "B", 0x3F)                   # too many to fit:
    mem.put(first + 2 * 0x40, "H", 0x3F)                    # counted after it
    vas = [first + i * 0x40 + 0x10 for i in range(4)] + [payload + 8, first + 4 * 0x40 + 8]
    got = rows(ask(Client(mem), vas))
    assert [(r["verdict"], r.get("via", ""), r.get("user_size")) for r in got] == [
        ("busy", "lfh", 0x30), ("busy", "lfh", 1), ("free", "lfh", None),
        ("free", "lfh", None), ("heap_internal", "", None), ("heap_internal", "", None)]


def test_rows_can_be_filtered_and_paged(mem) -> None:
    body = ask(Client(mem), [A + 0x10, B + 0x10, 0x5000],
               filter={"verdict": "free"}, fields=["va", "verdict"])
    assert [r["verdict"] for r in rows(body)] == ["free"]
    body = ask(Client(mem), [A + 0x10, B + 0x10, 0x5000], limit=1)
    assert len(rows(body)) == 1 and body["summary"]["next_cursor"] == "offset:1"
    body = ask(Client(mem), [A + 0x10] * 100)
    assert len(rows(body)) == 100       # no default row cap below the input
    body = ask(Client(mem), [A + 0x10] * 300)      # the cap every list has
    assert len(rows(body)) == 256 and body["summary"]["next_cursor"] == "offset:256"
    assert len(rows(ask(Client(mem), [A + 0x10] * 300, offset=256))) == 44


# ------------------------------------------------------------- unknown ----


def test_unknown_heap_type_keeps_not_in_heap_from_being_said(mem) -> None:
    other = 0x50000000
    mem.write(other, bytes(PAGE))
    mem.put(other + 0x10, "I", 0x12345678)
    heap_list(mem, [HEAP, other])
    body = ask(Client(mem), [A + 0x10, 0x5000])
    assert reasons(body) == [("busy", ""), ("unknown", "unknown_heap_type")]
    assert body["coverage"]["status"] == "partial"
    assert body["coverage"]["limits"] == ["unknown_heap_type"]
    assert body["data"]["hint"]


def test_a_header_that_does_not_check_out(mem) -> None:
    mem.put(B + 8, "Q", 0xDEADBEEF)
    body = ask(Client(mem), [A + 0x10, D + 0x10, 0x5000])
    # what the walk reached is answered; the range of the rest is still known
    assert reasons(body) == [("busy", ""), ("unknown", "heap_changing"),
                             ("not_in_heap", "")]
    assert rows(body)[1]["heap"] == hex(HEAP)
    assert body["coverage"]["status"] == "partial"


def test_a_segment_list_that_does_not_close(mem) -> None:
    mem.put(HEAP + 0x18, "Q", HEAP + 0x18)
    body = ask(Client(mem), [0x5000])
    assert reasons(body) == [("unknown", "heap_changing")]


def test_an_unreadable_heap_list(mem) -> None:
    mem.put(NTDLL + RVAS["RtlpProcessHeaps"], "Q", 0x66660000)
    body = ask(Client(mem), [A + 0x10, 0x5000])
    assert reasons(body) == [("unknown", "read_failed")] * 2
    assert body["coverage"]["status"] == "unknown"


def test_an_unreadable_segment(mem) -> None:
    entry(mem, D, HEAP + PAGE + 0x40 - D, BUSY, unused=0x10)   # next header: page 2
    del mem.pages[HEAP + PAGE]
    body = ask(Client(mem), [A + 0x10, HEAP + PAGE + 0x100])
    assert reasons(body) == [("busy", ""), ("unknown", "read_failed")]


class Changing(Client):
    """A block header that changes under the second read, or under every other."""

    def __init__(self, mem, address: int, *, every: bool) -> None:
        super().__init__(mem)
        self.address, self.every, self.seen = address, every, 0

    async def mem_read(self, pid, address, size, space="user", timeout=None):
        if address <= self.address < address + size:
            self.seen += 1
            other = self.seen % 2 == 0 if self.every else self.seen == 2
            entry(self.mem, self.address, 0x50 if other else 0x40, BUSY, unused=0x10)
        return await super().mem_read(pid, address, size, space)


def test_an_answer_is_read_again_before_it_is_given(mem) -> None:
    client = Changing(mem, A, every=False)
    (row,) = rows(ask(client, [A + 0x10]))
    assert (row["verdict"], row["block_size"]) == ("busy", 0x40)
    assert client.seen == 4             # read, checked, read again, checked


def test_a_block_that_never_holds_still(mem) -> None:
    body = ask(Changing(mem, A, every=True), [A + 0x10])
    assert reasons(body) == [("unknown", "heap_changing")]


def test_the_read_budget(mem, monkeypatch) -> None:
    monkeypatch.setattr(heap_open, "MAX_BYTES", 3 * PAGE)      # enough to find the heap
    body = ask(Client(mem), [A + 0x10, 0x5000])
    got = reasons(body)
    assert all(v == ("unknown", "read_budget") for v in got), got
    assert body["coverage"]["limits"] == ["read_budget"]


class Slow(Client):
    async def mem_read(self, pid, address, size, space="user", timeout=None):
        if address == HEAP:
            await asyncio.sleep(5)
        return await super().mem_read(pid, address, size, space)


def test_the_timeout_returns_what_there_is(mem) -> None:
    body = ask(Slow(mem), [A + 0x10, 0x5000], timeout_s=0.3)
    assert reasons(body) == [("unknown", "timeout")] * 2
    assert "timeout_s" in body["data"]["hint"]


class Stalls(Client):
    """The second half of the segment never arrives."""

    async def mem_read(self, pid, address, size, space="user", timeout=None):
        if E <= address < HEAP + 4 * PAGE:
            await asyncio.sleep(5)
        return await super().mem_read(pid, address, size, space)


def test_a_walk_cut_short_keeps_what_it_reached(mem) -> None:
    body = ask(Stalls(mem), [A + 0x10, E + 0x10], timeout_s=0.5)
    assert reasons(body) == [("busy", ""), ("unknown", "timeout")]
    assert body["coverage"]["status"] == "partial"


def test_the_module_list_is_under_the_same_timeout(mem) -> None:
    class Hung(Client):
        async def mem_modules(self, pid, kernel=False):
            await asyncio.sleep(5)

    body = refusal(ask(Hung(mem), [A], timeout_s=0.2), "deadline_exceeded")
    assert "timeout_s" in body["hint"]


# ------------------------------------- builds without RtlpProcessHeaps ----


class OlderBuild(Client):
    """No heap list in ntdll: every heap is in the PEB's array."""

    TEB, PEB, ARRAY = 0x70000000, 0x71000000, 0x72000000

    def __init__(self, mem: Memory, monkeypatch, build: int) -> None:
        super().__init__(mem)
        rvas = {name: rva for name, rva in RVAS.items() if name != "RtlpProcessHeaps"}
        monkeypatch.setattr(offsets, "_from_pdb", lambda *a: (FIELDS, SIZES, rvas))
        mem.put(self.TEB + 0x60, "Q", self.PEB)
        mem.put(self.PEB + 0xE8, "I", 1)
        mem.put(self.PEB + 0xF0, "Q", self.ARRAY)
        mem.put(self.PEB + 0x120, "H", build)
        mem.put(self.ARRAY, "Q", HEAP)

    async def thread_list(self, pid=0):
        return {"ok": True, "threads": [{"tid": 1, "teb": 0},
                                        {"tid": 2, "teb": self.TEB}]}


def test_an_older_build_lists_its_heaps_from_the_peb(mem, monkeypatch) -> None:
    body = ask(OlderBuild(mem, monkeypatch, 22631), [A + 0x10, 0x5000])
    assert reasons(body) == [("busy", ""), ("not_in_heap", "")]


def test_a_newer_build_without_the_list_is_refused(mem, monkeypatch) -> None:
    """From 26100 the PEB array holds the default heap only."""
    body = refusal(ask(OlderBuild(mem, monkeypatch, 26100), [A]), "unsupported_build")
    assert "26100" in body["error"]


def test_an_older_build_with_no_readable_teb(mem, monkeypatch) -> None:
    client = OlderBuild(mem, monkeypatch, 22631)

    async def thread_list(pid=0):
        return {"ok": False, "error": "no such process", "threads": []}

    client.thread_list = thread_list
    body = refusal(ask(client, [A]), "unsupported_build")
    assert "TEB" in body["error"]


# ------------------------------------------------------------ refusals ----


def test_a_pid_that_does_not_exist_is_not_called_protected() -> None:
    class Gone(Client):
        async def mem_modules(self, pid):
            raise RuntimeError("CreateToolhelp32Snapshot (87) The parameter is incorrect.")

    body = refusal(ask(Gone({}), [A]), "process_gone")
    assert "process_manage" in body["hint"]


def refusal(body: dict, kind: str) -> dict:
    assert body["ok"] is False and body["kind"] == kind, body
    return body


@pytest.mark.parametrize("pid,vas,kind", [
    (0, [1], "bad_arg"), (4, None, "bad_arg"), (4, [], "bad_arg"),
    (4, ["not a number"], "bad_arg"), (4, [True], "bad_arg"), (4, [-1], "bad_arg"),
    (4, [1 << 64], "bad_arg"), (4, list(range(ha.MAX_VAS + 1)), "too_many_vas"),
])
def test_bad_calls_do_not_reach_the_target(mem, pid, vas, kind) -> None:
    client = Client(mem)
    refusal(ask(client, vas, pid=pid), kind)
    assert client.reads == 0


def test_a_32_bit_process(mem) -> None:
    client = Client(mem, [
        {"name": "ntdll.dll", "path": r"C:\Windows\System32\ntdll.dll",
         "base": NTDLL, "size": PAGE},
        {"name": "wow64.dll", "path": r"C:\Windows\System32\wow64.dll",
         "base": NTDLL + 0x1000000, "size": PAGE}])
    body = refusal(ask(client, [A]), "wow64_unsupported")
    assert "32-bit" in body["error"] and client.reads == 0


def test_a_process_the_user_view_may_not_open(mem) -> None:
    client = Client(mem)
    client.modules = RuntimeError("module walk returned no entries")
    body = refusal(ask(client, [A]), "access_denied")
    assert "kernel view" in body["hint"]
    body = refusal(ask(client, [A], ctx=Ctx("kernel")), "read_failed")
    assert "process_manage" in body["hint"]


def test_a_refused_read_of_ntdll(mem) -> None:
    del mem.pages[NTDLL]
    body = refusal(ask(Client(mem), [A]), "access_denied")
    assert "kernel view" in body["hint"] and "gle 299" in body["error"]


def test_no_pdb_says_how_to_supply_one(mem, monkeypatch) -> None:
    monkeypatch.undo()                      # the real PDB step, with no PDB
    body = refusal(ask(Client(mem), [A]), "symbols_unavailable")
    assert "ntdll.pdb" in body["hint"] and r"C:\cache" in body["hint"]


def test_a_build_that_lacks_a_field(mem, monkeypatch) -> None:
    class DbgHelp:
        def resolve(self, pdb, names, size):
            return {"symbol_source": "pdb", **RVAS}

        def type_layout(self, pdb, name, size, max_depth):
            members = [{"name": m, "offset": 0} for m in offsets.TYPES[name].split()
                       if m != "FrontEndHeap"]
            return {"ok": True, "size": 64, "members": members}

    monkeypatch.undo()
    monkeypatch.setattr(offsets.symbols, "ensure_pdb", lambda *a, **kw: "ntdll.pdb")
    monkeypatch.setattr(offsets.symbols, "_dbghelp", DbgHelp)
    body = refusal(ask(Client(mem), [A]), "unsupported_build")
    assert "_HEAP.FrontEndHeap" in body["error"] and "regions" in body["hint"]


def test_both_error_kinds_are_registered() -> None:
    from pry.mcp._error_class import classify
    from pry.mcp.error_maps import KNOWN_KINDS
    for kind in ("symbols_unavailable", "unsupported_build"):
        assert kind in KNOWN_KINDS
        assert classify(kind) == ("unavailable", False)


# ------------------------------------------------- through memory_manage ----


async def test_the_call_as_a_client_makes_it(env, mem) -> None:  # noqa: F811
    fake = Client(mem)
    env.c.mem_modules, env.c.mem_read = fake.mem_modules, fake.mem_read
    body = await env.mem("heap_attrib", pid=4, vas=[hex(A + 0x10), B + 0x10], limit=1)
    assert body["ok"] is True, body
    (row,) = body["data"]["items"]
    assert (row["va"], row["verdict"]) == (hex(A + 0x10), "busy")
    assert body["summary"]["next_cursor"] == "offset:1"
    body = await env.mem("heap_attrib", pid=4, vas=[hex(A + 0x10), B + 0x10],
                         cursor="offset:1", fields=["verdict"])
    assert body["data"]["items"] == [{"verdict": "free"}], body


@pytest.mark.parametrize("fallback,kind", [(1, "module_not_found"),
                                           (0, "driver_absent")])
async def test_the_kernel_view_needs_no_driver(env, fallback, kind) -> None:  # noqa: F811
    async def status():
        return {"ok": True, "driver_state": "DRIVER_ABSENT",
                "user_read_fallback_version": fallback}

    env.c.status = status
    body = await env.mem("heap_attrib", pid=4, vas=[0x1000])
    assert body["error"]["kind"] == kind, body


def test_heaps_no_longer_offers_blocks() -> None:
    """The agent's block rows carry wrong addresses."""
    assert "want_blocks" not in _action_help._VERB_OPTIONS.get("heaps", "")
    assert "heap_info" in _action_help._MEMORY_ACTION_HELP["heaps"]["one_liner"]
    assert "heap_attrib" in _action_help._MEMORY_ACTION_HELP["heap_info"]["one_liner"]
