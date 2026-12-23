"""thread_manage get / in_module attribution / include columns.

* ``thread_manage(get, tid=…)`` returned the FIRST thread: the list path
  dropped dict filters.
* every user thread reported ``in_module: false``: attribution used the
  KERNEL module list.
* include_* columns were fetched then dropped by the compact renderer, and
  the kernel view issued one not_supported RPC per row.
"""
from __future__ import annotations

from test_thread_columns import _build, _call, _FakeClient

_NTDLL = 0x7FFE00000000
_THREADS = [
    {"tid": 100, "pid": 42, "start_va": _NTDLL + 0x10, "state": 5,
     "wait_reason": 6, "win32_start_va": 0},
    {"tid": 868, "pid": 42, "start_va": _NTDLL + 0x10, "state": 5,
     "wait_reason": 15, "win32_start_va": 0x1400},
]


class _ModClient(_FakeClient):
    """User module list for kernel=False, kernel list for kernel=True."""

    def __init__(self, *a, fail_modules=False, **kw):
        super().__init__(*a, **kw)
        self.fail_modules = fail_modules
        self.calls: dict[str, int] = {}

    async def mem_modules(self, pid: int, kernel: bool):
        if self.fail_modules:
            raise RuntimeError("module walk refused")
        if kernel:
            return [{"base": 0xFFFFF80000000000, "size": 0x100000,
                     "name": "ntoskrnl.exe"}]
        return [{"base": _NTDLL, "size": 0x200000, "name": "ntdll.dll"}]

    async def thread_com_apartment(self, tid: int):
        self.calls["com"] = self.calls.get("com", 0) + 1
        return {"ok": True, "type": "STA", "flags": ["init"], "teb_rfo": 0}


async def test_get_returns_exact_tid(tmp_path, monkeypatch):
    _ctx, server = await _build(tmp_path, monkeypatch,
                                _ModClient(threads=_THREADS))
    body = await _call(server, {"action": "get", "tid": 868, "pid": 42,
                                "name": "user", "verbosity": "full"})
    assert body["ok"] is True
    (row,) = body["items"]
    assert row["tid"] == 868


async def test_get_unknown_tid_is_not_found(tmp_path, monkeypatch):
    _ctx, server = await _build(tmp_path, monkeypatch,
                                _ModClient(threads=_THREADS))
    body = await _call(server, {"action": "get", "tid": 9999, "pid": 42,
                                "name": "user"})
    assert body["ok"] is False
    assert body.get("kind") == "not_found"


async def test_list_dict_filter_narrows(tmp_path, monkeypatch):
    _ctx, server = await _build(tmp_path, monkeypatch,
                                _ModClient(threads=_THREADS))
    body = await _call(server, {"action": "list", "pid": 42,
                                "filter": {"tid": "868"},
                                "name": "user", "verbosity": "full"})
    assert [r["tid"] for r in body["items"]] == [868]


async def test_in_module_uses_the_process_module_list(tmp_path, monkeypatch):
    _ctx, server = await _build(tmp_path, monkeypatch,
                                _ModClient(threads=_THREADS))
    body = await _call(server, {"action": "list", "pid": 42,
                                "name": "user", "verbosity": "full"})
    rows = {r["tid"]: r for r in body["items"]}
    # start_va in ntdll -> attributed
    assert rows[100]["in_module"] is True
    assert rows[100]["module"] == "ntdll.dll"
    assert rows[100]["attributed_on"] == "start_va"
    # win32_start_va set -> it wins (0x1400 is in no module)
    assert rows[868]["attributed_on"] == "win32_start_va"
    assert rows[868]["in_module"] is False
    # decoded names ride as real columns
    assert rows[100]["state_name"] == "Waiting"
    assert rows[100]["wait_reason_name"] == "UserRequest"
    assert rows[868]["wait_reason_name"] == "WrQueue"


async def test_in_module_absent_without_module_list(tmp_path, monkeypatch):
    _ctx, server = await _build(
        tmp_path, monkeypatch, _ModClient(threads=_THREADS,
                                          fail_modules=True))
    body = await _call(server, {"action": "list", "pid": 42,
                                "name": "user", "verbosity": "full"})
    assert all("in_module" not in r for r in body["items"])
    assert "module_attribution_unavailable" in body["coverage"]["limits"]


async def test_com_column_survives_default_rendering(tmp_path, monkeypatch):
    _ctx, server = await _build(tmp_path, monkeypatch,
                                _ModClient(threads=_THREADS))
    body = await _call(server, {"action": "list", "pid": 42,
                                "include_com_apartment": True,
                                "name": "user"})
    line = body["items"][0]
    assert isinstance(line, str)
    assert "com_apartment.type=STA" in line
    assert "state=Waiting" in line and "wait=UserRequest(6)" in line
    assert "[ntdll.dll]" in line


async def test_kernel_view_without_sibling_skips_user_columns(
        tmp_path, monkeypatch):
    client = _ModClient(threads=_THREADS)
    ctx, server = await _build(tmp_path, monkeypatch, client)
    ctx.session.view_kind_of = lambda _n="": "kernel"  # type: ignore[assignment]
    ctx.session.resolve_view_name = (  # type: ignore[assignment]
        lambda _n="": "lab.kernel")
    body = await _call(server, {"action": "list", "pid": 42,
                                "include_com_apartment": True,
                                "name": "lab.kernel", "verbosity": "full"})
    assert body["ok"] is True
    assert client.calls.get("com", 0) == 0           # no per-row RPCs
    assert "not_supported" in body["coverage"]["limits"]
    assert all("com_apartment" not in r for r in body["items"])


async def test_batched_columns_replace_the_fan_out(tmp_path, monkeypatch):
    class _Batched(_ModClient):
        async def thread_columns(self, tids, mask):
            assert mask == 2
            return {t: {"com_apartment": {"ok": True, "type": "MTA",
                                          "flags": [], "teb_rfo": 0}}
                    for t in tids}

    client = _Batched(threads=_THREADS)
    _ctx, server = await _build(tmp_path, monkeypatch, client)
    body = await _call(server, {"action": "list", "pid": 42,
                                "include_com_apartment": True,
                                "name": "user", "verbosity": "full"})
    assert client.calls.get("com", 0) == 0
    assert body.get("columns_batched") is True
    assert body["items"][0]["com_apartment"]["type"] == "MTA"
