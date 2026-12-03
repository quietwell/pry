"""Fix 12a — ``memory_manage va_translate`` page permissions.

Covers (plan pry-mcp-fixes §12a):

* ``mem_va_translate`` maps the v13-tail response fields —
  ``flags_valid`` gates ``leaf_entry`` + the permission bools; when it is
  false (pre-12b driver's 24-byte reply, not present, or an old agent
  whose response predates the fields) the bools map to None — unknown,
  never a bare false;
* the tool branch emits ``leaf_entry`` as hex and ``perms`` as a 3-char
  ``rwx`` string ("rw-", "r-x", ...), plus ``user`` / ``global`` /
  ``dirty`` / ``accessed`` / ``flags_valid``;
* ``flags_valid: false`` emits ``perms: null`` and the redeploy hint;
* the VBS/HVCI SLAT caveat (``note``) rides along when the per-view
  security-posture cache says VBS or HVCI is running — absent otherwise,
  best-effort on a cold cache (one ``host_info()`` fetch, cached), and
  never fatal;
* the cache (session/sysinfo_cache.py) is invalidated when
  ``note_boot_identity`` sees a reboot or an agent restart.
"""
from __future__ import annotations

import json as _json
from typing import Any

from pry.agent_client import AgentClient
from pry.generated import pry_pb2 as pb
from pry.mcp.tools.mem.probes import handle_va_translate
from pry.session.sysinfo_cache import (
    SessionSysinfoCacheMixin,
    security_posture,
    vbs_hvci_note,
)


# --------------------------------------------------------------------------- #
# fakes
# --------------------------------------------------------------------------- #

def _resp(**fields: Any):
    """Minimal stand-in for a pb2 response: status.ok + the named fields.
    A field that is NOT passed stays absent — exactly what an old agent's
    reply looks like to the mapping layer."""

    class _Status:
        ok = True
        error = ""

    class _Resp:
        status = _Status()

    r = _Resp()
    for k, v in fields.items():
        setattr(r, k, v)
    return r


def _mapping_client(msg) -> AgentClient:
    """Real AgentClient with a canned ``Memory.VaTranslate`` reply."""
    client = AgentClient("127.0.0.1", 1, "", timeout_ms=1000, max_inflight=2)

    async def fake_call(rpc, req, timeout=None):  # noqa: ARG001
        return msg

    client._call = fake_call  # type: ignore[method-assign]
    client.memory = type("_M", (), {"VaTranslate": object()})()
    return client


class _FakeSession(SessionSysinfoCacheMixin):
    def __init__(self) -> None:
        self._sysinfo_cache: dict[str, dict[str, Any]] = {}


class _FakeCtx:
    def __init__(self, session=None) -> None:
        self.session = session if session is not None else _FakeSession()


class _FakeClient:
    """Tool-level client: ``mem_va_translate`` returns the mapped dict
    shape (as the real AgentClient does), ``host_info`` is scriptable."""

    def __init__(self, *, translate: dict | None = None,
                 host_info: dict | None = None,
                 host_info_exc: Exception | None = None,
                 view_name: str = "lab.kernel") -> None:
        self.view_name = view_name
        self._tr = translate or {}
        self._host_info = host_info
        self._host_info_exc = host_info_exc
        self.host_info_calls: list[dict] = []

    async def mem_va_translate(self, va: int, space: str = "kernel",
                               pid: int = 0, cr3: int = 0) -> dict:  # noqa: ARG002
        return dict(self._tr)

    async def host_info(self, include_security_products: bool = False,
                        include_hardware: bool = True) -> dict:
        self.host_info_calls.append({
            "include_security_products": include_security_products,
            "include_hardware": include_hardware,
        })
        if self._host_info_exc is not None:
            raise self._host_info_exc
        return dict(self._host_info or {"ok": False, "error": "boom"})


def _mapped(**over) -> dict:
    """The mem_va_translate dict for a v13-tail reply (flags_valid true)."""
    d = {
        "pa": 0x12345000, "present": True, "cr3": 0xAAA000,
        "page_size_shift": 21, "flags_valid": True,
        "leaf_entry": 0x8000000123450063,
        "writable": True, "user": False, "nx": True,
        "global": False, "dirty": True, "accessed": True,
    }
    d.update(over)
    return d


async def _run(client, ctx=None) -> dict:
    out = await handle_va_translate(ctx if ctx is not None else _FakeCtx(),
                                    client, pid=0, addr=0xFFFFF80000000000,
                                    space="kernel")
    return _json.loads(out)


# --------------------------------------------------------------------------- #
# agent_client mapping — flags_valid gates the tail, never-false semantics
# --------------------------------------------------------------------------- #

async def test_mapping_flags_valid_true_carries_tail() -> None:
    fields = {"pa": 0x12345000, "present": True, "cr3": 0xAAA000,
              "page_size_shift": 21,
              "leaf_entry": 0x8000000123450063, "flags_valid": True,
              "writable": True, "user": False, "nx": True,
              "global": False, "dirty": True, "accessed": True}
    res = await _mapping_client(_resp(**fields)).mem_va_translate(
        0xFFFFF80000000000)
    assert res["flags_valid"] is True
    assert res["leaf_entry"] == 0x8000000123450063
    assert res["writable"] is True and res["nx"] is True
    assert res["user"] is False and res["global"] is False
    assert res["dirty"] is True and res["accessed"] is True


async def test_mapping_flags_valid_false_maps_unknown_never_false() -> None:
    # A pre-12b driver's 24-byte reply: the new fields read as proto
    # defaults. They are unknown — None, never a bare false.
    fields = {"pa": 0x12345000, "present": True, "cr3": 0xAAA000,
              "page_size_shift": 21,
              "leaf_entry": 0, "flags_valid": False,
              "writable": False, "user": False, "nx": False,
              "global": False, "dirty": False, "accessed": False}
    res = await _mapping_client(_resp(**fields)).mem_va_translate(
        0xFFFFF80000000000)
    assert res["flags_valid"] is False
    for key in ("leaf_entry", "writable", "user", "nx", "global",
                "dirty", "accessed"):
        assert res[key] is None, f"{key} must be None (unknown), got {res[key]}"


async def test_mapping_old_agent_fields_absent_takes_false_path() -> None:
    # An old agent's response predates the fields entirely: they are not
    # even attributes. flags_valid false path, bools unknown.
    msg = _resp(pa=0x12345000, present=True, cr3=0xAAA000,
                page_size_shift=12)
    res = await _mapping_client(msg).mem_va_translate(0xFFFFF80000000000)
    assert res["flags_valid"] is False
    for key in ("leaf_entry", "writable", "user", "nx", "global",
                "dirty", "accessed"):
        assert res[key] is None, f"{key} must be None (unknown), got {res[key]}"


async def test_mapping_real_proto_roundtrip() -> None:
    # The regenerated stubs must carry the appended fields, and a bare
    # VaTranslateResponse() must read back as flags_valid false.
    assert hasattr(pb.VaTranslateResponse(), "flags_valid")
    assert pb.VaTranslateResponse().flags_valid is False
    msg = pb.VaTranslateResponse()
    msg.status.ok = True
    msg.pa = 0x12345000
    msg.present = True
    msg.cr3 = 0xAAA000
    msg.page_size_shift = 21
    msg.leaf_entry = 0x8000000123450063
    msg.flags_valid = True
    msg.writable = True
    msg.nx = True
    msg.accessed = True
    res = await _mapping_client(msg).mem_va_translate(0xFFFFF80000000000)
    assert res["flags_valid"] is True
    assert res["leaf_entry"] == 0x8000000123450063
    assert res["writable"] is True and res["nx"] is True
    assert res["user"] is False and res["dirty"] is False
    assert res["global"] is False    # keyword field via getattr
    assert res["accessed"] is True


# --------------------------------------------------------------------------- #
# tool branch — perms / leaf_entry hex / hint
# --------------------------------------------------------------------------- #

async def test_tool_flags_valid_gives_perms_and_hex_leaf() -> None:
    out = await _run(_FakeClient(translate=_mapped()))
    assert out["ok"] is True
    assert out["perms"] == "rw-"          # writable, NX set
    assert out["leaf_entry"] == "0x8000000123450063"
    assert out["flags_valid"] is True
    assert out["writable"] is True and out["nx"] is True
    assert out["user"] is False and out["global"] is False
    assert out["dirty"] is True and out["accessed"] is True
    assert "hint" not in out
    assert "note" not in out


async def test_tool_perms_shapes() -> None:
    out = await _run(_FakeClient(translate=_mapped(writable=False, nx=False)))
    assert out["perms"] == "r-x"
    out = await _run(_FakeClient(translate=_mapped(writable=True, nx=False)))
    assert out["perms"] == "rwx"
    out = await _run(_FakeClient(translate=_mapped(writable=False, nx=True)))
    assert out["perms"] == "r--"


async def test_tool_flags_valid_false_gives_null_perms_and_hint() -> None:
    over = {"flags_valid": False, "leaf_entry": None, "writable": None,
            "user": None, "nx": None, "global": None, "dirty": None,
            "accessed": None}
    out = await _run(_FakeClient(translate=_mapped(**over)))
    assert out["perms"] is None
    assert "redeploy the driver" in out["hint"]
    assert out["flags_valid"] is False
    for key in ("leaf_entry", "writable", "user", "nx", "global",
                "dirty", "accessed"):
        assert out[key] is None, f"{key} must stay unknown, got {out[key]}"


async def test_tool_old_agent_end_to_end_false_path() -> None:
    # Old agent: the reply carries none of the v13-tail fields. The real
    # mapping layer takes the false path and the tool degrades to
    # perms: null + the redeploy hint.
    client = _mapping_client(_resp(pa=0x12345000, present=True,
                                   cr3=0xAAA000, page_size_shift=21))
    out = await _run(client)
    assert out["perms"] is None
    assert "redeploy the driver" in out["hint"]
    assert out["flags_valid"] is False
    assert out["pa_hex"] == "0x12345000"


# --------------------------------------------------------------------------- #
# VBS/HVCI caveat — per-view cache, best-effort fetch, never fatal
# --------------------------------------------------------------------------- #

def _host_info_with(vbs=None, hvci=None) -> dict:
    def _pair(v):
        if v is None:
            return {"value": False, "source": "unknown"}
        return {"value": v, "source": "wmi"}
    return {"ok": True,
            "security": {"vbs_running": _pair(vbs),
                         "hvci_running": _pair(hvci)}}


async def test_note_present_when_vbs_running_cached() -> None:
    session = _FakeSession()
    session.note_sysinfo_posture(
        "lab.kernel", {"vbs_running": True, "hvci_running": False})
    client = _FakeClient(translate=_mapped())
    out = await _run(client, ctx=_FakeCtx(session))
    assert out["note"] == ("VBS/HVCI on: SLAT/EPT permissions can be "
                           "stricter than the guest page tables shown here")
    # cached: no host_info round-trip
    assert client.host_info_calls == []


async def test_note_present_when_hvci_running_only() -> None:
    session = _FakeSession()
    session.note_sysinfo_posture(
        "lab.kernel", {"vbs_running": False, "hvci_running": True})
    out = await _run(_FakeClient(translate=_mapped()), ctx=_FakeCtx(session))
    assert "VBS/HVCI on" in out["note"]


async def test_note_absent_when_not_running() -> None:
    session = _FakeSession()
    session.note_sysinfo_posture(
        "lab.kernel", {"vbs_running": False, "hvci_running": False})
    out = await _run(_FakeClient(translate=_mapped()), ctx=_FakeCtx(session))
    assert "note" not in out


async def test_cold_cache_fetches_once_and_seeds() -> None:
    session = _FakeSession()
    client = _FakeClient(translate=_mapped(),
                         host_info=_host_info_with(vbs=True))
    out = await _run(client, ctx=_FakeCtx(session))
    assert "VBS/HVCI on" in out["note"]
    # one best-effort fetch with the cheap flags, then the cache is warm
    assert client.host_info_calls == [{"include_security_products": False,
                                       "include_hardware": False}]
    assert session.sysinfo_posture("lab.kernel")["vbs_running"] is True
    out2 = await _run(client, ctx=_FakeCtx(session))
    assert "VBS/HVCI on" in out2["note"]
    assert len(client.host_info_calls) == 1


async def test_cold_cache_unknown_posture_gives_no_note() -> None:
    # Probes that answered "unknown" are not measurements — no caveat.
    out = await _run(_FakeClient(translate=_mapped(),
                                 host_info=_host_info_with(vbs=None)),
                     ctx=_FakeCtx())
    assert "note" not in out


async def test_caveat_never_fails_the_translate() -> None:
    # host_info blowing up must not fail (or annotate) the translate.
    session = _FakeSession()
    client = _FakeClient(translate=_mapped(),
                         host_info_exc=RuntimeError("host_info: agent < v8"))
    out = await _run(client, ctx=_FakeCtx(session))
    assert out["ok"] is True
    assert out["perms"] == "rw-"
    assert "note" not in out
    # no cache poisoning from the failed fetch
    assert session.sysinfo_posture("lab.kernel") is None


async def test_caveat_ok_without_session_cache_or_view_name() -> None:
    # Stub sessions / clients without the cache surface keep working.
    class _Bare:
        pass
    client = _FakeClient(translate=_mapped(),
                         host_info=_host_info_with(vbs=True),
                         view_name="")
    out = await _run(client, ctx=_FakeCtx(_Bare()))
    assert out["ok"] is True
    # no cache key -> still honest about the caveat, just uncached
    assert "VBS/HVCI on" in out["note"]


# --------------------------------------------------------------------------- #
# cache helpers
# --------------------------------------------------------------------------- #

def test_security_posture_unknown_source_is_never_false() -> None:
    posture = security_posture({"ok": True, "security": {
        "vbs_running": {"value": False, "source": "unknown"},
        "hvci_running": {"value": True, "source": "wmi"},
    }})
    assert posture["vbs_running"] is None       # unknown, not false
    assert posture["hvci_running"] is True


def test_vbs_hvci_note_text() -> None:
    assert vbs_hvci_note(None) == ""
    assert vbs_hvci_note({"vbs_running": None, "hvci_running": None}) == ""
    assert vbs_hvci_note({"vbs_running": False, "hvci_running": False}) == ""
    assert vbs_hvci_note({"vbs_running": True, "hvci_running": False}) == (
        "VBS/HVCI on: SLAT/EPT permissions can be stricter than the "
        "guest page tables shown here")


# --------------------------------------------------------------------------- #
# cache invalidation on boot change (real Session + note_boot_identity)
# --------------------------------------------------------------------------- #

def _session():
    from pry.config import PryConfig
    from pry.session import Session
    return Session(PryConfig())


def test_cache_invalidated_on_new_boot() -> None:
    s = _session()
    s.note_sysinfo_posture("k.kernel", {"vbs_running": True,
                                        "hvci_running": False})
    s.note_boot_identity("k.kernel", {"boot_epoch_ms": 100_000,
                                      "agent_instance_id": "A"})
    assert s.sysinfo_posture("k.kernel") is not None   # unchanged identity
    change = s.note_boot_identity("k.kernel", {"boot_epoch_ms": 110_000,
                                               "agent_instance_id": "B"})
    assert change is not None and change["kind"] == "new_boot"
    assert s.sysinfo_posture("k.kernel") is None


def test_cache_invalidated_on_agent_restart() -> None:
    s = _session()
    s.note_sysinfo_posture("k.kernel", {"vbs_running": True,
                                        "hvci_running": False})
    s.note_boot_identity("k.kernel", {"boot_epoch_ms": 100_000,
                                      "agent_instance_id": "A"})
    change = s.note_boot_identity("k.kernel", {"boot_epoch_ms": 100_500,
                                               "agent_instance_id": "B"})
    assert change is not None and change["kind"] == "agent_restart"
    assert s.sysinfo_posture("k.kernel") is None


def test_cache_kept_across_views_on_boot_change_of_one() -> None:
    s = _session()
    s.note_sysinfo_posture("k.kernel", {"vbs_running": True,
                                        "hvci_running": False})
    s.note_sysinfo_posture("k.user", {"vbs_running": True,
                                      "hvci_running": False})
    s.note_boot_identity("k.kernel", {"boot_epoch_ms": 100_000,
                                      "agent_instance_id": "A"})
    s.note_boot_identity("k.kernel", {"boot_epoch_ms": 110_000,
                                      "agent_instance_id": "B"})
    assert s.sysinfo_posture("k.kernel") is None
    assert s.sysinfo_posture("k.user") is not None
