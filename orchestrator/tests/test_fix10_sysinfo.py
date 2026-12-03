"""Fix 10a — ``target_manage sysinfo`` flat + honest shape.

Covers (plan pry-mcp-fixes §10a):

* fake ``status()``/``host_info()`` payloads give the flat shape with a
  sibling ``<field>_source`` on every field and no ``{value: …}`` wrapper
  anywhere — ``finalize()``'s ``_collapse_flag_wrappers`` used to strip the
  old caveat wrappers at the default verbosity and leave a bare misleading
  ``false``;
* ``patchguard: "armed"`` when ``kernel_debugger`` is false with the driver
  absent (the old ``patchguard_expected`` proto default said false);
* null + ``_source: "unknown"`` when host_info failed — never a proto
  default;
* the deprecated ``patchguard_expected`` alias is present with the
  ``deprecated`` warning, and both survive the finalize() pass.
"""
from __future__ import annotations

import json as _json

from pry.mcp._envelope import finalize as _envelope_finalize
from pry.mcp.tools._runtime.envelope import _coerce_to_envelope
from pry.mcp.tools.target.status import do_sysinfo


# --------------------------------------------------------------------------- #
# fake payloads — shaped exactly like agent_client/host.py maps them
# --------------------------------------------------------------------------- #

def _status_payload(**over) -> dict:
    d = {
        "ok": True,
        "agent_version": "9.0",
        "os_version": "Windows 11",
        "os_build": 26200,
        "testsigning": False,
        "hvci": False,
        "secureboot": False,
        "driver_state": "DRIVER_ABSENT",
        "driver_version": "",
        # the proto default that used to mislead: false even while PG armed
        "patchguard_expected": False,
        "agent_uptime_ms": 123456,
    }
    d.update(over)
    return d


def _host_info_payload(**over) -> dict:
    d = {
        "ok": True,
        "identity": {"computer_name": "LAB"},
        "os": {"product_name": "Windows 11 Pro", "build_major": 26200,
               "build_ubr": 9457, "full_build_string": "26200.9457"},
        "security": {
            "testsigning": {"value": False, "source": "api"},
            "hvci": {"value": False, "source": "registry"},
            "secureboot": {"value": True, "source": "api"},
            "kernel_debugger": {"value": False, "source": "api"},
            "vbs_enabled": {"value": False, "source": "registry"},
            "kva_shadow": {"value": True, "source": "api"},
            "patchguard_state": "expected",
        },
        "hardware": {"hypervisor_vendor": "", "is_vm": False},
        "uptime": {"agent_uptime_ms": 123456},
    }
    d.update(over)
    return d


class _FakeClient:
    def __init__(self, *, status=None, host_info=None,
                 host_info_exc=None) -> None:
        self._status = status if status is not None else _status_payload()
        self._host_info = host_info
        self._host_info_exc = host_info_exc
        self.status_calls = 0
        self.host_info_calls: list[dict] = []

    async def status(self) -> dict:
        self.status_calls += 1
        return dict(self._status)

    async def host_info(self, include_security_products: bool = False,
                        include_hardware: bool = True) -> dict:
        self.host_info_calls.append({
            "include_security_products": include_security_products,
            "include_hardware": include_hardware,
        })
        if self._host_info_exc is not None:
            raise self._host_info_exc
        return dict(self._host_info or {"ok": False, "error": "boom"})


class _FakeSession:
    def __init__(self, client: _FakeClient) -> None:
        self._client = client

    def resolve_view_name(self, name: str = "", client_id=None) -> str:
        return "lab.kernel"

    def require_client(self, name: str = "") -> _FakeClient:
        return self._client


class _FakeCtx:
    def __init__(self, client: _FakeClient) -> None:
        self.session = _FakeSession(client)


async def _run(client: _FakeClient) -> dict:
    return _json.loads(await do_sysinfo(_FakeCtx(client), name=""))


def _assert_no_wrappers(obj, path: str = "$") -> None:
    """No ``{value: …}`` style wrapper dict anywhere in the payload."""
    if isinstance(obj, dict):
        assert "value" not in obj, f"{path}: flag wrapper survived: {obj}"
        for k, v in obj.items():
            _assert_no_wrappers(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _assert_no_wrappers(v, f"{path}[{i}]")


# --------------------------------------------------------------------------- #
# flat shape + faithful mapping
# --------------------------------------------------------------------------- #

async def test_sysinfo_flat_shape_no_wrappers() -> None:
    client = _FakeClient(status=_status_payload(),
                         host_info=_host_info_payload())
    out = await _run(client)
    assert out["ok"] is True
    _assert_no_wrappers(out)
    # every listed field and its _source sibling
    for field in ("os", "build", "ubr", "build_full",
                  "testsigning", "secureboot",
                  "hvci_running", "vbs_configured", "vbs_running",
                  "kernel_debugger", "patchguard", "kva_shadow",
                  "hypervisor_present", "hypervisor_vendor",
                  "virtualization", "system_manufacturer", "system_model",
                  "driver_state", "driver_present", "agent_uptime_ms"):
        assert field in out, f"missing {field}"
        assert f"{field}_source" in out, f"missing {field}_source"
    # host_info is fetched with the plan's flags, concurrently with status()
    assert client.status_calls == 1
    assert client.host_info_calls == [{"include_security_products": False,
                                       "include_hardware": True}]


async def test_sysinfo_maps_host_info_fields_faithfully() -> None:
    out = await _run(_FakeClient(status=_status_payload(),
                                 host_info=_host_info_payload()))
    # OS / build block
    assert out["os"] == "Windows 11" and out["os_source"] == "api"
    assert out["build"] == 26200 and out["build_source"] == "api"
    assert out["ubr"] == 9457 and out["ubr_source"] == "registry"
    assert out["build_full"] == "26200.9457"
    # security pairs: value + real source, no wrapper
    assert out["testsigning"] is False and out["testsigning_source"] == "api"
    assert out["secureboot"] is True and out["secureboot_source"] == "api"
    assert out["kernel_debugger"] is False
    assert out["kernel_debugger_source"] == "api"
    assert out["kva_shadow"] is True and out["kva_shadow_source"] == "api"
    # vbs_enabled (registry "configured") maps to vbs_configured
    assert out["vbs_configured"] is False
    assert out["vbs_configured_source"] == "registry"
    # running-state probes come from 10b — unknown, never false
    assert out["hvci_running"] is None and out["hvci_running_source"] == "unknown"
    assert out["vbs_running"] is None and out["vbs_running_source"] == "unknown"
    # hypervisor / virtualization from what host_info carries today
    assert out["hypervisor_present"] is False
    assert out["hypervisor_vendor"] == ""
    assert out["virtualization"] == "bare_metal"
    assert out["virtualization_source"] == "api"
    # SMBIOS identity is a 10b registry probe — unknown for now
    assert out["system_manufacturer"] is None
    assert out["system_manufacturer_source"] == "unknown"
    assert out["system_model"] is None and out["system_model_source"] == "unknown"
    # driver / uptime block from status()
    assert out["driver_state"] == "DRIVER_ABSENT"
    assert out["driver_present"] is False
    assert out["agent_uptime_ms"] == 123456


async def test_sysinfo_virtualization_vm() -> None:
    hi = _host_info_payload(hardware={"hypervisor_vendor": "Microsoft Hv",
                                      "is_vm": True})
    out = await _run(_FakeClient(status=_status_payload(), host_info=hi))
    assert out["virtualization"] == "vm"
    assert out["hypervisor_present"] is True
    assert out["hypervisor_vendor"] == "Microsoft Hv"


# --------------------------------------------------------------------------- #
# patchguard derivation
# --------------------------------------------------------------------------- #

async def test_sysinfo_patchguard_armed_with_driver_absent() -> None:
    # The evidence from the spike: PatchGuard armed (KdDebuggerEnabled=0)
    # while the driver is absent — the old patchguard_expected said false.
    client = _FakeClient(status=_status_payload(driver_state="DRIVER_ABSENT",
                                                patchguard_expected=False),
                         host_info=_host_info_payload())
    out = await _run(client)
    assert out["patchguard"] == "armed"
    assert out["patchguard_source"] == "api"
    # the deprecated alias follows the derived verdict, not the proto default
    assert out["patchguard_expected"] is True


async def test_sysinfo_patchguard_disabled_by_kd() -> None:
    hi = _host_info_payload(
        security={"kernel_debugger": {"value": True, "source": "driver"},
                  "patchguard_state": "kd_disables_pg"})
    out = await _run(_FakeClient(
        status=_status_payload(driver_state="DRIVER_SERVICE"),
        host_info=hi))
    assert out["patchguard"] == "disabled_by_kd"
    assert out["patchguard"] != "armed"
    assert out["patchguard_expected"] is False


# --------------------------------------------------------------------------- #
# host_info failure — unknown provenance, never a proto default
# --------------------------------------------------------------------------- #

async def test_sysinfo_host_info_failed_gives_unknown_not_defaults() -> None:
    client = _FakeClient(status=_status_payload(),
                         host_info_exc=RuntimeError("host_info: agent < v8"))
    out = await _run(client)
    for field in ("testsigning", "secureboot", "hvci_running",
                  "vbs_configured", "vbs_running", "kernel_debugger",
                  "kva_shadow", "hypervisor_present", "hypervisor_vendor",
                  "system_manufacturer", "system_model", "ubr",
                  "build_full"):
        assert out[field] is None, f"{field} should be null, got {out[field]}"
        assert out[f"{field}_source"] == "unknown", field
    assert out["patchguard"] == "unknown"
    assert out["patchguard_source"] == "unknown"
    assert out["virtualization"] == "unknown"
    assert out["virtualization_source"] == "unknown"
    # the deprecated alias is null too — never a bare false from no data
    assert out["patchguard_expected"] is None
    # status()-sourced fields still populate
    assert out["os"] == "Windows 11"
    assert out["build"] == 26200
    assert out["driver_state"] == "DRIVER_ABSENT"
    assert out["driver_present"] is False
    assert out["agent_uptime_ms"] == 123456
    _assert_no_wrappers(out)


async def test_sysinfo_host_info_not_ok_same_as_failed() -> None:
    client = _FakeClient(status=_status_payload(),
                         host_info={"ok": False,
                                    "error": "host_info: agent < v8"})
    out = await _run(client)
    assert out["testsigning"] is None
    assert out["testsigning_source"] == "unknown"
    assert out["patchguard"] == "unknown"


async def test_sysinfo_unknown_pair_source_reads_as_unknown() -> None:
    # A {value: false, source: "unknown"} pair is a proto default — the
    # value must not be trusted even though host_info answered.
    hi = _host_info_payload(security={
        "kernel_debugger": {"value": False, "source": "unknown"},
        "patchguard_state": "expected",
    })
    out = await _run(_FakeClient(status=_status_payload(), host_info=hi))
    assert out["kernel_debugger"] is None
    assert out["kernel_debugger_source"] == "unknown"
    # "expected" is computed from that same defaulted flag — unknown too
    assert out["patchguard"] == "unknown"


# --------------------------------------------------------------------------- #
# deprecated alias + warnings survive the finalize() pass
# --------------------------------------------------------------------------- #

async def test_sysinfo_deprecated_alias_with_warning() -> None:
    out = await _run(_FakeClient(status=_status_payload(),
                                 host_info=_host_info_payload()))
    assert "patchguard_expected" in out
    assert out["patchguard_expected"] == (out["patchguard"] == "armed")
    warns = out.get("warnings") or []
    assert any("deprecated" in w for w in warns), warns


async def test_sysinfo_flat_shape_survives_finalize() -> None:
    # The old bug lived in finalize(): _collapse_flag_wrappers stripped the
    # {value, confidence, note} caveats at the default verbosity. The flat
    # shape must pass through untouched and the deprecated warning must
    # surface at the envelope top level.
    client = _FakeClient(status=_status_payload(),
                         host_info=_host_info_payload())
    raw = await do_sysinfo(_FakeCtx(client), name="")
    env = _coerce_to_envelope(raw, tool="target_manage", action="sysinfo",
                              kind=None, elapsed_ms=None)
    _envelope_finalize(env)  # default verbosity -> collapse pass runs
    data = env["data"]
    _assert_no_wrappers(data)
    assert data["patchguard"] == "armed"
    assert data["kernel_debugger"] is False   # bare value, no wrapper
    assert data["patchguard_expected"] is True
    assert any("deprecated" in w for w in (env.get("warnings") or []))


# --------------------------------------------------------------------------- #
# agent_client/host.py mapping layer (10b) — proto response message -> dict
# --------------------------------------------------------------------------- #

from pry.agent_client.host import HostMixin  # noqa: E402


class _MsgClient(HostMixin):
    """Minimal HostMixin stand-in: ``_call`` returns a canned message."""

    def __init__(self, msg) -> None:
        self._msg = msg
        self.agent = type("_AgentStub", (), {"HostInfo": object(),
                                             "Status": object()})()

    async def _call(self, rpc, req, timeout=None, **kw):  # noqa: ARG001
        return self._msg


async def test_host_info_mapping_shapes_10b_fields() -> None:
    # A 10b agent: the WMI running-state pairs carry source "wmi", the
    # classifier strings land under hardware.
    from pry.generated import pry_pb2 as pb
    msg = pb.HostInfoResponse()
    msg.status.ok = True
    msg.vbs_running = True
    msg.vbs_running_source = "wmi"
    msg.hvci_running = False
    msg.hvci_running_source = "wmi"
    msg.virtualization = "bare_metal_hyperv_root"
    msg.system_manufacturer = "System manufacturer"
    msg.system_model = "System Product Name"
    out = await _MsgClient(msg).host_info(include_hardware=True)
    assert out["security"]["vbs_running"] == {"value": True, "source": "wmi"}
    assert out["security"]["hvci_running"] == {"value": False, "source": "wmi"}
    assert out["hardware"]["virtualization"] == "bare_metal_hyperv_root"
    assert out["hardware"]["system_manufacturer"] == "System manufacturer"
    assert out["hardware"]["system_model"] == "System Product Name"


async def test_host_info_mapping_old_agent_reads_unknown_never_false() -> None:
    # A pre-10b agent leaves the new proto fields at their defaults (bool
    # false / empty string). The mapping must surface source "unknown" so
    # do_sysinfo reads null + unknown — never a bare false.
    from pry.generated import pry_pb2 as pb
    msg = pb.HostInfoResponse()
    msg.status.ok = True
    out = await _MsgClient(msg).host_info(include_hardware=True)
    assert out["security"]["vbs_running"] == {"value": False, "source": "unknown"}
    assert out["security"]["hvci_running"] == {"value": False, "source": "unknown"}
    assert out["hardware"]["virtualization"] == ""
    assert out["hardware"]["system_manufacturer"] == ""
    assert out["hardware"]["system_model"] == ""


async def test_status_mapping_carries_patchguard_state() -> None:
    # StatusResponse.patchguard_state (10b) must reach the status() dict
    # alongside the legacy patchguard_expected boolean.
    from pry.generated import pry_pb2 as pb
    msg = pb.StatusResponse()
    msg.status.ok = True
    msg.patchguard_expected = True
    msg.patchguard_state = "expected"
    out = await _MsgClient(msg).status()
    assert out["ok"] is True
    assert out["patchguard_state"] == "expected"


async def test_sysinfo_consumes_host_py_10b_mapping() -> None:
    # End-to-end shape check: the dict host.py builds for a 10b agent is
    # exactly what do_sysinfo reads — a measured false with source "wmi"
    # stays false (not unknown), and the classifier strings light up.
    from pry.generated import pry_pb2 as pb
    msg = pb.HostInfoResponse()
    msg.status.ok = True
    msg.vbs_running = False
    msg.vbs_running_source = "wmi"
    msg.hvci_running = False
    msg.hvci_running_source = "wmi"
    msg.kernel_debugger = False
    msg.kernel_debugger_source = "api"
    msg.virtualization = "vm"
    msg.system_manufacturer = "VMware, Inc."
    msg.system_model = "VMware Virtual Platform"
    msg.is_vm = True
    mapped = await _MsgClient(msg).host_info(include_hardware=True)
    out = await _run(_FakeClient(status=_status_payload(),
                                 host_info=mapped))
    assert out["vbs_running"] is False and out["vbs_running_source"] == "wmi"
    assert out["hvci_running"] is False and out["hvci_running_source"] == "wmi"
    assert out["virtualization"] == "vm"
    assert out["system_manufacturer"] == "VMware, Inc."
    assert out["system_model"] == "VMware Virtual Platform"


async def test_sysinfo_consumes_host_py_old_agent_mapping() -> None:
    # The same end-to-end check for a pre-10b agent: the mapped defaults
    # read as null + "unknown", never false.
    from pry.generated import pry_pb2 as pb
    msg = pb.HostInfoResponse()
    msg.status.ok = True
    mapped = await _MsgClient(msg).host_info(include_hardware=True)
    out = await _run(_FakeClient(status=_status_payload(),
                                 host_info=mapped))
    assert out["vbs_running"] is None and out["vbs_running_source"] == "unknown"
    assert out["hvci_running"] is None and out["hvci_running_source"] == "unknown"
    # hardware is empty: is_vm default false is still a bool, so the
    # fallback reads "bare_metal" the way it always did — but the refined
    # classifier strings are unknown, not invented.
    assert out["system_manufacturer"] is None
    assert out["system_manufacturer_source"] == "unknown"
    assert out["system_model"] is None and out["system_model_source"] == "unknown"
