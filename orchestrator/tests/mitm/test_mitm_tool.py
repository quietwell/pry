"""mitm_manage MCP tool: gates (allow_mitm + lab trust, no force), kernel-only,
cleanup verbs never gated, redacted reads, logged reveals."""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastmcp import FastMCP

from pry.config import PryConfig
from pry.findings import FindingsLedger
from pry.ida_bridge import IdaBridge, IdaConfigLite
from pry.mcp.tools import Context
from pry.mcp.tools import mitm as mitm_tool
from pry.mitm.store import FlowStore


class FakeClient:
    host = "10.0.0.9"


class FakeSession:
    def __init__(self):
        self.clients = {"lab.kernel": FakeClient()}
        self.primary = "lab.kernel"
        self.cfg = type("C", (), {"target_endpoint": "10.0.0.9:50074"})()

    def resolve_view_name(self, name: str = "", client_id: str = "") -> str:
        n = (name or "").strip().lower()
        return n if n else "lab.kernel"

    def machine_of(self, view: str) -> str:
        return view.rsplit(".", 1)[0]

    def require_client(self, name: str = ""):
        return self.clients["lab.kernel"]

    def assert_allowed(self, tool, action, args):
        return None

    def stamp_needed(self, view):
        return False

    def target_stamp(self, name=""):
        return None

    def record_tool_call(self, *a, **k):
        return None


class FakeRegistry:
    def __init__(self, trust):
        self.trust = trust

    def trust_for(self, machine):
        return self.trust


class FakeMgr:
    """Records manager calls; the state machine itself is covered in test_session."""

    def __init__(self):
        self.calls: list[tuple[str, dict]] = []

    async def reconcile(self, **kw):
        self.calls.append(("reconcile", kw))
        return {"action": "none"}

    async def start(self, **kw):
        self.calls.append(("start", kw))
        return {"ok": True, "session_id": "s"}

    async def stop(self, **kw):
        self.calls.append(("stop", kw))
        return {"ok": True, "state": "clean", "residue": []}

    async def renew(self, **kw):
        self.calls.append(("renew", kw))
        return {"ok": True}

    async def status(self, **kw):
        self.calls.append(("status", kw))
        return {"ok": True, "state": "idle"}

    async def audit(self, **kw):
        self.calls.append(("audit", kw))
        return {"ok": True, "residue": []}

    def sweep_local(self, **kw):
        self.calls.append(("sweep_local", kw))
        return {}

    def n(self, name):
        return sum(1 for c, _ in self.calls if c == name)


@pytest.fixture(autouse=True)
def fake_driver(monkeypatch):
    import pry.mitm.target as t

    class FakeDriver:
        def __init__(self, client):
            self.client = client

    monkeypatch.setattr(t, "TargetDriver", FakeDriver)


def mk(tmp_path: Path, *, allow=True, trust="lab", allow_reveal=True, mgr=None):
    cfg = PryConfig()
    cfg.security.allow_mitm = allow
    cfg.mitm.allow_reveal = allow_reveal
    cfg.artifacts.dir = str(tmp_path / "artifacts")
    (tmp_path / "artifacts").mkdir(parents=True, exist_ok=True)
    ledger = FindingsLedger(tmp_path / "artifacts" / "findings.db")
    bridge = IdaBridge(IdaConfigLite.from_config(cfg.ida), tmp_path / "artifacts")
    ctx = Context(cfg=cfg, session=FakeSession(), ledger=ledger, bridge=bridge)
    ctx._registry = FakeRegistry(trust)
    if mgr is not None:
        ctx._mitm_manager = mgr
        ctx._mitm_reconciled = set()
    srv = FastMCP("t")
    mitm_tool.register(srv, ctx)
    return srv, ctx


async def call(srv, args: dict) -> dict:
    res = await srv.call_tool("mitm_manage", args)
    body = getattr(res, "structured_content", None)
    if body is None:
        text = res.content[0].text if res.content else ""
        body = json.loads(text) if text else {}
    return body


def kind(body: dict) -> str:
    e = body.get("error")
    return (e.get("kind") if isinstance(e, dict) else None) or body.get("kind") or ""


# ------------------------------------------------------------------- gates --

async def test_start_refused_when_allow_mitm_off(tmp_path):
    mgr = FakeMgr()
    srv, _ = mk(tmp_path, allow=False, mgr=mgr)
    body = await call(srv, {"action": "start", "scope_domains": ["example.com"]})
    assert body["ok"] is False and kind(body) == "not_allowed"
    assert mgr.n("start") == 0


@pytest.mark.parametrize("trust", ["untrusted", "restricted"])
async def test_start_refused_below_lab_trust(tmp_path, trust):
    mgr = FakeMgr()
    srv, _ = mk(tmp_path, trust=trust, mgr=mgr)
    body = await call(srv, {"action": "start", "scope_domains": ["example.com"]})
    assert body["ok"] is False and kind(body) == "trust_too_low"
    assert mgr.n("start") == 0


async def test_renew_has_the_same_gates(tmp_path):
    mgr = FakeMgr()
    srv, _ = mk(tmp_path, allow=False, mgr=mgr)
    assert kind(await call(srv, {"action": "renew", "ttl_s": 60})) == "not_allowed"
    srv, _ = mk(tmp_path, trust="restricted", mgr=mgr)
    assert kind(await call(srv, {"action": "renew", "ttl_s": 60})) == "trust_too_low"
    assert mgr.n("renew") == 0


async def test_there_is_no_force_override(tmp_path):
    mgr = FakeMgr()
    srv, _ = mk(tmp_path, trust="untrusted", mgr=mgr)
    try:
        body = await call(srv, {"action": "start", "scope_domains": ["example.com"],
                                "force": True})
        refused = body.get("ok") is False
    except Exception:       # unknown argument rejected by the schema: also a refusal
        refused = True
    assert refused and mgr.n("start") == 0


async def test_start_passes_through_when_allowed_and_lab(tmp_path):
    mgr = FakeMgr()
    srv, _ = mk(tmp_path, mgr=mgr)
    body = await call(srv, {"action": "start", "scope_domains": ["example.com"],
                            "ttl_s": 900})
    assert body["ok"] is True and body["data"]["session_id"] == "s"
    kw = dict(mgr.calls)["start"]
    assert kw["machine"] == "lab" and kw["target_ip"] == "10.0.0.9"
    assert kw["scope_domains"] == ["example.com"] and kw["ttl_s"] == 900
    assert mgr.n("reconcile") == 1                    # first contact reconciles


async def test_start_requires_scope_domains(tmp_path):
    mgr = FakeMgr()
    srv, _ = mk(tmp_path, mgr=mgr)
    body = await call(srv, {"action": "start"})
    assert kind(body) == "bad_arg" and mgr.n("start") == 0


@pytest.mark.parametrize("act,extra", [("stop", {}), ("purge", {}),
                                       ("audit", {"purge": True})])
async def test_cleanup_verbs_are_never_gated(tmp_path, act, extra):
    mgr = FakeMgr()
    srv, _ = mk(tmp_path, allow=False, trust="untrusted", mgr=mgr)
    body = await call(srv, {"action": act, **extra})
    assert kind(body) not in ("not_allowed", "trust_too_low")
    assert mgr.n("stop" if act == "stop" else "audit") == 1


async def test_user_view_is_rejected(tmp_path):
    mgr = FakeMgr()
    srv, _ = mk(tmp_path, mgr=mgr)
    body = await call(srv, {"action": "status", "name": "lab.user"})
    assert body["ok"] is False and kind(body) == "bad_arg"
    assert mgr.n("status") == 0


async def test_actions_help_lists_every_verb(tmp_path):
    srv, _ = mk(tmp_path, mgr=FakeMgr())
    blob = json.dumps(await call(srv, {"action": "actions"}))
    for v in mitm_tool.MITM_ACTIONS:
        assert v in blob


# ---------------------------------------------------- flows: redact + reveal --

SECRETS = ("SECRETTOKEN", "COOKIEVAL", "hunter2", "TOPSECRET")


def seed_flows(tmp_path: Path) -> None:
    sid = "sess-0001"
    st = FlowStore(tmp_path / "artifacts" / "mitm" / sid / "flows.db")
    st.add_flow(
        session_id=sid, ts=time.time(), client_ip="10.0.0.9", scheme="https",
        host="api.example.com", port=443, method="POST",
        path="/login?password=hunter2&q=1",
        url="https://api.example.com/login?password=hunter2&q=1", status_code=200,
        req_headers=[["Authorization", "Bearer SECRETTOKEN"], ["Host", "api.example.com"]],
        resp_headers=[["Set-Cookie", "sid=COOKIEVAL"]],
        req_body=b'{"user":"a","password":"hunter2"}', resp_body=b'{"token":"TOPSECRET"}',
        req_content_type="application/json", resp_content_type="application/json")
    st.close()


async def test_flows_are_redacted_by_default(tmp_path):
    seed_flows(tmp_path)
    srv, _ = mk(tmp_path)
    blob = json.dumps(await call(srv, {"action": "flows"}))
    for secret in SECRETS:
        assert secret not in blob, secret
    assert "[redacted len=" in blob and "api.example.com" in blob


async def test_flow_and_har_redacted_by_default(tmp_path):
    seed_flows(tmp_path)
    srv, _ = mk(tmp_path)
    for args in ({"action": "flow", "id": 1}, {"action": "har"}):
        blob = json.dumps(await call(srv, args))
        assert "api.example.com" in blob
        for secret in SECRETS:
            assert secret not in blob, (args, secret)


async def test_reveal_is_per_category_and_logged_without_values(tmp_path):
    seed_flows(tmp_path)
    srv, ctx = mk(tmp_path)
    blob = json.dumps(await call(srv, {"action": "flow", "id": 1, "reveal": ["headers"]}))
    assert "SECRETTOKEN" in blob                              # revealed on request
    assert "hunter2" not in blob and "COOKIEVAL" not in blob  # other categories stay redacted
    rows = ctx.ledger.list_findings()
    reveal_rows = [r for r in rows if "revealed" in r.title]
    assert reveal_rows, rows
    logged = " ".join(f"{r.title} {r.description}" for r in reveal_rows)
    assert "SECRETTOKEN" not in logged and "hunter2" not in logged
    assert "headers" in logged                                # categories + flow ids recorded


async def test_reveal_disabled_by_config(tmp_path):
    seed_flows(tmp_path)
    srv, _ = mk(tmp_path, allow_reveal=False)
    body = await call(srv, {"action": "flow", "id": 1, "reveal": ["all"]})
    assert body["ok"] is False and kind(body) == "not_allowed"
    assert "SECRETTOKEN" not in json.dumps(body)


async def test_unknown_reveal_category_is_bad_arg(tmp_path):
    seed_flows(tmp_path)
    srv, _ = mk(tmp_path)
    body = await call(srv, {"action": "flows", "reveal": ["passwords"]})
    assert body["ok"] is False and kind(body) == "bad_arg"


async def test_flows_without_any_session_is_not_found(tmp_path):
    srv, _ = mk(tmp_path)
    body = await call(srv, {"action": "flows"})
    assert body["ok"] is False and kind(body) == "not_found"
