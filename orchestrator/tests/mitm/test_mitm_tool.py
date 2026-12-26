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


# ------------------------------------------------ flows: nothing left unsaid --

def seed_many(tmp_path: Path, n: int) -> None:
    st = FlowStore(tmp_path / "artifacts" / "mitm" / "sess-0001" / "flows.db")
    for i in range(n):
        st.add_flow(
            session_id="sess-0001", ts=float(i), client_ip="10.0.0.9",
            scheme="https", host="even.test" if i % 2 == 0 else "odd.test",
            port=443, method="GET", path=f"/item-{i:04d}",
            url=f"https://x.test/item-{i:04d}", status_code=200,
            req_headers=[], resp_headers=[], req_body=b"", resp_body=b"",
            req_content_type="", resp_content_type="")
    st.close()


async def test_flows_filter_searches_every_flow(tmp_path):
    seed_many(tmp_path, 450)
    srv, _ = mk(tmp_path)
    body = await call(srv, {"action": "flows", "filter": "item-0449"})
    assert [r["url"] for r in body["data"]["items"]] == ["https://x.test/item-0449"]
    assert body["summary"]["item_total"] == 1
    assert body["coverage"]["status"] == "complete"


@pytest.mark.parametrize("query, want", [
    ({}, 450), ({"host": "odd.test"}, 225), ({"filter": "item-01"}, 100)])
async def test_flows_pages_add_up_to_the_total(tmp_path, query, want):
    seed_many(tmp_path, 450)
    srv, _ = mk(tmp_path)
    seen: list[str] = []
    cursor = ""
    for _ in range(50):
        body = await call(srv, {"action": "flows", "limit": 20, "fields": ["url"],
                                "cursor": cursor, **query})
        assert body["summary"]["item_total"] == want
        seen += [r["url"] for r in body["data"]["items"]]
        cursor = body["summary"].get("next_cursor", "")
        assert body["summary"]["truncated"] is bool(cursor)
        if not cursor:
            break
    assert len(seen) == len(set(seen)) == want


async def test_flows_last_seq_never_skips_unseen_matches(tmp_path):
    seed_many(tmp_path, 450)
    srv, _ = mk(tmp_path)
    seen: list[str] = []
    seq = 0
    for _ in range(20):
        body = await call(srv, {"action": "flows", "limit": 20, "fields": ["url"],
                                "filter": "item-01", "since_seq": seq})
        if not body["data"]["items"]:
            break
        seen += [r["url"] for r in body["data"]["items"]]
        seq = body["data"]["last_seq"]
    assert len(seen) == len(set(seen)) == 100


async def test_flows_filter_says_when_it_gave_up(tmp_path, monkeypatch):
    seed_many(tmp_path, 450)
    monkeypatch.setattr(mitm_tool, "_FILTER_SCAN_MAX", 200)
    srv, _ = mk(tmp_path)
    body = await call(srv, {"action": "flows", "filter": "item-0449"})
    assert body["data"]["items"] == []
    assert body["coverage"]["status"] == "partial"
    assert body["coverage"]["limits"] == ["filter_scan_cap"]


async def test_har_says_how_much_it_exported(tmp_path):
    seed_many(tmp_path, 100)
    srv, _ = mk(tmp_path)
    body = await call(srv, {"action": "har"})
    assert body["coverage"]["status"] == "partial"
    assert any("36 of 100 flows are not in this export" in w
               and "since_seq=64" in w for w in body["warnings"])
    body = await call(srv, {"action": "har", "since_seq": 98})
    assert body["coverage"]["status"] == "complete" and not body.get("warnings")


@pytest.mark.parametrize("verbosity", ["compact", "normal", "full"])
async def test_flows_filter_reads_whole_bodies(tmp_path, verbosity):
    st = FlowStore(tmp_path / "artifacts" / "mitm" / "sess-0001" / "flows.db")
    for body, cut in ((b"x" * 3000 + b"needle", False), (b"cut off", True)):
        st.add_flow(
            session_id="sess-0001", ts=1.0, client_ip="1.1.1.1", scheme="https",
            host="h.test", port=443, method="GET", path="/", url="https://h.test/",
            status_code=200, req_headers=[], resp_headers=[], req_body=b"",
            resp_body=body, req_content_type="", resp_content_type="text/plain",
            resp_body_truncated=cut)
    st.close()
    srv, _ = mk(tmp_path)
    body = await call(srv, {"action": "flows", "filter": "needle",
                            "verbosity": verbosity, "fields": ["id"]})
    assert body["summary"]["item_total"] == 1
    assert body["coverage"]["limits"] == ["bodies_cut_at_capture"]


async def test_flows_filter_says_that_secrets_were_not_searched(tmp_path):
    seed_flows(tmp_path)
    srv, _ = mk(tmp_path)
    body = await call(srv, {"action": "flows", "filter": "SECRETTOKEN"})
    assert body["data"]["items"] == []
    assert body["coverage"]["limits"] == ["redacted_values"]
    assert any("reveal=" in w for w in body["warnings"])
    assert "SECRETTOKEN" not in json.dumps(body["warnings"])
