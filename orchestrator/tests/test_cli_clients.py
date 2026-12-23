"""`pry clients` — JSONC editing, client adapters and the CLI wiring."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from pry.cli import jsonc, main
from pry.cli import mcp_clients as mc

REPO = Path(__file__).resolve().parents[2]
URL = mc.DEFAULT_URL


# --------------------------------------------------------------------- jsonc

def test_set_into_empty_text_creates_chain():
    out = jsonc.set_member("", ("mcp",), "pry", {"url": URL})
    assert json.loads(out) == {"mcp": {"pry": {"url": URL}}}


def test_insert_keeps_comments_and_other_keys():
    src = ('{\n  // my theme\n  "theme": "dark", /* inline */\n'
           '  "mcp": {\n    "other": {"url": "x"}\n  }\n}\n')
    out = jsonc.set_member(src, ("mcp",), "pry", {"url": URL})
    assert "// my theme" in out and "/* inline */" in out
    assert out.startswith('{\n  // my theme\n  "theme": "dark",')
    assert jsonc.loads(out) == {"theme": "dark",
                                "mcp": {"other": {"url": "x"}, "pry": {"url": URL}}}
    # inserted member follows the file's indentation
    assert '\n    "pry": {\n      "url"' in out


def test_insert_after_trailing_comma():
    src = '{\n  "a": 1,\n}\n'
    out = jsonc.set_member(src, (), "b", 2)
    assert jsonc.loads(out) == {"a": 1, "b": 2}


def test_insert_missing_container_into_existing_root():
    src = '{\n  "$schema": "s"\n}'
    out = jsonc.set_member(src, ("mcp",), "pry", {"enabled": True})
    assert jsonc.loads(out) == {"$schema": "s", "mcp": {"pry": {"enabled": True}}}


def test_insert_into_empty_object():
    out = jsonc.set_member('{"mcpServers": {}}', ("mcpServers",), "pry", {"u": 1})
    assert jsonc.loads(out) == {"mcpServers": {"pry": {"u": 1}}}


def test_replace_existing_value_in_place():
    src = '{\n  "mcpServers": {\n    "pry": {"url": "old"}, // keep me\n    "z": 1\n  }\n}\n'
    out = jsonc.set_member(src, ("mcpServers",), "pry", {"url": "new"})
    assert "// keep me" in out
    assert jsonc.loads(out) == {"mcpServers": {"pry": {"url": "new"}, "z": 1}}


@pytest.mark.parametrize("key,left", [
    ("a", {"b": 2, "c": 3}), ("b", {"a": 1, "c": 3}), ("c", {"a": 1, "b": 2})])
def test_remove_first_middle_last(key, left):
    src = '{\n  "s": {\n    "a": 1,\n    "b": 2,\n    "c": 3\n  }\n}\n'
    out = jsonc.remove_member(src, ("s",), key)
    assert jsonc.loads(out) == {"s": left}


def test_remove_only_member_and_absent_key():
    out = jsonc.remove_member('{"s": {"a": 1}}', ("s",), "a")
    assert jsonc.loads(out) == {"s": {}}
    assert jsonc.remove_member('{"s": {}}', ("s",), "a") == '{"s": {}}'


def test_crlf_and_bom_preserved():
    src = "﻿{\r\n  \"a\": 1\r\n}\r\n"
    out = jsonc.set_member(src, (), "b", {"x": 1})
    assert out.startswith("﻿") and "\n" not in out.replace("\r\n", "")
    assert jsonc.loads(out) == {"a": 1, "b": {"x": 1}}


def test_slashes_inside_strings_are_not_comments():
    src = '{"$schema": "https://opencode.ai/config.json", "g": "a/*b"}'
    assert not jsonc.has_comments(src)
    assert jsonc.loads(src)["g"] == "a/*b"


@pytest.mark.parametrize("bad", ['{"a": }', '{"a": 1', "[1, 2]", '{"a": 1} x'])
def test_invalid_input_raises(bad):
    with pytest.raises(jsonc.JsoncError):
        jsonc.set_member(bad, (), "k", 1)


def test_non_object_container_raises():
    with pytest.raises(jsonc.JsoncError):
        jsonc.set_member('{"mcp": []}', ("mcp",), "pry", {})


# ------------------------------------------------------------------ adapters

@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    (h / "AppData").mkdir(parents=True)
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("APPDATA", str(h / "AppData"))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setattr(mc, "_which", lambda exe: None)
    return h


def _desktop(home: Path) -> Path:
    return home / "AppData" / "Claude" / "claude_desktop_config.json"


def test_add_creates_opencode_file_with_schema(home):
    c = mc.add(mc.BY_ID["opencode"], URL)
    assert c.action == "added" and c.backup is None
    data = json.loads((home / ".config" / "opencode" / "opencode.json").read_text())
    assert data["$schema"] == "https://opencode.ai/config.json"
    assert data["mcp"] == {"servers": {"pry": {"type": "remote", "url": URL}}}


def test_opencode_entry_moves_from_the_old_place(home):
    a = mc.BY_ID["opencode"]
    p = home / ".config" / "opencode" / "opencode.jsonc"
    p.parent.mkdir(parents=True)
    p.write_text('{\n  // keep\n  "mcp": {\n    "other": {"type": "local"},\n'
                 '    "pry": {"type": "remote", "url": "http://old/mcp", '
                 '"enabled": true}\n  }\n}\n', encoding="utf-8")
    assert mc.status(a, URL).url == "http://old/mcp"
    c = mc.add(a, URL)
    assert c.action == "updated" and c.backup
    text = p.read_text(encoding="utf-8")
    assert "// keep" in text
    assert jsonc.loads(text)["mcp"] == {
        "other": {"type": "local"},
        "servers": {"pry": {"type": "remote", "url": URL}}}
    assert mc.add(a, URL).action == "unchanged"


def test_opencode_remove_finds_the_old_place(home):
    a = mc.BY_ID["opencode"]
    p = home / ".config" / "opencode" / "opencode.json"
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"mcp": {"pry": {"url": URL}}}), encoding="utf-8")
    assert mc.remove(a).action == "removed"
    assert not mc.status(a, URL).registered


def test_add_prefers_existing_jsonc(home):
    p = home / ".config" / "kilo" / "kilo.jsonc"
    p.parent.mkdir(parents=True)
    p.write_text('{\n  // keep\n  "snapshot": false\n}\n', encoding="utf-8")
    c = mc.add(mc.BY_ID["kilo"], URL)
    assert c.action == "added" and Path(c.location) == p and c.backup
    assert "// keep" in p.read_text(encoding="utf-8")
    assert Path(c.backup).read_text(encoding="utf-8").startswith('{\n  // keep')


def test_add_keeps_other_servers_then_is_idempotent(home):
    p = _desktop(home)
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"mcpServers": {"other": {"command": "x"}},
                             "prefs": {"a": 1}}, indent=2), encoding="utf-8")
    a = mc.BY_ID["claude-desktop"]
    assert mc.add(a, URL).action == "added"
    data = json.loads(p.read_text())
    assert data["mcpServers"]["other"] == {"command": "x"}
    assert data["prefs"] == {"a": 1}
    assert mc.add(a, URL).action == "unchanged"
    assert mc.status(a, URL).matches


def test_stale_url_is_updated(home):
    a = mc.BY_ID["cursor"]
    mc.add(a, "http://127.0.0.1:9999/mcp")
    st = mc.status(a, URL)
    assert st.registered and not st.matches
    assert mc.add(a, URL).action == "updated"
    assert mc.status(a, URL).matches


def test_existing_bridge_is_kept_unless_http(home):
    p = _desktop(home)
    p.parent.mkdir(parents=True)
    p.write_text(json.dumps({"mcpServers": {"pry": mc.stdio_fallback_entry(URL)}}),
                 encoding="utf-8")
    a = mc.BY_ID["claude-desktop"]
    c = mc.add(a, URL)
    assert c.action == "unchanged" and "bridge" in c.message
    assert mc.add(a, URL, transport="http").action == "updated"
    assert json.loads(p.read_text())["mcpServers"]["pry"]["type"] == "http"


def test_token_written_as_header_or_flagged(home):
    c = mc.add(mc.BY_ID["opencode"], URL, token="t0k")
    assert c.action == "added"
    p = home / ".config" / "opencode" / "opencode.json"
    assert json.loads(p.read_text())["mcp"]["servers"]["pry"]["headers"] == {
        "Authorization": "Bearer t0k"}
    c = mc.add(mc.BY_ID["pi"], URL, token="t0k")
    assert "by hand" in c.message
    assert "headers" not in json.loads(Path(c.location).read_text())["mcpServers"]["pry"]


def test_unparseable_file_is_left_alone(home):
    p = _desktop(home)
    p.parent.mkdir(parents=True)
    p.write_text("{ not json", encoding="utf-8")
    c = mc.add(mc.BY_ID["claude-desktop"], URL)
    assert c.action == "failed"
    assert p.read_text() == "{ not json"
    assert not list(p.parent.glob("*.bak-*"))


def test_dry_run_writes_nothing(home):
    c = mc.add(mc.BY_ID["cursor"], URL, dry_run=True)
    assert c.action == "added" and "+" in c.diff
    assert not (home / ".cursor" / "mcp.json").exists()


def test_remove(home):
    a = mc.BY_ID["devin"]
    assert mc.remove(a).action == "absent"
    mc.add(a, URL)
    c = mc.remove(a)
    assert c.action == "removed" and c.backup
    assert not mc.status(a, URL).registered
    assert mc.remove(a).action == "absent"


@pytest.mark.parametrize("client,template", [
    ("claude-desktop", "claude_desktop.config.json"),
    ("cursor", "cursor.mcp.json"),
    ("opencode", "opencode.json"),
    ("kilo", "kilo.json"),
    ("devin", "devin.mcp_config.json"),
    ("antigravity", "antigravity.mcp_config.json"),
    ("pi", "pi.mcp.json"),
])
def test_entries_match_committed_templates(client, template):
    a = mc.BY_ID[client]
    tpl = json.loads((REPO / "configs" / "mcp_clients" / template).read_text())
    for part in a.key_path:
        tpl = tpl[part]
    assert a.entry is not None
    assert a.entry(URL, None) == tpl["pry"]


# --------------------------------------------------------- Claude Code (CLI)

def test_claude_code_cli_update(home, monkeypatch):
    calls: list[list[str]] = []

    class R:
        def __init__(self, out="", rc=0):
            self.stdout, self.stderr, self.returncode = out, "", rc

    def fake_run(argv):
        calls.append(argv[1:])
        if argv[1:3] == ["mcp", "get"]:
            return R("pry:\n  Scope: User config\n  URL: http://old/mcp\n")
        return R()

    monkeypatch.setattr(mc, "_which", lambda exe: "claude")
    monkeypatch.setattr(mc, "_run", fake_run)
    c = mc.add(mc.BY_ID["claude-code"], URL, token="t")
    assert c.action == "updated"
    assert ["mcp", "remove", "--scope", "user", "pry"] in calls
    assert calls[-1] == ["mcp", "add", "--transport", "http", "--scope", "user",
                         "pry", URL, "--header", "Authorization: Bearer t"]


def test_claude_code_project_scope_is_not_ours(home, monkeypatch):
    class R:
        stdout, stderr, returncode = "pry:\n  Scope: Project config\n  URL: x\n", "", 0
    monkeypatch.setattr(mc, "_which", lambda exe: "claude")
    monkeypatch.setattr(mc, "_run", lambda argv: R())
    assert not mc.status(mc.BY_ID["claude-code"], URL).registered


def test_claude_code_missing_cli_is_skipped_with_command(home):
    c = mc.add(mc.BY_ID["claude-code"], URL)
    assert c.action == "skipped" and "claude mcp add" in c.message


# ----------------------------------------------------------------------- CLI

@pytest.fixture
def cfg(tmp_path, monkeypatch):
    p = tmp_path / "local.yaml"
    p.write_text("mcp:\n  bind: 0.0.0.0\n  port: 9001\n  path: /mcp\n",
                 encoding="utf-8")
    monkeypatch.setenv("PRY_CONFIG", str(p))
    return p


def test_cli_list_json_uses_config_url(home, cfg, capsys):
    assert main(["clients", "list", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["url"] == "http://127.0.0.1:9001/mcp"
    assert {c["client"] for c in out["clients"]} == set(mc.BY_ID)


def test_cli_add_and_remove(home, cfg, capsys):
    assert main(["clients", "add", "opencode", "cursor", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert [c["action"] for c in out["changes"]] == ["added", "added"]
    assert main(["clients", "remove", "--all", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert sorted(c["client"] for c in out["changes"]) == ["cursor", "opencode"]


def test_cli_add_without_names_needs_tty(home, cfg, capsys):
    assert main(["clients", "add"]) == 2


def test_cli_unknown_client(home, cfg):
    assert main(["clients", "add", "nope"]) == 2


def test_cli_stdio_fallback_only_for_desktop(home, cfg):
    assert main(["clients", "add", "cursor", "--stdio-fallback"]) == 2


def test_cli_snippet(home, cfg, capsys):
    assert main(["clients", "snippet", "opencode", "--url", URL]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["mcp"]["servers"]["pry"]["url"] == URL
