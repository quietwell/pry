"""Item 2b — ``dump_manage`` arm / disarm / collect crash dumps.

WER LocalDumps is the mechanism: per image, fires however the process
dies (including a ``WerFault`` kill from a fault in injected code, which
is how ``exec_manage call`` and ``memory_manage inject`` take a target
down), needs no debugger, and perturbs nothing while the process runs.

The contracts under test are the ones that make a tool like this
trustworthy rather than a one-way machine-wide change:

* arming records the prior registry state, and disarm restores it;
* disarm refuses to touch a key this session did not arm, so an
  operator's own LocalDumps setup is never deleted behind their back;
* the arm response states that LocalDumps is read at process START, so
  an already-running target must be restarted — the sentence that was
  worth an hour in the reported session;
* a "no dump found" answer explains the restart caveat instead of
  looking like "it did not crash".

The registry fake runs the REAL ``reg_get`` / ``reg_set`` / ``reg_enum`` /
``reg_delete`` client code over an in-memory hive that answers as the agent
does, so a result shape the client never produces cannot be faked.
"""
from __future__ import annotations

import json

import pytest

from pry.agent_client.kernel import KernelMixin
from pry.generated import pry_pb2 as pb
from pry.mcp.tools import dump_crash as DC

_WER = r"SOFTWARE\Microsoft\Windows\Windows Error Reporting"
_ABSENT = "gle=2 The system cannot find the file specified."
_DENIED = "gle=5 Access is denied."


class _Registry(KernelMixin):
    """One hive: ``{key.lower(): {value.lower(): (name, type, bytes)}}``."""

    def __init__(self):
        self.keys: dict[str, dict] = {}
        self.create(_WER)
        self.calls: list[tuple] = []
        self.denied: set[str] = set()      # "Get" | "Set" | "Enum" | "Delete"
        self.registry = type("_Stub", (), {m: m for m in (
            "Get", "Set", "Enum", "Delete")})()

    def create(self, key):
        parts = key.lower().split("\\")
        for i in range(len(parts)):
            self.keys.setdefault("\\".join(parts[:i + 1]), {})

    def put(self, key, name, rtype, data):
        self.create(key)
        self.keys[key.lower()][name.lower()] = (name, rtype, bytes(data))

    def values(self, key):
        """``{name: (type, bytes)}``, or ``None`` for an absent key."""
        got = self.keys.get(key.lower())
        if got is None:
            return None
        return {name: (t, d) for name, t, d in got.values()}

    def _subkeys(self, key):
        head = key.lower() + "\\"
        return [k[len(head):] for k in self.keys
                if k.startswith(head) and "\\" not in k[len(head):]]

    async def _call(self, rpc, q):
        def fail(cls, error):
            return cls(status=pb.OpStatus(ok=False, error=error))

        ok = pb.OpStatus(ok=True)
        key = q.subkey.lower()
        have = self.keys.get(key)
        if rpc == "Get":
            self.calls.append(("reg_get", q.hive, q.subkey, q.value))
            if rpc in self.denied:
                return fail(pb.RegGetResponse, "RegOpenKeyExW " + _DENIED)
            if have is None:
                return fail(pb.RegGetResponse, "RegOpenKeyExW " + _ABSENT)
            if q.value.lower() not in have:
                return fail(pb.RegGetResponse,
                            "RegQueryValueExW(size) " + _ABSENT)
            _, rtype, data = have[q.value.lower()]
            return pb.RegGetResponse(
                status=ok, type=rtype, data=data,
                data_str=(data.decode("utf-16-le").rstrip("\0")
                          if rtype in (1, 2) else ""),
                data_qword=(int.from_bytes(data, "little")
                            if rtype in (4, 11) else 0))
        if rpc == "Set":
            self.calls.append(("reg_set", q.hive, q.subkey, q.value, q.type,
                               q.data, q.create_subkey))
            if rpc in self.denied:
                return fail(pb.RegSetResponse, "open/create " + _DENIED)
            if have is None and not q.create_subkey:
                return fail(pb.RegSetResponse, "open/create " + _ABSENT)
            self.put(q.subkey, q.value, q.type, q.data)
            return pb.RegSetResponse(status=ok)
        if rpc == "Enum":
            if rpc in self.denied:
                return fail(pb.RegEnumResponse, "RegOpenKeyExW " + _DENIED)
            if have is None:
                return fail(pb.RegEnumResponse, "RegOpenKeyExW " + _ABSENT)
            return pb.RegEnumResponse(
                status=ok, subkeys=self._subkeys(q.subkey),
                values=[pb.RegValueMeta(name=n, type=t, size=len(d))
                        for n, t, d in have.values()])
        self.calls.append(("reg_delete", q.hive, q.subkey, q.value,
                           q.recursive))
        if rpc in self.denied:
            return fail(pb.RegDeleteResponse, "RegDeleteKeyExW " + _DENIED)
        if have is None:
            return fail(pb.RegDeleteResponse, "open " + _ABSENT)
        if q.value:
            if have.pop(q.value.lower(), None) is None:
                return fail(pb.RegDeleteResponse,
                            "RegDeleteValueW " + _ABSENT)
        elif self._subkeys(q.subkey) and not q.recursive:
            return fail(pb.RegDeleteResponse, "RegDeleteKeyExW " + _DENIED)
        else:
            for k in [k for k in self.keys
                      if k == key or k.startswith(key + "\\")]:
                del self.keys[k]
        return pb.RegDeleteResponse(status=ok)


class _Client(_Registry):
    def __init__(self, *, prior=None, set_fails=False,
                 listing=None, list_raises=False, procs=None):
        super().__init__()
        for name, value in (prior or {}).items():
            if isinstance(value, str):
                self.put(DC._key_for("target.exe"), name, DC._REG_EXPAND_SZ,
                         DC._sz(value))
            else:
                self.put(DC._key_for("target.exe"), name, DC._REG_DWORD,
                         DC._u32(value))
        if set_fails:
            self.denied.add("Set")
        self._listing = listing if listing is not None else []
        self._list_raises = list_raises
        self._procs = procs or [{"pid": 7312, "image_name": "target.exe"}]

    async def file_list_dir(self, path, recursive=False, max_entries=2000):
        self.calls.append(("list_dir", path))
        if self._list_raises:
            raise RuntimeError("path not found")
        return list(self._listing)

    async def mem_processes(self):
        return list(self._procs)

    def names(self):
        return [c[0] for c in self.calls]

    def sets(self):
        return {c[3]: c for c in self.calls if c[0] == "reg_set"}


class _Sess:
    def __init__(self):
        self.clients = {"lab.user": object()}

    @staticmethod
    def resolve_view_name(n):
        return n or "lab.user"


class _Ctx:
    def __init__(self, tmp_path=None):
        self.session = _Sess()
        self._crash_arm: dict[tuple[str, str], dict] = {}
        self._tmp = tmp_path

        class _Cfg:
            @staticmethod
            def artifacts_dir():
                return str(tmp_path) if tmp_path else "."
        self.cfg = _Cfg()


async def _arm(ctx, c, **kw):
    kw.setdefault("image", "target.exe")
    return json.loads(await DC.do_arm(ctx, c, **kw))


# ---------------------------------------------------------- arm ----

@pytest.mark.asyncio
async def test_arm_writes_the_three_values():
    ctx, c = _Ctx(), _Client()
    body = await _arm(ctx, c)
    assert body["ok"] is True
    s = c.sets()
    assert set(s) == {"DumpFolder", "DumpCount", "DumpType"}
    # Under the per-image LocalDumps subkey.
    assert s["DumpFolder"][2].endswith(r"LocalDumps\target.exe")
    assert s["DumpFolder"][1] == "HKLM"
    # REG_EXPAND_SZ for the folder, REG_DWORD for the counters.
    assert s["DumpFolder"][4] == DC._REG_EXPAND_SZ
    assert s["DumpCount"][4] == DC._REG_DWORD
    assert s["DumpType"][4] == DC._REG_DWORD
    # create_subkey, because the per-image key usually does not exist.
    assert s["DumpType"][6] is True


@pytest.mark.asyncio
async def test_arm_defaults_to_a_full_dump():
    """A mini dump of a faulting shellcode thread often lacks the private
    page the fault was in — which is the thing we came for."""
    ctx, c = _Ctx(), _Client()
    body = await _arm(ctx, c)
    assert body["dump_type"] == DC.DUMP_TYPE_FULL
    assert body["dump_type_name"] == "full"
    assert c.sets()["DumpType"][5] == (2).to_bytes(4, "little")


@pytest.mark.asyncio
async def test_arm_says_the_target_must_be_restarted():
    """The sentence that was worth an hour."""
    body = await _arm(_Ctx(), _Client())
    assert "process STARTS" in body["note"]
    assert "restart" in body["note"]


@pytest.mark.asyncio
async def test_arm_names_the_follow_up_verbs():
    body = await _arm(_Ctx(), _Client())
    assert "collect_crash" in body["next"]
    assert "disarm_crash_dumps" in body["next"]


@pytest.mark.asyncio
async def test_arm_records_the_prior_state():
    ctx, c = _Ctx(), _Client(prior={"DumpFolder": r"C:\old",
                                    "DumpCount": 3})
    body = await _arm(ctx, c)
    assert body["prior"]["existed"] is True
    assert body["prior"]["dump_folder"] == r"C:\old"
    assert ctx._crash_arm[("lab.user", "target.exe")]["prior"]["existed"]


@pytest.mark.asyncio
async def test_arm_records_absence_when_the_key_is_new():
    ctx, c = _Ctx(), _Client()
    body = await _arm(ctx, c)
    assert body["prior"]["existed"] is False


@pytest.mark.asyncio
async def test_arm_resolves_the_image_from_a_pid():
    ctx, c = _Ctx(), _Client()
    body = await _arm(ctx, c, image="", pid=7312)
    assert body["image"] == "target.exe"


@pytest.mark.asyncio
async def test_arm_without_image_or_pid_is_bad_arg():
    body = json.loads(await DC.do_arm(_Ctx(), _Client()))
    assert body["ok"] is False
    assert body["kind"] == "bad_arg"


@pytest.mark.asyncio
async def test_arm_rejects_an_invalid_dump_type():
    body = await _arm(_Ctx(), _Client(), dump_type=7)
    assert body["kind"] == "bad_arg"
    assert "1 (mini)" in body["error"]


@pytest.mark.asyncio
async def test_arm_reports_a_denied_write_and_what_it_got_through():
    ctx, c = _Ctx(), _Client(set_fails=True)
    body = await _arm(ctx, c)
    assert body["ok"] is False
    assert body["kind"] == "write_failed"
    assert body["written"] == []
    assert "elevated" in body["hint"]
    # Nothing was recorded, so disarm will not claim to restore anything.
    assert ctx._crash_arm == {}


@pytest.mark.asyncio
async def test_custom_dump_dir_and_count():
    ctx, c = _Ctx(), _Client()
    body = await _arm(ctx, c, dump_dir=r"D:\dumps", dump_count=50)
    assert body["dump_dir"] == r"D:\dumps"
    assert body["dump_count"] == 50
    assert c.sets()["DumpCount"][5] == (50).to_bytes(4, "little")


# ------------------------------------------------------- disarm ----

@pytest.mark.asyncio
async def test_disarm_deletes_a_key_it_created():
    ctx, c = _Ctx(), _Client()
    await _arm(ctx, c)
    body = json.loads(await DC.do_disarm(ctx, c, image="target.exe"))
    assert body["ok"] is True
    assert body["restored"] == "deleted"
    assert "reg_delete" in c.names()


@pytest.mark.asyncio
async def test_disarm_restores_prior_values():
    ctx = _Ctx()
    c = _Client(prior={"DumpFolder": r"C:\old", "DumpCount": 3,
                       "DumpType": 1})
    await _arm(ctx, c)
    c.calls.clear()
    body = json.loads(await DC.do_disarm(ctx, c, image="target.exe"))
    assert body["ok"] is True
    assert set(body["restored"]) == {"DumpFolder", "DumpCount", "DumpType"}
    assert "reg_delete" not in c.names()
    assert c.sets()["DumpCount"][5] == (3).to_bytes(4, "little")


@pytest.mark.asyncio
async def test_disarm_refuses_a_key_this_session_did_not_arm():
    """An operator's own LocalDumps setup must never be deleted behind
    their back."""
    ctx, c = _Ctx(), _Client()
    body = json.loads(await DC.do_disarm(ctx, c, image="other.exe"))
    assert body["ok"] is False
    assert body["kind"] == "not_found"
    assert "never deleted behind your back" in body["hint"]
    assert "reg_delete" not in c.names()


@pytest.mark.asyncio
async def test_disarm_is_idempotent():
    ctx, c = _Ctx(), _Client()
    await _arm(ctx, c)
    first = json.loads(await DC.do_disarm(ctx, c, image="target.exe"))
    second = json.loads(await DC.do_disarm(ctx, c, image="target.exe"))
    assert first["ok"] is True
    assert second["ok"] is False and second["kind"] == "not_found"


@pytest.mark.asyncio
async def test_disarm_without_image_is_bad_arg():
    body = json.loads(await DC.do_disarm(_Ctx(), _Client()))
    assert body["kind"] == "bad_arg"


# ------------------------------------------------------ collect ----

def _entry(name, mtime, size=2048):
    return {"name": name, "mtime_unix": mtime, "size": size, "dir": False}


@pytest.mark.asyncio
async def test_collect_with_no_dump_explains_the_restart_caveat():
    """A "not found" must not look like "it did not crash"."""
    ctx, c = _Ctx(), _Client(listing=[])
    body = json.loads(await DC.do_collect(ctx, c, image="target.exe"))
    assert body["ok"] is False
    assert body["kind"] == "not_found"
    assert "process start" in body["hint"]
    assert "restart" in body["hint"]


@pytest.mark.asyncio
async def test_collect_unreadable_dir_points_at_arm():
    ctx, c = _Ctx(), _Client(list_raises=True)
    body = json.loads(await DC.do_collect(ctx, c, image="target.exe"))
    assert body["kind"] == "not_found"
    assert "arm_crash_dumps" in body["hint"]


@pytest.mark.asyncio
async def test_collect_fetch_false_reports_without_parsing():
    ctx = _Ctx()
    c = _Client(listing=[_entry("target.exe.1234.dmp", 200)])
    body = json.loads(await DC.do_collect(ctx, c, image="target.exe",
                                           fetch=False))
    assert body["ok"] is True
    assert body["dump"]["name"] == "target.exe.1234.dmp"
    assert "not pulled" in body["note"] or "left on the target" in \
        body["note"]
    assert "exception" not in body


@pytest.mark.asyncio
async def test_collect_picks_the_newest_matching_dump():
    ctx = _Ctx()
    c = _Client(listing=[_entry("target.exe.1.dmp", 100),
                         _entry("target.exe.2.dmp", 900),
                         _entry("other.exe.3.dmp", 950)])
    body = json.loads(await DC.do_collect(ctx, c, image="target.exe",
                                           fetch=False))
    assert body["dump"]["name"] == "target.exe.2.dmp"
    assert body["dumps_matched"] == 2
    assert body["dumps_seen"] == 3


@pytest.mark.asyncio
async def test_collect_filters_dumps_older_than_the_arm():
    """A stale dump from a previous run must not be mistaken for this
    run's crash."""
    ctx = _Ctx()
    c = _Client(listing=[_entry("target.exe.old.dmp", 100)])
    ctx._crash_arm[("lab.user", "target.exe")] = {
        "image": "target.exe", "prior": {}, "dump_dir": DC.DEFAULT_DUMP_DIR,
        "armed_at_ms": 500_000,          # 500 s, newer than mtime 100
    }
    body = json.loads(await DC.do_collect(ctx, c, image="target.exe",
                                           fetch=False))
    assert body["ok"] is False
    assert body["kind"] == "not_found"
    assert "since_ms=1" in body["hint"]


@pytest.mark.asyncio
async def test_since_ms_override_ignores_the_arm_timestamp():
    ctx = _Ctx()
    c = _Client(listing=[_entry("target.exe.old.dmp", 100)])
    ctx._crash_arm[("lab.user", "target.exe")] = {
        "image": "target.exe", "prior": {},
        "dump_dir": DC.DEFAULT_DUMP_DIR, "armed_at_ms": 500_000}
    body = json.loads(await DC.do_collect(ctx, c, image="target.exe",
                                           since_ms=1, fetch=False))
    assert body["ok"] is True


@pytest.mark.asyncio
async def test_collect_uses_the_armed_dump_dir():
    ctx = _Ctx()
    c = _Client(listing=[])
    ctx._crash_arm[("lab.user", "target.exe")] = {
        "image": "target.exe", "prior": {}, "dump_dir": r"D:\custom",
        "armed_at_ms": 0}
    await DC.do_collect(ctx, c, image="target.exe")
    assert ("list_dir", r"D:\custom") in c.calls


@pytest.mark.asyncio
async def test_collect_parses_a_real_minidump(tmp_path, monkeypatch):
    """End to end over the fixed parser: exception record, faulting
    attribution, modules."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    from test_gap02_crash_capture import _PRIVATE_VA, _build_mdmp

    dmp = _build_mdmp(tmp_path / "target.exe.1.dmp",
                      exc_code=0xC0000005, exc_addr=_PRIVATE_VA)

    ctx = _Ctx(tmp_path)
    c = _Client(listing=[_entry("target.exe.1.dmp", 900)])

    async def _fake_dl(_c, _remote, local):
        Path(local).write_bytes(Path(dmp).read_bytes())
        return True

    from pry.mcp.tools import dump as _dump
    monkeypatch.setattr(_dump, "_download_atomic", _fake_dl)

    body = json.loads(await DC.do_collect(ctx, c, image="target.exe"))
    assert body["ok"] is True, body
    assert body["format"] == "mdmp"
    assert body["exception"]["code"] == hex(0xC0000005)
    # The injected-shellcode case: no module owns the address.
    assert body["faulting"]["in_module"] is False
    assert body["faulting"]["module"] == "<private>"
    assert body["modules_total"] == 2
    # And the stack came through, which needed the stream-5 fix.
    assert body["stack_qwords"]


@pytest.mark.asyncio
async def test_collect_labels_a_fault_inside_an_injected_page(
        tmp_path, monkeypatch):
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    from test_gap02_crash_capture import _PRIVATE_VA, _build_mdmp

    dmp = _build_mdmp(tmp_path / "target.exe.2.dmp",
                      exc_addr=_PRIVATE_VA + 0x41)
    ctx = _Ctx(tmp_path)
    c = _Client(listing=[_entry("target.exe.2.dmp", 900)])

    async def _fake_dl(_c, _remote, local):
        Path(local).write_bytes(Path(dmp).read_bytes())
        return True

    from pry.mcp.tools import dump as _dump
    monkeypatch.setattr(_dump, "_download_atomic", _fake_dl)

    body = json.loads(await DC.do_collect(
        ctx, c, image="target.exe",
        injected_base=_PRIVATE_VA, injected_size=0x1000))
    f = body["faulting"]
    assert f["in_injected_page"] is True
    assert f["offset_in_blob"] == 0x41
    assert f["injected_base"] == hex(_PRIVATE_VA)
