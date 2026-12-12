"""Item 1 — ``memory_manage(action='inject')``.

Every primitive this composes already existed on both views
(``Memory.Alloc``/``Write``/``Protect``/``Free`` and
``Exec.CallFunction``, which the umagent serves for user space through
the shared ``call_user.cpp``). The gaps were: four round trips, no
cleanup when one of them failed, no preflight, an undiscoverable
mandatory ordering, and ``CallUser``'s own marshalling stub costing a
second private RX allocation per call.

The tests that matter most here are the cleanup ones. A verb that leaks
a private RX page in the target on every failed experiment is worse than
the four manual calls it replaces.
"""
from __future__ import annotations

import json

import pytest

from pry.mcp.tools.mem import inject as I


class _Client:
    """Records the primitive calls and lets each be made to fail."""

    def __init__(self, *, dyn_prohibit=False, dyn_opt_out=False,
                 dyn_audit=False, mitigations_ok=True,
                 alloc=0x1F2C0000, written=None, call=None,
                 fail_at=None, no_mitigations=False,
                 inject_version=1):
        self.calls: list[tuple] = []
        self._alloc = alloc
        self._written = written
        self._call = call or {"ok": True, "exit_code": 0,
                              "return_value": 0, "last_error": 0,
                              "timed_out": False, "exception": False,
                              "thread_tid": 9044, "stub_va": 0}
        self._fail_at = fail_at
        self._dyn = {"prohibit": dyn_prohibit,
                     "allow_thread_opt_out": dyn_opt_out,
                     "audit": dyn_audit}
        self._mit_ok = mitigations_ok
        self._no_mitigations = no_mitigations
        self._inject_version = inject_version

    async def status(self):
        return {"inject_version": self._inject_version,
                "agent_version": "0.0.2+test"}

    def __getattribute__(self, attr):
        # An older view simply has no Mitigations service; model that as
        # the attribute being absent, which is what the handler probes.
        if attr == "verify_mitigations" and \
                object.__getattribute__(self, "_no_mitigations"):
            raise AttributeError(attr)
        return object.__getattribute__(self, attr)

    async def verify_mitigations(self, pids, **_kw):
        self.calls.append(("mitigations", tuple(pids)))
        if not self._mit_ok:
            return {"ok": False, "error": "service unavailable"}
        return {"ok": True, "rows": [{"pid": pids[0],
                                      "dynamic_code": dict(self._dyn)}]}

    async def mem_alloc(self, pid, size, protect, kernel):
        self.calls.append(("alloc", pid, size, protect, kernel))
        if self._fail_at == "alloc":
            raise RuntimeError("VirtualAllocEx failed (5)")
        return self._alloc

    async def mem_write(self, pid, address, data, *a, **kw):
        self.calls.append(("write", pid, address, len(data)))
        if self._fail_at == "write":
            raise RuntimeError("WriteProcessMemory failed (998)")
        n = len(data) if self._written is None else self._written
        return {"written_bytes": n, "write_path": "direct_va"}

    async def mem_protect(self, pid, address, size, protect):
        self.calls.append(("protect", pid, address, size, protect))
        if self._fail_at == "protect":
            raise RuntimeError("VirtualProtectEx failed (5)")
        return {"old_protect": 0x04}

    async def mem_free(self, pid, address, kernel):
        self.calls.append(("free", pid, address, kernel))
        if self._fail_at == "free":
            raise RuntimeError("VirtualFreeEx failed (487)")
        return {"ok": True}

    async def call_function(self, **kw):
        self.calls.append(("call", kw.get("target_va"),
                           tuple(kw.get("args") or ()), kw.get("flags")))
        if self._fail_at == "call":
            raise RuntimeError("UNIMPLEMENTED: Exec.CallFunction")
        return dict(self._call)

    def names(self):
        return [c[0] for c in self.calls]

    def one(self, kind):
        return next(c for c in self.calls if c[0] == kind)


class _Ctx:
    class cfg:
        class security:
            allow_function_call = True

        @staticmethod
        def spill_dir():
            import pathlib
            import tempfile
            return pathlib.Path(tempfile.mkdtemp())


async def _inject(c, **kw):
    kw.setdefault("pid", 7312)
    kw.setdefault("data_hex", "4831c0c3")      # xor rax,rax; ret
    return json.loads(await I.handle_inject(_Ctx(), c, **kw))


# ----------------------------------------------------- happy path ----

@pytest.mark.asyncio
async def test_happy_path_orders_the_steps_correctly():
    """alloc RW -> write -> protect RX -> call. CallUser refuses a
    non-executable target VA, so this order is mandatory."""
    c = _Client()
    body = await _inject(c)
    assert body["ok"] is True, body
    assert body["status"] == "completed"
    assert c.names() == ["mitigations", "alloc", "write", "protect",
                         "call", "free"]
    # Allocated RW, flipped to RX.
    assert c.one("alloc")[3] == 0x04
    assert c.one("protect")[4] == 0x20
    assert body["address"] == "0x1f2c0000"
    assert body["entry_va"] == "0x1f2c0000"
    assert body["old_protect"] == "0x4"
    assert body["freed"] is True
    assert body["size"] == 4


@pytest.mark.asyncio
async def test_steps_trace_is_returned():
    """One readable answer instead of four correlated calls."""
    body = await _inject(_Client())
    steps = [s["step"] for s in body["steps"]]
    # 'wow64' joined the preflights when inject learned to serve (and to
    # refuse) a 32-bit target before mutating it — see test_gap13.
    assert steps == ["wow64", "mitigations", "alloc", "write", "protect",
                     "call", "free"]
    assert all("ms" in s for s in body["steps"])


@pytest.mark.asyncio
async def test_entry_offset_shifts_the_thread_start():
    c = _Client()
    body = await _inject(c, data_hex="90" * 0x40 + "c3",
                         entry_offset=0x20)
    assert c.one("call")[1] == 0x1F2C0000 + 0x20
    assert body["entry_va"] == hex(0x1F2C0000 + 0x20)
    assert body["entry_offset"] == 0x20


@pytest.mark.asyncio
async def test_arg_is_passed_as_the_thread_parameter():
    c = _Client()
    await _inject(c, arg=0xDEADBEEF)
    assert c.one("call")[2] == (0xDEADBEEF,)


@pytest.mark.asyncio
async def test_direct_entry_sets_flag_bit2_and_disclaims_the_return():
    c = _Client(inject_version=1)
    body = await _inject(c, direct_entry=True)
    assert c.one("call")[3] & 0x4, "flags bit2 (direct_entry) not set"
    assert body["stub_used"] is False
    # Without the stub there is no mailbox, so claiming a return value
    # would be fabricating one.
    assert body["return_value_valid"] is False
    assert "return_value" not in body
    assert "no return value was captured" in body["note"]


@pytest.mark.asyncio
async def test_stub_path_reports_the_return_value():
    c = _Client(call={"ok": True, "exit_code": 0, "return_value": 0x1234,
                      "last_error": 0, "timed_out": False,
                      "exception": False, "thread_tid": 1, "stub_va": 99})
    body = await _inject(c, direct_entry=False)
    assert not (c.one("call")[3] & 0x4)
    assert body["stub_used"] is True
    assert body["return_value_valid"] is True
    assert body["return_value_hex"] == "0x1234"


@pytest.mark.asyncio
async def test_kill_on_timeout_sets_flag_bit0():
    c = _Client()
    await _inject(c, kill_on_timeout=True)
    assert c.one("call")[3] & 0x1


# -------------------------------------------------------- cleanup ----
# A verb that leaks a private RX page on every failed experiment is
# worse than the four manual calls it replaces.

@pytest.mark.asyncio
async def test_write_failure_frees_the_allocation():
    c = _Client(fail_at="write")
    body = await _inject(c)
    assert body["ok"] is False
    assert body["kind"] == "write_failed"
    assert "free" in c.names(), "the allocation leaked"


@pytest.mark.asyncio
async def test_short_write_frees_the_allocation():
    c = _Client(written=2)
    body = await _inject(c, data_hex="4831c0c3")
    assert body["ok"] is False
    assert "short write" in body["error"]
    assert "free" in c.names()


@pytest.mark.asyncio
async def test_protect_failure_frees_the_allocation():
    c = _Client(fail_at="protect")
    body = await _inject(c)
    assert body["kind"] == "protect_failed"
    assert "free" in c.names()
    # And it says what a protect refusal usually means.
    assert "dynamic-code" in body["hint"]


@pytest.mark.asyncio
async def test_call_failure_frees_the_allocation():
    c = _Client(fail_at="call")
    body = await _inject(c)
    assert "free" in c.names()
    assert body["kind"] == "agent_old"      # UNIMPLEMENTED
    assert "proto v15" in body["hint"]


@pytest.mark.asyncio
async def test_keep_on_failure_leaves_the_page_for_post_mortem():
    c = _Client(fail_at="write")
    body = await _inject(c, keep_on_failure=True)
    assert "free" not in c.names()
    assert body["address"] == "0x1f2c0000"


@pytest.mark.asyncio
async def test_free_on_exit_false_keeps_the_page():
    c = _Client()
    body = await _inject(c, free_on_exit=False)
    assert "free" not in c.names()
    assert body["freed"] is False


@pytest.mark.asyncio
async def test_timeout_never_frees_a_page_with_a_live_thread():
    """Freeing a page a running thread is executing would crash the
    target — so it must not happen whatever free_on_exit says."""
    c = _Client(call={"ok": True, "timed_out": True, "killed": False,
                      "exit_code": 259, "thread_tid": 4242,
                      "stub_va": 0x1F2C1000, "exception": False,
                      "return_value": 0, "last_error": 0})
    body = await _inject(c, free_on_exit=True)
    assert "free" not in c.names(), "freed a page with a live thread in it"
    assert body["status"] == "timeout"
    assert body["ok"] is False
    assert "STILL RUNNING" in body["hint"]
    assert "4242" in body["hint"]
    assert "memory_manage(action='free'" in body["hint"]


@pytest.mark.asyncio
async def test_timeout_with_kill_does_free():
    c = _Client(call={"ok": True, "timed_out": True, "killed": True,
                      "exit_code": 0, "thread_tid": 1, "stub_va": 0,
                      "exception": False, "return_value": 0,
                      "last_error": 0})
    body = await _inject(c, kill_on_timeout=True)
    assert "free" in c.names()
    assert "kill_on_timeout" in body["hint"]


@pytest.mark.asyncio
async def test_a_failed_free_is_reported_not_swallowed():
    c = _Client(fail_at="free")
    body = await _inject(c)
    assert body["freed"] is False
    free_step = [s for s in body["steps"] if s["step"] == "free"]
    assert free_step and free_step[0]["ok"] is False


# ------------------------------------------------------ preflight ----

@pytest.mark.asyncio
async def test_prohibit_dynamic_code_refuses_before_mutating_anything():
    """Three mutating calls must not be spent on a target that will
    refuse the fourth."""
    c = _Client(dyn_prohibit=True)
    body = await _inject(c)
    assert body["ok"] is False
    assert body["kind"] == "precondition"
    assert c.names() == ["mitigations"], "the target was mutated anyway"
    assert "nothing was allocated" in body["hint"]
    assert body["dynamic_code"]["prohibit"] is True


@pytest.mark.asyncio
async def test_thread_opt_out_allows_the_injection():
    c = _Client(dyn_prohibit=True, dyn_opt_out=True)
    body = await _inject(c)
    assert body["ok"] is True
    assert "alloc" in c.names()


@pytest.mark.asyncio
async def test_force_proceeds_past_the_preflight():
    c = _Client(dyn_prohibit=True)
    body = await _inject(c, force=True)
    assert body["ok"] is True
    assert "alloc" in c.names()
    assert c.one("call")[3] & 0x2        # FORCE bit


@pytest.mark.asyncio
async def test_audit_mode_warns_but_proceeds():
    c = _Client(dyn_audit=True)
    body = await _inject(c)
    assert body["ok"] is True
    assert any("audit" in w for w in body["warnings"])


@pytest.mark.asyncio
async def test_unreadable_policy_proceeds_with_a_warning():
    """Refusing on a failed probe would make the verb unusable on
    exactly the protected targets it is for."""
    c = _Client(mitigations_ok=False)
    body = await _inject(c)
    assert body["ok"] is True
    assert any("inconclusive" in w for w in body["warnings"])
    assert body["dynamic_code"]["checked"] is False


@pytest.mark.asyncio
async def test_view_without_the_mitigations_service_still_works():
    c = _Client(no_mitigations=True)
    body = await _inject(c)
    assert body["ok"] is True
    assert body["dynamic_code"]["checked"] is False


# ----------------------------------------------------- arguments ----

@pytest.mark.asyncio
async def test_pid_is_required():
    body = json.loads(await I.handle_inject(_Ctx(), _Client(), pid=0,
                                             data_hex="c3"))
    assert body["kind"] == "bad_arg"
    assert "pid" in body["error"]


@pytest.mark.asyncio
async def test_blob_is_required():
    body = await _inject(_Client(), data_hex="")
    assert body["kind"] == "bad_arg"
    assert "data_hex" in body["error"]


@pytest.mark.asyncio
async def test_both_sources_is_a_bad_arg():
    body = await _inject(_Client(), data_hex="c3", sha256="ab" * 32)
    assert body["kind"] == "bad_arg"
    assert "not both" in body["error"]


@pytest.mark.asyncio
async def test_odd_length_hex():
    body = await _inject(_Client(), data_hex="4831c0c")
    assert body["kind"] == "bad_arg"
    assert "odd length" in body["error"]


@pytest.mark.asyncio
async def test_non_hex_blob():
    body = await _inject(_Client(), data_hex="zzzz")
    assert body["kind"] == "bad_arg"
    assert "not valid hex" in body["error"]


@pytest.mark.asyncio
async def test_hex_tolerates_whitespace_and_0x():
    c = _Client()
    body = await _inject(c, data_hex="48 31 c0 c3")
    assert body["ok"] is True
    assert body["size"] == 4


@pytest.mark.asyncio
async def test_blob_over_the_cap():
    body = await _inject(_Client(), data_hex="90" * (I.MAX_BLOB + 1))
    assert body["kind"] == "input_too_large"


@pytest.mark.asyncio
async def test_entry_offset_outside_the_blob():
    body = await _inject(_Client(), data_hex="c3", entry_offset=8)
    assert body["kind"] == "bad_arg"
    assert "outside" in body["error"]


@pytest.mark.asyncio
async def test_non_executable_final_protection_is_refused():
    """The thread could not start there, so accepting it would produce a
    confusing failure three calls later."""
    body = await _inject(_Client(), protect=0x04)
    assert body["kind"] == "bad_arg"
    assert "not executable" in body["error"]


@pytest.mark.asyncio
async def test_rwx_is_allowed_but_warned_about():
    c = _Client()
    body = await _inject(c, protect=0x40)
    assert body["ok"] is True
    assert c.one("protect")[4] == 0x40
    assert any("RWX" in w for w in body["warnings"])


# ----------------------------------------------------- exception ----

@pytest.mark.asyncio
async def test_exception_points_at_the_crash_capture_workflow():
    """The call stub installs no SEH, so a fault takes the whole process
    down through WerFault. The hint must say so and name the verbs."""
    c = _Client(call={"ok": True, "exit_code": 0xC0000005,
                      "exception": True, "exception_code": 0xC0000005,
                      "timed_out": False, "thread_tid": 1, "stub_va": 0,
                      "return_value": 0, "last_error": 0})
    body = await _inject(c)
    assert body["status"] == "exception"
    assert "WerFault" in body["hint"]
    assert "arm_crash_dumps" in body["hint"]
    assert "collect_crash" in body["hint"]


# -------------------------------------------- artifact blob source ----

@pytest.mark.asyncio
async def test_blob_from_a_stored_artifact(tmp_path):
    """sha256= injects a blob out of the artifact store, so a payload
    does not have to be pasted as hex into every call."""
    import hashlib

    blob = bytes.fromhex("4831c0c3")
    sha = hashlib.sha256(blob).hexdigest()
    (tmp_path / f"{sha}.bin").write_bytes(blob)

    class _C(_Ctx):
        class cfg(_Ctx.cfg):
            @staticmethod
            def spill_dir():
                return tmp_path

            @staticmethod
            def artifacts_dir():
                return str(tmp_path)

    c = _Client()
    body = json.loads(await I.handle_inject(_C(), c, pid=7312, sha256=sha))
    assert body["ok"] is True, body
    assert body["size"] == 4
    assert c.one("write")[3] == 4


@pytest.mark.asyncio
async def test_missing_artifact_is_an_envelope_not_an_exception(tmp_path):
    """This runs before anything is allocated in the target, so a lookup
    failure must not escape as an internal error."""
    class _C(_Ctx):
        class cfg(_Ctx.cfg):
            @staticmethod
            def spill_dir():
                return tmp_path

            @staticmethod
            def artifacts_dir():
                return str(tmp_path)

    c = _Client()
    body = json.loads(await I.handle_inject(_C(), c, pid=7312,
                                             sha256="ab" * 32))
    assert body["ok"] is False
    assert body["kind"] == "artifact_missing"
    assert c.calls == [], "the target was touched for a missing blob"


@pytest.mark.asyncio
async def test_broken_artifact_store_is_reported_not_raised():
    """A cfg that cannot answer artifacts_dir must still produce an
    envelope — the reason this path is wrapped."""
    c = _Client()
    body = json.loads(await I.handle_inject(_Ctx(), c, pid=7312,
                                             sha256="cd" * 32))
    assert body["ok"] is False
    assert body["kind"] == "artifact_missing"
    assert c.calls == []


# -------------------------------------- direct_entry degradation ----

@pytest.mark.asyncio
async def test_direct_entry_falls_back_on_an_old_agent_and_says_so():
    """An agent that predates flags bit2 ignores it and runs the stub.
    The stub still works, so this is a fallback — but reporting
    stub_used=false because we ASKED for direct entry would be a
    fabrication, and the extra RX page it costs must be named."""
    c = _Client(inject_version=0)
    body = await _inject(c, direct_entry=True)
    assert body["ok"] is True
    assert not (c.one("call")[3] & 0x4), "bit2 sent to a view that ignores it"
    assert body["stub_used"] is True
    assert body["direct_entry"] is False
    assert body["inject_version"] == 0
    warn = " ".join(body["warnings"])
    assert "inject_version=0" in warn
    assert "SECOND" in warn or "second" in warn
    # And the return value is reported, because the stub path captures it.
    assert body["return_value_valid"] is True


@pytest.mark.asyncio
async def test_a_view_without_status_is_treated_as_old():
    class _NoStatus(_Client):
        async def status(self):
            raise RuntimeError("no status service")

    c = _NoStatus()
    body = await _inject(c, direct_entry=True)
    assert body["stub_used"] is True
    assert body["direct_entry"] is False


@pytest.mark.asyncio
async def test_explicit_stub_path_skips_the_version_probe():
    """direct_entry=False needs no capability check."""
    class _Count(_Client):
        probes = 0

        async def status(self):
            type(self).probes += 1
            return {"inject_version": 1}

    c = _Count()
    body = await _inject(c, direct_entry=False)
    assert body["stub_used"] is True
    assert _Count.probes == 0
