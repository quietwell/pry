"""Supervisor for the per-session ``mitmdump`` process (HTTPS interception).

One :class:`ProxySupervisor` owns one ``mitmdump`` child for one MITM session.
It writes the addon config, spawns the process with the observe-only addon
(:mod:`pry.mitm.addon`), keeps the child inside a Windows Job Object so it
cannot outlive pry, drains its output for diagnostics, and reports an
unexpected exit through ``on_death``.

Process spawning, the job object and the readiness probe are all injectable,
so nothing here needs a real ``mitmdump`` to be exercised.
"""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import inspect
import ipaddress
import json
import logging
import os
import shutil
import socket
import sys
import tempfile
from collections.abc import Awaitable, Callable, Iterable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

__all__ = [
    "JobObject",
    "ProxyStartError",
    "ProxySupervisor",
    "build_command",
    "find_mitmdump",
    "resolve_proxy_host",
    "write_addon_config",
]

log = logging.getLogger("pry.mitm.proxy")

CONFIG_ENV = "PRY_MITM_CONFIG"
ADDON_CONFIG_NAME = "addon.json"
STDERR_TAIL_BYTES = 4096

_MITMDUMP_MISSING = "mitmdump not found - install the 'mitm' extra: uv sync --extra mitm"
_DRAIN_CHUNK = 4096
_POLL_S = 0.2
_HEALTH_TIMEOUT_S = 2.0
_DRAIN_GRACE_S = 1.0
_CREATE_NO_WINDOW = 0x08000000
_CREATE_NEW_PROCESS_GROUP = 0x00000200
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000


class ProxyStartError(RuntimeError):
    """mitmdump could not be started. The message carries a tail of its output when known."""


# --------------------------------------------------------------------------
# Pure helpers
# --------------------------------------------------------------------------


def _is_loopback_host(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        name = host.strip().rstrip(".").lower()
        return name == "localhost" or name.endswith(".localhost")


def resolve_proxy_host(target_host: str) -> str:
    """Return the local IPv4 address the OS would use to reach ``target_host``.

    A UDP ``connect`` only selects a route; no packet is sent. Raises
    ValueError when the route is unusable, or when a non-loopback target would
    be reached through a loopback or unspecified address.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect((target_host, 9))
            local = sock.getsockname()[0]
    except OSError as exc:
        raise ValueError(f"cannot route to {target_host!r}: {exc}") from exc
    if not _is_loopback_host(target_host) and (local == "0.0.0.0" or local.startswith("127.")):
        raise ValueError(
            f"no usable local address for {target_host!r} (the OS picked {local})"
        )
    return local


def build_command(
    *,
    mitmdump: str,
    listen_host: str,
    listen_port: int,
    confdir: Path,
    addon_path: Path,
) -> list[str]:
    """Command line for one regular-mode ``mitmdump`` running the pry addon.

    Upstream verification stays on (no ``--ssl-insecure``), there is no
    upstream proxy, and the mode is the default regular proxy.
    """
    return [
        mitmdump,
        "--listen-host",
        listen_host,
        "--listen-port",
        str(listen_port),
        "--set",
        f"confdir={confdir}",
        "-s",
        str(addon_path),
        "--set",
        "flow_detail=0",
        "--set",
        "termlog_verbosity=warn",
        "--set",
        "stream_large_bodies=1m",
        "--set",
        "http2=true",
    ]


def find_mitmdump() -> str | None:
    """Locate ``mitmdump`` beside the running interpreter, else on PATH."""
    names = ("mitmdump.exe",) if sys.platform == "win32" else ("mitmdump",)
    bindir = Path(sys.executable).parent
    for name in names:
        candidate = bindir / name
        if candidate.is_file():
            return str(candidate)
    return shutil.which("mitmdump")


def _clean_strings(values: Iterable[str], name: str) -> list[str]:
    if isinstance(values, str):
        raise ValueError(f"{name} must be a list, not a single string")
    cleaned: list[str] = []
    for value in values:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} entries must be non-empty strings, got {value!r}")
        cleaned.append(value.strip())
    if not cleaned:
        raise ValueError(f"{name} must not be empty: mitmdump must not start without an allowlist")
    return cleaned


def write_addon_config(
    path: Path,
    *,
    session_id: str,
    db_path: Path,
    allowed_client_ips: list[str],
    scope_domains: list[str],
    expires_epoch: float,
    body_cap_bytes: int,
) -> None:
    """Atomically write the JSON policy file read by the addon.

    Refuses an empty client allowlist or scope, so an addon that would relay
    nothing useful is never launched. The file is replaced by rename, so a
    reader sees either the old or the new content, never a partial write.
    """
    allowed = _clean_strings(allowed_client_ips, "allowed_client_ips")
    scopes = _clean_strings(scope_domains, "scope_domains")
    if not session_id or not str(session_id).strip():
        raise ValueError("session_id must not be empty")
    if isinstance(body_cap_bytes, bool) or not isinstance(body_cap_bytes, int) or body_cap_bytes < 0:
        raise ValueError("body_cap_bytes must be an int >= 0")
    payload = {
        "session_id": session_id,
        "db_path": str(db_path),
        "allowed_client_ips": allowed,
        "scope_domains": scopes,
        "expires_epoch": float(expires_epoch),
        "body_cap_bytes": body_cap_bytes,
    }
    data = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")

    target = Path(path)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if sys.platform != "win32":
            os.chmod(tmp, 0o600)
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise


# --------------------------------------------------------------------------
# Job object
# --------------------------------------------------------------------------


def _win32_job_api() -> SimpleNamespace:
    """Bind the kernel32 entry points and job-object structs. Windows only."""
    from ctypes import wintypes

    class _BasicLimit(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", wintypes.LARGE_INTEGER),
            ("PerJobUserTimeLimit", wintypes.LARGE_INTEGER),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class _ExtendedLimit(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _BasicLimit),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.CreateJobObjectW.restype = ctypes.c_void_p
    kernel32.SetInformationJobObject.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = ctypes.c_void_p
    kernel32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return SimpleNamespace(kernel32=kernel32, ExtendedLimit=_ExtendedLimit)


class JobObject:
    """Windows Job Object with KILL_ON_JOB_CLOSE.

    Processes assigned to the job are killed when its handle is closed, so a
    crashed pry cannot leave mitmdump running. On other platforms this is a
    no-op stand-in with the same methods, and ``available`` is False.
    Construction never raises: if the job cannot be created, ``available`` is
    False and ``assign`` returns False.
    """

    def __init__(self) -> None:
        self._handle: int | None = None
        self._api: Any = None
        self.available = False
        if sys.platform != "win32":
            return
        try:
            api = _win32_job_api()
            handle = api.kernel32.CreateJobObjectW(None, None)
            if not handle:
                raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
            info = api.ExtendedLimit()
            info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = api.kernel32.SetInformationJobObject(
                handle,
                _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.addressof(info),
                ctypes.sizeof(info),
            )
            if not ok:
                err = ctypes.get_last_error()
                api.kernel32.CloseHandle(handle)
                raise OSError(err, "SetInformationJobObject failed")
        except OSError as exc:
            log.warning("mitm: Windows Job Object unavailable: %s", exc)
            return
        self._api = api
        self._handle = handle
        self.available = True

    def assign(self, pid: int) -> bool:
        """Put the process with this PID into the job. False if that was not possible."""
        if self._handle is None or self._api is None:
            return False
        api = self._api
        process = api.kernel32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, int(pid))
        if not process:
            return False
        try:
            return bool(api.kernel32.AssignProcessToJobObject(self._handle, process))
        finally:
            api.kernel32.CloseHandle(process)

    def close(self) -> None:
        """Close the job handle. Idempotent; closing kills processes still assigned."""
        handle, self._handle = self._handle, None
        self.available = False
        if handle is not None and self._api is not None:
            self._api.kernel32.CloseHandle(handle)


# --------------------------------------------------------------------------
# Process and probe defaults
# --------------------------------------------------------------------------


async def _default_popen(cmd: list[str], env: dict[str, str]) -> Any:
    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = _CREATE_NO_WINDOW | _CREATE_NEW_PROCESS_GROUP
    return await asyncio.create_subprocess_exec(
        *cmd,
        env=env,
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        **kwargs,
    )


async def _tcp_probe(host: str, port: int) -> bool:
    connect_host = {"": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1"}.get(host, host)
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(connect_host, port), timeout=_HEALTH_TIMEOUT_S
        )
    except (OSError, TimeoutError):
        return False
    writer.close()
    with contextlib.suppress(Exception):
        await writer.wait_closed()
    return True


# --------------------------------------------------------------------------
# Supervisor
# --------------------------------------------------------------------------


class ProxySupervisor:
    """Runs one ``mitmdump`` for one MITM session.

    ``start`` returns once the proxy accepts TCP connections. ``stop`` is
    graceful: terminate, wait ``stop_timeout_s``, then kill. It never calls
    ``on_death``. An exit at any other time calls ``on_death(returncode)``
    once.
    """

    def __init__(
        self,
        *,
        session_id: str,
        session_dir: Path,
        confdir: Path,
        db_path: Path,
        listen_host: str,
        listen_port: int,
        allowed_client_ips: list[str],
        scope_domains: list[str],
        expires_epoch: float,
        body_cap_bytes: int = 262144,
        mitmdump: str | None = None,
        addon_path: Path | None = None,
        popen_factory: Callable[..., Any] | None = None,
        job_factory: Callable[[], JobObject] | None = None,
        on_death: Callable[[int | None], Awaitable[None] | None] | None = None,
        start_timeout_s: float = 25.0,
        stop_timeout_s: float = 8.0,
        health_probe: Callable[[str, int], Awaitable[bool]] | None = None,
    ) -> None:
        self._session_id = session_id
        self._session_dir = Path(session_dir)
        self._confdir = Path(confdir)
        self._db_path = Path(db_path)
        self._listen_host = listen_host
        self._listen_port = int(listen_port)
        self._allowed = list(allowed_client_ips)
        self._scope = list(scope_domains)
        self._expires = float(expires_epoch)
        self._body_cap = body_cap_bytes
        self._mitmdump = mitmdump
        self._addon_path = (
            Path(addon_path) if addon_path is not None else Path(__file__).with_name("addon_entry.py")
        )
        self._popen = popen_factory or _default_popen
        self._job_factory: Callable[[], JobObject] = job_factory or JobObject
        self._on_death = on_death
        self._start_timeout_s = start_timeout_s
        self._stop_timeout_s = stop_timeout_s
        self._probe: Callable[[str, int], Awaitable[bool]] = health_probe or _tcp_probe

        self._started = False
        self._stop_requested = False
        self._stopped = False
        self._stop_lock = asyncio.Lock()
        self._proc: Any = None
        self._exit_task: asyncio.Future[Any] | None = None
        self._monitor_task: asyncio.Task[None] | None = None
        self._drain_task: asyncio.Task[None] | None = None
        self._job: JobObject | None = None
        self._job_attached = False
        self._tail = bytearray()
        self._death_tasks: set[asyncio.Future[Any]] = set()

    # -- public API -------------------------------------------------------

    async def start(self) -> None:
        if self._started:
            raise RuntimeError("ProxySupervisor.start() was already called")
        if self._stop_requested:
            raise RuntimeError("ProxySupervisor was stopped; create a new one to start again")

        mitmdump = self._mitmdump or find_mitmdump()
        if not mitmdump:
            raise ProxyStartError(_MITMDUMP_MISSING)

        config_path = self._session_dir / ADDON_CONFIG_NAME
        write_addon_config(
            config_path,
            session_id=self._session_id,
            db_path=self._db_path,
            allowed_client_ips=self._allowed,
            scope_domains=self._scope,
            expires_epoch=self._expires,
            body_cap_bytes=self._body_cap,
        )
        cmd = build_command(
            mitmdump=mitmdump,
            listen_host=self._listen_host,
            listen_port=self._listen_port,
            confdir=self._confdir,
            addon_path=self._addon_path,
        )
        env = dict(os.environ)
        env[CONFIG_ENV] = str(config_path)

        self._started = True
        try:
            proc = await self._popen(cmd, env)
        except Exception as exc:
            raise ProxyStartError(f"could not launch mitmdump: {exc}") from exc
        self._proc = proc
        self._attach_job(proc)
        self._start_drain(proc)
        exit_task = asyncio.ensure_future(proc.wait())
        self._exit_task = exit_task

        try:
            failure = await self._wait_until_ready(proc, exit_task)
        except BaseException:
            await self._abandon_start()
            raise
        if failure is not None:
            await self._abandon_start()
            raise ProxyStartError(self._with_output(failure))

        self._monitor_task = asyncio.create_task(self._monitor(proc, exit_task))
        log.info(
            "mitm: mitmdump pid %s accepting connections on %s:%s",
            getattr(proc, "pid", None),
            self._listen_host,
            self._listen_port,
        )

    async def stop(self) -> None:
        self._stop_requested = True
        async with self._stop_lock:
            if self._stopped:
                return
            self._stopped = True
            await self._shutdown()

    async def health(self) -> bool:
        return await self._probe_ready()

    @property
    def running(self) -> bool:
        if self._proc is None or self._exit_task is None:
            return False
        return not self._has_exited(self._proc, self._exit_task)

    @property
    def returncode(self) -> int | None:
        if self._proc is None:
            return None
        return self._exit_code(self._proc, self._exit_task)

    @property
    def pid(self) -> int | None:
        if self._proc is None:
            return None
        return getattr(self._proc, "pid", None)

    @property
    def stderr_tail(self) -> str:
        return bytes(self._tail).decode("utf-8", errors="replace")

    @property
    def job_attached(self) -> bool:
        return self._job_attached

    # -- start helpers ----------------------------------------------------

    def _attach_job(self, proc: Any) -> None:
        pid = getattr(proc, "pid", None)
        try:
            job = self._job_factory()
            self._job = job
            attached = bool(job.assign(pid))
        except Exception as exc:
            log.warning("mitm: could not attach mitmdump pid %s to a job object: %s", pid, exc)
            attached = False
        self._job_attached = attached
        if not attached:
            log.warning(
                "mitm: mitmdump pid %s is not in a job object; it will not be killed if pry exits",
                pid,
            )

    async def _wait_until_ready(self, proc: Any, exit_task: asyncio.Future[Any]) -> str | None:
        """Poll until the proxy accepts TCP. Returns None on success, else the failure reason."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._start_timeout_s
        while True:
            if self._has_exited(proc, exit_task):
                code = self._exit_code(proc, exit_task)
                return f"mitmdump exited during startup (exit code {code})"
            if await self._probe_ready():
                return None
            remaining = deadline - loop.time()
            if remaining <= 0:
                return (
                    f"mitmdump did not start listening on {self._listen_host}:{self._listen_port} "
                    f"within {self._start_timeout_s:g}s"
                )
            await asyncio.wait({exit_task}, timeout=min(_POLL_S, remaining))

    async def _abandon_start(self) -> None:
        proc, exit_task = self._proc, self._exit_task
        if proc is not None and exit_task is not None:
            await self._reap(proc, exit_task)
        self._close_job()
        await self._finish_drain()

    def _with_output(self, reason: str) -> str:
        tail = self.stderr_tail.strip()
        return f"{reason}\nmitmdump output:\n{tail}" if tail else reason

    # -- shutdown helpers -------------------------------------------------

    async def _shutdown(self) -> None:
        monitor, self._monitor_task = self._monitor_task, None
        if monitor is not None and monitor is not asyncio.current_task() and not monitor.done():
            monitor.cancel()
            await asyncio.wait({monitor})
        proc, exit_task = self._proc, self._exit_task
        if proc is not None and exit_task is not None:
            await self._reap(proc, exit_task)
        self._close_job()
        await self._finish_drain()

    async def _reap(self, proc: Any, exit_task: asyncio.Future[Any]) -> None:
        """Terminate, wait, then kill if the process is still alive."""
        if self._has_exited(proc, exit_task):
            return
        with contextlib.suppress(OSError):
            proc.terminate()
        if await self._wait_for_exit(exit_task, self._stop_timeout_s):
            return
        log.warning("mitm: mitmdump did not exit after terminate; killing it")
        with contextlib.suppress(OSError):
            proc.kill()
        if not await self._wait_for_exit(exit_task, self._stop_timeout_s):
            log.error("mitm: mitmdump did not exit even after kill")

    @staticmethod
    async def _wait_for_exit(exit_task: asyncio.Future[Any], timeout: float) -> bool:
        done, _pending = await asyncio.wait({exit_task}, timeout=timeout)
        return bool(done)

    def _close_job(self) -> None:
        job = self._job
        if job is None:
            return
        try:
            job.close()
        except Exception as exc:
            log.warning("mitm: closing the job object failed: %s", exc)

    # -- output drain -----------------------------------------------------

    def _start_drain(self, proc: Any) -> None:
        streams = [
            stream
            for stream in (getattr(proc, "stderr", None), getattr(proc, "stdout", None))
            if stream is not None
        ]
        if streams:
            self._drain_task = asyncio.create_task(self._drain_all(streams))

    async def _drain_all(self, streams: list[Any]) -> None:
        await asyncio.gather(*(self._drain(stream) for stream in streams))

    async def _drain(self, stream: Any) -> None:
        while True:
            chunk = await stream.read(_DRAIN_CHUNK)
            if not chunk:
                return
            self._tail += chunk
            if len(self._tail) > STDERR_TAIL_BYTES:
                del self._tail[:-STDERR_TAIL_BYTES]

    async def _finish_drain(self) -> None:
        task = self._drain_task
        if task is None or task.done():
            return
        done, _pending = await asyncio.wait({task}, timeout=_DRAIN_GRACE_S)
        if not done:
            task.cancel()
            await asyncio.wait({task})

    # -- monitoring -------------------------------------------------------

    async def _monitor(self, proc: Any, exit_task: asyncio.Future[Any]) -> None:
        await asyncio.wait({exit_task})
        if self._stop_requested:
            return
        code = self._exit_code(proc, exit_task)
        log.warning("mitm: mitmdump exited unexpectedly (exit code %s)", code)
        self._close_job()
        await self._fire_on_death(code)

    async def _fire_on_death(self, code: int | None) -> None:
        callback = self._on_death
        if callback is None:
            return
        try:
            result = callback(code)
            if inspect.isawaitable(result):
                # Run it as its own task, never awaited from the monitor: the
                # callback normally ends up in stop(), and stop() waits for this
                # monitor task to finish (found live 2026-11-30: awaiting it here
                # deadlocked the teardown after every proxy death).
                task = asyncio.ensure_future(result)
                self._death_tasks.add(task)
                task.add_done_callback(self._death_task_done)
        except Exception:
            log.exception("mitm: on_death callback raised; ignoring")

    def _death_task_done(self, task: "asyncio.Future[Any]") -> None:
        self._death_tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            log.error("mitm: on_death callback raised", exc_info=task.exception())

    async def _probe_ready(self) -> bool:
        try:
            return bool(await self._probe(self._listen_host, self._listen_port))
        except Exception:
            return False

    # -- process state ----------------------------------------------------

    @staticmethod
    def _has_exited(proc: Any, exit_task: asyncio.Future[Any] | None) -> bool:
        if getattr(proc, "returncode", None) is not None:
            return True
        return exit_task is not None and exit_task.done()

    @staticmethod
    def _exit_code(proc: Any, exit_task: asyncio.Future[Any] | None) -> int | None:
        code = getattr(proc, "returncode", None)
        if code is None and exit_task is not None and exit_task.done():
            if not exit_task.cancelled() and exit_task.exception() is None:
                code = exit_task.result()
        return code
