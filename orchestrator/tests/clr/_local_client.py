"""A stand-in for the agent: serves the calls of ``pry.clr`` for one local process.

Rows and keyword arguments are those of ``pry.agent_client``. Reads come from
``RpmClient``; threads and processes come from NtQuerySystemInformation, as in
the agent, registers are taken the way ``SnapThreadContext`` in
agent/src/grpc/services_memory.cpp takes them, and regions the way
``WalkRegions`` in comm/region_query.hpp finds them.
"""
from __future__ import annotations

import asyncio
import ctypes
import hashlib
import os
import struct
import time
from collections.abc import Iterator
from ctypes import wintypes
from pathlib import Path
from typing import Any

from mem._heap_target import RpmClient

_THREAD_ACCESS = 0x0002 | 0x0008 | 0x0040   # SUSPEND_RESUME, GET_CONTEXT, QUERY_INFORMATION
_FAILED = 0xFFFFFFFF

# register -> offset and format in a CONTEXT, named as the agent names them
_X64_SIZE, _X64_FLAGS_AT, _X64_FLAGS = 1232, 0x30, 0x100007   # CONTROL, INTEGER, SEGMENTS
X64_REGS = {
    "rip": (0xF8, "<Q"), "rsp": (0x98, "<Q"), "rbp": (0xA0, "<Q"), "rax": (0x78, "<Q"),
    "rbx": (0x90, "<Q"), "rcx": (0x80, "<Q"), "rdx": (0x88, "<Q"), "rsi": (0xA8, "<Q"),
    "rdi": (0xB0, "<Q"), **{f"r{n}": (0xB8 + 8 * (n - 8), "<Q") for n in range(8, 16)},
    "eflags": (0x44, "<I"), "segcs": (0x38, "<H"), "segss": (0x42, "<H")}
_X86_SIZE, _X86_FLAGS_AT, _X86_FLAGS = 716, 0, 0x10007
X86_REGS = {
    "eip": (0xB8, "<I"), "esp": (0xC4, "<I"), "ebp": (0xB4, "<I"), "eax": (0xB0, "<I"),
    "ebx": (0xA4, "<I"), "ecx": (0xAC, "<I"), "edx": (0xA8, "<I"), "esi": (0xA0, "<I"),
    "edi": (0x9C, "<I"), "eflags": (0xC0, "<I"), "segcs": (0xBC, "<I"), "segss": (0xC8, "<I")}


class _Region(ctypes.Structure):
    """MEMORY_BASIC_INFORMATION64"""
    _fields_ = [("base", ctypes.c_uint64), ("allocation_base", ctypes.c_uint64),
                ("allocation_protect", ctypes.c_uint32), ("_1", ctypes.c_uint32),
                ("size", ctypes.c_uint64), ("state", ctypes.c_uint32),
                ("protect", ctypes.c_uint32), ("type", ctypes.c_uint32), ("_2", ctypes.c_uint32)]


def system_processes() -> list[dict[str, Any]]:
    """Every process as ``mem_processes`` lists it, plus its ``threads``."""
    query = ctypes.WinDLL("ntdll").NtQuerySystemInformation
    query.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p]
    size = 1 << 20
    while True:
        buf = ctypes.create_string_buffer(size)
        status = query(5, buf, size, None) & 0xFFFFFFFF       # SystemProcessInformation
        if status != 0xC0000004:                              # INFO_LENGTH_MISMATCH
            break
        size *= 2
    if status:
        raise RuntimeError(f"process list failed: 0x{status:08x}")
    raw, start, at, out = buf.raw, ctypes.addressof(buf), 0, []
    while True:
        following, nthreads = struct.unpack_from("<II", raw, at)
        created, = struct.unpack_from("<Q", raw, at + 0x20)
        name_len, name_at = struct.unpack_from("<H6xQ", raw, at + 0x38)
        pid, parent, _handles, session = struct.unpack_from("<QQII", raw, at + 0x50)
        name = raw[name_at - start:name_at - start + name_len] if name_at else b""
        threads = []
        for t in range(at + 0x100, at + 0x100 + nthreads * 0x50, 0x50):
            start_va, owner, tid = struct.unpack_from("<QQQ", raw, t + 0x20)
            priority, _switches, state, reason = struct.unpack_from("<iIII", raw, t + 0x3C)
            threads.append({"tid": tid, "pid": owner, "start_va": start_va, "state": state,
                            "wait_reason": reason, "base_priority": priority,
                            "win32_start_va": 0, "teb": 0, "context_regs": {}})
        out.append({"pid": pid, "parent_pid": parent, "image_name": name.decode("utf-16-le"),
                    "cmdline": "", "create_time_100ns": created, "session_id": session,
                    "threads": threads})
        if not following:
            return out
        at += following


class LocalClient(RpmClient):
    """``delay_s`` is added to every memory read, to imitate a network."""

    def __init__(self, pid: int, *, delay_s: float = 0.0) -> None:
        super().__init__(pid)
        self.delay_s = delay_s
        k = self._k
        k.OpenThread.restype = wintypes.HANDLE
        k.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        for name in ("SuspendThread", "ResumeThread"):
            getattr(k, name).argtypes = [wintypes.HANDLE]
            getattr(k, name).restype = wintypes.DWORD
        for name in ("GetThreadContext", "Wow64GetThreadContext"):
            getattr(k, name).argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        wow64 = wintypes.BOOL()
        k.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
        k.IsWow64Process(self._handle, ctypes.byref(wow64))
        self.wow64 = bool(wow64)
        k.VirtualQueryEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                     ctypes.c_size_t]
        k.VirtualQueryEx.restype = ctypes.c_size_t
        k.K32GetMappedFileNameW.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_wchar_p,
                                            wintypes.DWORD]

    async def mem_read(self, pid: int, address: int, size: int, space: str = "user",
                       timeout: float | None = None, **kw: Any) -> bytes:
        if self.delay_s:
            # not asyncio.sleep: the event loop's clock has steps of about 15 ms
            await asyncio.to_thread(time.sleep, self.delay_s)
        return await super().mem_read(pid, address, size, space, timeout, **kw)

    async def query_regions(self, pid: int, *, want_names: bool = False,
                            **_kw: Any) -> dict[str, Any]:
        """The committed ones."""
        assert pid == self.pid
        rows = await asyncio.to_thread(self.regions, want_names)
        return {"regions": rows, "source": "virtualquery", "source_reason": "",
                "total": len(rows)}

    def regions(self, want_names: bool = False) -> list[dict[str, Any]]:
        return list(self._regions(want_names))

    def _regions(self, want_names: bool) -> Iterator[dict[str, Any]]:
        region, name, at = _Region(), ctypes.create_unicode_buffer(520), 0
        while self._k.VirtualQueryEx(self._handle, at, ctypes.byref(region),
                                     ctypes.sizeof(region)):
            at = region.base + region.size
            if region.state != 0x1000:                         # MEM_COMMIT
                continue
            named = want_names and region.type != 0x20000 and self._k.K32GetMappedFileNameW(
                self._handle, region.base, name, len(name))    # MEM_PRIVATE
            yield {"base": region.base, "size": region.size,
                   "allocation_base": region.allocation_base,
                   "allocation_protect": region.allocation_protect, "protect": region.protect,
                   "state": region.state, "type": region.type,
                   "mapped_file": name.value if named else ""}

    async def mem_processes(self, *, limit: int = 0, offset: int = 0,
                            with_cmdline: bool = False, full: bool = False) -> Any:
        rows = [{k: v for k, v in row.items() if k != "threads"} for row in system_processes()]
        rows = rows[offset:offset + limit] if limit else rows[offset:]
        return {"processes": rows, "source": "agent"} if full else rows

    async def thread_list(self, pid: int = 0, kernel: bool = False,
                          with_context: bool = False, **_kw: Any) -> dict[str, Any]:
        assert pid == self.pid
        tebs = {t["tid"]: t["teb"] for t in (await super().thread_list(pid))["threads"]}
        rows = next((p["threads"] for p in system_processes() if p["pid"] == pid), [])
        for row in rows:
            row["teb"] = tebs.get(row["tid"], 0)
            if with_context and pid != os.getpid():
                row["context_regs"] = self._registers(row["tid"])
        return {"ok": True, "error": "", "source": "agent", "truncated": False,
                "count": len(rows), "threads": rows}

    def _registers(self, tid: int) -> dict[str, int]:
        """Empty when the thread cannot be opened, suspended or read, as in the agent."""
        k = self._k
        handle = k.OpenThread(_THREAD_ACCESS, False, tid)
        if not handle:
            return {}
        # None until Windows has answered: an interrupt between the call and
        # the assignment must not leave the thread suspended
        previous = None
        try:
            previous = k.SuspendThread(handle)
            return {} if previous == _FAILED else self._context(handle)
        finally:
            if previous != _FAILED:
                k.ResumeThread(handle)
            k.CloseHandle(handle)

    def _context(self, handle: int) -> dict[str, int]:
        """The registers of a suspended thread."""
        if self.wow64:
            size, flags_at, flags, regs, get = (_X86_SIZE, _X86_FLAGS_AT, _X86_FLAGS,
                                                X86_REGS, self._k.Wow64GetThreadContext)
        else:
            size, flags_at, flags, regs, get = (_X64_SIZE, _X64_FLAGS_AT, _X64_FLAGS,
                                                X64_REGS, self._k.GetThreadContext)
        buf = ctypes.create_string_buffer(size + 16)
        skip = -ctypes.addressof(buf) % 16                    # a CONTEXT is aligned to 16
        struct.pack_into("<I", buf, skip + flags_at, flags)
        if not get(handle, ctypes.addressof(buf) + skip):
            return {}
        return {name: struct.unpack_from(fmt, buf, skip + at)[0]
                for name, (at, fmt) in regs.items()}

    async def file_download(self, remote_path: str, local_path: str, offset: int = 0,
                            length: int = 0) -> dict[str, Any]:
        def copy() -> bytes:
            try:
                with open(remote_path, "rb") as source:
                    source.seek(offset)
                    data = source.read(length or -1)
            except OSError as exc:
                raise RuntimeError(f"cannot read {remote_path}: {exc.strerror}") from None
            Path(local_path).parent.mkdir(parents=True, exist_ok=True)
            Path(local_path).write_bytes(data)
            return data

        data = await asyncio.to_thread(copy)
        return {"path": local_path, "abs_path": str(Path(local_path).resolve()),
                "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                "via_snapshot": False, "verified": True}
