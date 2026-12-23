"""Which process on this PC is at the other end of a TCP connection.

Used by :mod:`pry.caller` to tell the chats of one client app apart. Windows
only: elsewhere every lookup answers "unknown". Nothing here raises.
"""

from __future__ import annotations

import ctypes
import socket
import struct
import sys

__all__ = ["connection_owner", "process_start"]

_AF_INET = 2
_TCP_TABLE_OWNER_PID_ALL = 5
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_INVALID_PARAMETER = 87        # OpenProcess: no process has this pid
_QUERY_LIMITED_INFORMATION = 0x1000
_STILL_ACTIVE = 259

#: MIB_TCPROW_OWNER_PID: state, local address/port, remote address/port, pid.
#: Addresses and the first two bytes of each port field are network order.
_ROW = struct.Struct("<4x4sH2x4sH2xI")

if sys.platform == "win32":
    from ctypes import wintypes as _w

    _iphlpapi = ctypes.WinDLL("iphlpapi")
    _iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_w.DWORD), _w.BOOL, _w.ULONG,
        ctypes.c_int, _w.ULONG]
    _iphlpapi.GetExtendedTcpTable.restype = _w.DWORD
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.OpenProcess.argtypes = [_w.DWORD, _w.BOOL, _w.DWORD]
    _kernel32.OpenProcess.restype = _w.HANDLE
    _kernel32.GetExitCodeProcess.argtypes = [
        _w.HANDLE, ctypes.POINTER(_w.DWORD)]
    _kernel32.GetProcessTimes.argtypes = [
        _w.HANDLE, *[ctypes.POINTER(_w.FILETIME)] * 4]
    _kernel32.CloseHandle.argtypes = [_w.HANDLE]


def _ipv4(host: str) -> bytes | None:
    try:
        return socket.inet_aton(host.removeprefix("::ffff:"))
    except OSError:
        return None


def connection_owner(client: tuple[str, int],
                     server: tuple[str, int]) -> int | None:
    """Pid of the local process that opened the IPv4 connection *client* ->
    *server*, or None (another machine, IPv6, already closed)."""
    if sys.platform != "win32":
        return None
    here, there = _ipv4(client[0]), _ipv4(server[0])
    if here is None or there is None:
        return None
    size = _w.DWORD(0)
    buf = None
    for _ in range(5):               # the table can grow between two calls
        rc = _iphlpapi.GetExtendedTcpTable(
            buf, ctypes.byref(size), False, _AF_INET,
            _TCP_TABLE_OWNER_PID_ALL, 0)
        if rc != _ERROR_INSUFFICIENT_BUFFER:
            break
        size.value += 16 * _ROW.size
        buf = ctypes.create_string_buffer(size.value)
    if buf is None or rc != 0:
        return None
    want = (here, socket.htons(client[1]), there, socket.htons(server[1]))
    count = struct.unpack_from("<I", buf)[0]
    table = memoryview(buf)[4:4 + count * _ROW.size]
    for *ends, pid in _ROW.iter_unpack(table):
        if tuple(ends) == want:
            return pid or None
    return None


def process_start(pid: int) -> int | None:
    """When *pid* was started (100 ns units); 0 = no such process is running,
    None = it cannot be told."""
    if sys.platform != "win32":
        return None
    handle = _kernel32.OpenProcess(_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return 0 if ctypes.get_last_error() == _ERROR_INVALID_PARAMETER \
            else None
    try:
        code = _w.DWORD()
        if not _kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return None
        if code.value != _STILL_ACTIVE:
            return 0                 # exited, but someone holds a handle
        times = [_w.FILETIME() for _ in range(4)]
        if not _kernel32.GetProcessTimes(handle, *map(ctypes.byref, times)):
            return None
        return times[0].dwHighDateTime << 32 | times[0].dwLowDateTime
    finally:
        _kernel32.CloseHandle(handle)
