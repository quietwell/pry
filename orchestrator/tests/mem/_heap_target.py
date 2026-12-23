"""Test target for heap_attrib: a process with known heap allocations, and a
client that reads it with ReadProcessMemory.

Run as a script it creates private NT and segment heaps (RtlCreateHeap), fills
them, prints one JSON line with every block it made and waits for a line on
stdin. Only private heaps hold the known blocks, so nothing else in the process
can reuse a freed one.
"""
from __future__ import annotations

import ctypes
import json
import mmap
import os
import sys
import threading
from ctypes import wintypes

_NT_HEAP = 0x2                 # HEAP_GROWABLE
_SEGMENT_HEAP = 0x102          # HEAP_CREATE_SEGMENT_HEAP | HEAP_GROWABLE
_EXECUTABLE = 0x40000          # HEAP_CREATE_ENABLE_EXECUTE

# the sizes that reach each allocator: LFH, backend / VS, large, virtual
_FIXED_SIZES = (0, 1, 16, 24, 8 * 1024, 0x7F000, 0x80000, 1_200_000, 3_000_000,
                16 * 1024 * 1024)
_KEPT_SIZE = 12 * 1024 * 1024      # never freed: a live block past both backends


def _rand(state: list[int], n: int) -> int:
    state[0] = (state[0] * 1103515245 + 12345) & 0xFFFFFFFF
    return (state[0] >> 8) % n


def _api():
    ntdll = ctypes.WinDLL("ntdll")
    ntdll.RtlCreateHeap.restype = ctypes.c_void_p
    ntdll.RtlCreateHeap.argtypes = [wintypes.ULONG, ctypes.c_void_p, ctypes.c_size_t,
                                    ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
    ntdll.RtlAllocateHeap.restype = ctypes.c_void_p
    ntdll.RtlAllocateHeap.argtypes = [ctypes.c_void_p, wintypes.ULONG, ctypes.c_size_t]
    ntdll.RtlFreeHeap.restype = wintypes.BOOLEAN
    ntdll.RtlFreeHeap.argtypes = [ctypes.c_void_p, wintypes.ULONG, ctypes.c_void_p]
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.VirtualAlloc.restype = ctypes.c_void_p
    kernel32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                      wintypes.DWORD, wintypes.DWORD]
    return ntdll, kernel32


def main(argv: list[str]) -> None:
    nsmall = int(argv[1]) if len(argv) > 1 else 2000
    flags = argv[2] if len(argv) > 2 else ""      # "c": a thread keeps allocating
    ntdll, kernel32 = _api()
    kernel32.GetProcessHeap.restype = ctypes.c_void_p
    heaps = {"default": kernel32.GetProcessHeap(),
             "nt": ntdll.RtlCreateHeap(_NT_HEAP, None, 0, 0, None, None),
             "segment": ntdll.RtlCreateHeap(_SEGMENT_HEAP, None, 0, 0, None, None),
             "nt_exec": ntdll.RtlCreateHeap(_NT_HEAP | _EXECUTABLE, None, 0, 0, None, None),
             "segment_exec": ntdll.RtlCreateHeap(
                 _SEGMENT_HEAP | _EXECUTABLE, None, 0, 0, None, None)}
    state = [12345]
    blocks: list[list] = []        # [kind, pointer, size, freed]

    def alloc(kind: str, size: int) -> None:
        p = ntdll.RtlAllocateHeap(heaps[kind], 0, size)
        assert p, (kind, size)
        ctypes.memset(p, 0x41, min(size, 64))
        blocks.append([kind, p, size, False])

    for kind in ("nt", "segment"):
        for _ in range(nsmall):
            alloc(kind, 40)                        # turns the LFH on
        for _ in range(600):
            alloc(kind, 1 + _rand(state, 2000))
        for _ in range(100):
            alloc(kind, 2000 + _rand(state, 16000))
        for _ in range(30):
            alloc(kind, 20000 + _rand(state, 200000))
        for _ in range(4):
            alloc(kind, 200000 + _rand(state, 800000))
        for size in _FIXED_SIZES:
            alloc(kind, size)
        for _ in range(400):
            alloc(kind, 8000)                      # several NT segments
        alloc(kind, _KEPT_SIZE)
    for kind in ("nt_exec", "segment_exec"):
        alloc(kind, 100)
    for i, block in enumerate(blocks):
        if i % 5 == 2 and block[0] in ("nt", "segment") and block[2] != _KEPT_SIZE:
            assert ntdll.RtlFreeHeap(heaps[block[0]], 0, block[1])
            block[3] = True

    # addresses that are not heap memory
    low, high = ctypes.c_size_t(), ctypes.c_size_t()
    ctypes.WinDLL("kernel32").GetCurrentThreadStackLimits(ctypes.byref(low),
                                                          ctypes.byref(high))
    private = kernel32.VirtualAlloc(None, 1 << 20, 0x3000, 0x40)
    ctypes.memset(private, 0x90, 1 << 20)
    copy = kernel32.VirtualAlloc(None, 1 << 16, 0x3000, 0x04)
    ctypes.memmove(copy, heaps["nt"], 0x1000)      # looks like a heap, is none
    view = mmap.mmap(-1, 1 << 16)
    mapped = ctypes.addressof(ctypes.c_char.from_buffer(view))
    plain = {"stack": high.value - 0x100,
             "image": ctypes.cast(ntdll.RtlCreateHeap, ctypes.c_void_p).value,
             "private_exec": private + 0x8000, "heap_copy": copy + 0x800,
             "mapped": mapped + 64}

    stop = threading.Event()

    def churn() -> None:
        ring: dict[tuple[str, int], int] = {}
        i = 0
        while not stop.is_set():
            for kind in ("nt", "segment"):
                key = (kind, i % 256)
                if key in ring:
                    ntdll.RtlFreeHeap(heaps[kind], 0, ring[key])
                ring[key] = ntdll.RtlAllocateHeap(heaps[kind], 0, 8 + (i * 37) % 3000)
            i += 1

    thread = threading.Thread(target=churn) if "c" in flags else None
    if thread:
        thread.start()
    # the pid too: a venv python.exe may only be a launcher of this process
    print(json.dumps({"pid": os.getpid(), "heaps": heaps, "blocks": blocks,
                      "plain": plain}), flush=True)
    sys.stdin.readline()
    stop.set()
    if thread:
        thread.join(5)


# -------------------------------------------------- the reading side ----


class RpmClient:
    """The calls heap_attrib makes, served by ReadProcessMemory and Toolhelp. A
    read that stops short fails whole, as it does on the user view."""

    def __init__(self, pid: int) -> None:
        self.pid = pid
        self.reads = 0
        self.bytes = 0
        k = self._k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.OpenProcess.restype = wintypes.HANDLE
        k.ReadProcessMemory.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t)]
        k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        self._handle = k.OpenProcess(0x0410, False, pid)
        assert self._handle, ctypes.get_last_error()

    def close(self) -> None:
        self._k.CloseHandle(self._handle)

    async def mem_read(self, pid: int, address: int, size: int, space: str = "user",
                       timeout: float | None = None, **_kw) -> bytes:
        assert pid == self.pid and space == "user"
        buf = ctypes.create_string_buffer(size)
        got = ctypes.c_size_t()
        self.reads += 1
        self.bytes += size
        ok = self._k.ReadProcessMemory(self._handle, address, buf, size,
                                       ctypes.byref(got))
        if not ok or got.value != size:
            raise RuntimeError(f"ReadProcessMemory: {got.value}/{size} "
                               f"(gle {ctypes.get_last_error()})")
        return buf.raw

    async def thread_list(self, pid: int = 0, **_kw) -> dict:
        class Entry(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                        ("th32ThreadID", wintypes.DWORD),
                        ("th32OwnerProcessID", wintypes.DWORD),
                        ("tpBasePri", wintypes.LONG), ("tpDeltaPri", wintypes.LONG),
                        ("dwFlags", wintypes.DWORD)]

        class Basic(ctypes.Structure):
            _fields_ = [("ExitStatus", ctypes.c_long), ("TebBaseAddress", ctypes.c_void_p),
                        ("rest", ctypes.c_void_p * 4)]

        k, ntdll = self._k, ctypes.WinDLL("ntdll")
        k.OpenThread.restype = wintypes.HANDLE
        ntdll.NtQueryInformationThread.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong,
            ctypes.c_void_p]
        snap = k.CreateToolhelp32Snapshot(0x4, 0)             # THREAD
        entry = Entry(dwSize=ctypes.sizeof(Entry))
        threads = []
        ok = k.Thread32First(snap, ctypes.byref(entry))
        while ok:
            if entry.th32OwnerProcessID == pid:
                handle = k.OpenThread(0x40, False, entry.th32ThreadID)   # QUERY_INFORMATION
                info = Basic()
                ntdll.NtQueryInformationThread(handle, 0, ctypes.byref(info),
                                               ctypes.sizeof(info), None)
                k.CloseHandle(handle)
                threads.append({"tid": entry.th32ThreadID,
                                "teb": info.TebBaseAddress or 0})
            ok = k.Thread32Next(snap, ctypes.byref(entry))
        k.CloseHandle(snap)
        return {"ok": True, "threads": threads}

    async def mem_modules(self, pid: int, kernel: bool = False, **_kw) -> list[dict]:
        class Entry(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("th32ModuleID", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD),
                        ("GlblcntUsage", wintypes.DWORD),
                        ("ProccntUsage", wintypes.DWORD),
                        ("modBaseAddr", ctypes.c_void_p), ("modBaseSize", wintypes.DWORD),
                        ("hModule", wintypes.HMODULE),
                        ("szModule", wintypes.WCHAR * 256),
                        ("szExePath", wintypes.WCHAR * 260)]

        snap = self._k.CreateToolhelp32Snapshot(0x18, pid)    # MODULE | MODULE32
        entry = Entry(dwSize=ctypes.sizeof(Entry))
        out = []
        ok = self._k.Module32FirstW(snap, ctypes.byref(entry))
        while ok:
            out.append({"name": entry.szModule, "path": entry.szExePath,
                        "base": entry.modBaseAddr, "size": entry.modBaseSize})
            ok = self._k.Module32NextW(snap, ctypes.byref(entry))
        self._k.CloseHandle(snap)
        if not out:
            raise RuntimeError("module walk returned no entries")
        return out


if __name__ == "__main__":
    main(sys.argv)
