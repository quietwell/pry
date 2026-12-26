"""A stand-in for ``pry-clrhost.exe`` that can be told to misbehave.

Run as a script it speaks the wire protocol of contract C1 on its own, without
pry's code, so that a mistake there does not cancel itself out. ``install``
makes :mod:`pry.clr` start it instead of the real helper:

    folder = _fake_host.install(monkeypatch, tmp_path, results={"modules": {"rows": []}})
    cfg.clr.helper_dir = str(folder)

:func:`pids` tells which helpers ran, and :func:`calls` what they were asked. Each
one writes files of its own for that: of two that append to the same file at the same
moment, Windows keeps only one line.

Options:
    start           how to begin, see ``_greet``
    runtimes        what ``open`` finds; one ready .NET 10 without it
    needs_module    ``open`` finds only those that are in the list it gets, by
                    base and name, as the real helper does
    open            fields that replace those of the RESULT of ``open``
    open_reads      spans that ``open`` reads first
    slow_open       seconds it takes
    needs_dac       the runtimes want a DLL that begins with GOOD_DAC. It is
                    looked for as the real helper does it: in the path, then in
                    the first ``reach`` (1000) folders of the cache. With a text,
                    that has to follow; "{base}" in it is the base of the runtime
    dies_with_dac   it exits when it is given one
    downloads       a text: the runtimes have a DLL of it that the helper downloaded
    dac             fields that replace those of ``dac`` in every runtime
    files           {sha256: text}: files that it hands over, ``piece`` (8 MiB) bytes at a time
    not_in_force    what its HELLO says of that; nothing is missing without it
    gaps            {op: {reason: count}}, instead of what was refused
    is_old          its RESULTs have no gaps, and its HELLO tells nothing about its rights
    x64, x86        {option: value}, for the helper of this bitness only
    results         {op: data}, for every op not built in below
    errors          {op: [kind, error, hint]}
    immortal        it stays when its stdin is closed
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import os
import queue
import shutil
import struct
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

GOOD_DAC = b"MZ good dac"
CORE = {"index": 0, "flavor": "core", "version": "10.0.12", "arch": "x64",
        "base": "0x7ff800000000", "module": "coreclr.dll", "single_file": False,
        "status": "ready", "dac": {"name": "mscordaccore.dll", "origin": "cache",
                                   "sha256": "00"}}

_STOPS = {0: "", 1: "read_budget", 2: "timeout", 3: "channel"}


# ------------------------------------------------------------- for the tests ----

def python() -> str:
    """An interpreter without a launcher in between, whose pid is the real one."""
    return getattr(sys, "_base_executable", "") or sys.executable


def command(exe: Path) -> list[str]:
    return [python(), "-I", "-S", str(Path(__file__).resolve()), str(exe)]


def make_folder(tmp_path: Path, **options) -> Path:
    """A helper_dir with both bitnesses, and the options for the fake."""
    folder = tmp_path / "clrhost"
    for arch in ("win-x64", "win-x86"):
        (folder / arch).mkdir(parents=True, exist_ok=True)
        (folder / arch / "pry-clrhost.exe").write_bytes(b"never run")
    configure(folder, **options)
    return folder


def configure(folder: Path, **options) -> None:
    """The options from the next start on."""
    (folder / "options.json").write_text(json.dumps(options), "utf-8")


def install(monkeypatch, tmp_path: Path, **options) -> Path:
    from pry.clr import host
    monkeypatch.setattr(host, "_command", command)
    temp = tmp_path / "temp"
    temp.mkdir(exist_ok=True)
    for name in ("TEMP", "TMP"):          # so that what is left there is from these helpers
        monkeypatch.setenv(name, str(temp))
    return make_folder(tmp_path, **options)


def calls(folder: Path, op: str = "") -> list[dict]:
    """What the helpers were called with: ``{pid, op, args}`` in order."""
    lines = [line for log in folder.glob("calls-*.jsonl")
             for line in log.read_bytes().split(b"\n")[:-1]]        # the last may be half a one
    rows = sorted(map(json.loads, lines), key=lambda row: row.pop("at"))
    return [row for row in rows if op in ("", row["op"])]


class Pid(int):
    """A process that ran at the time ``seen``. Windows soon uses a pid again."""

    seen = float("inf")


def pids(folder: Path) -> list[Pid]:
    """The helpers that ran, oldest first."""
    found = []
    for mark in folder.glob("started-*"):             # a name is there as a whole or not at all
        _, seen, number = mark.name.split("-")
        found.append(Pid(number))
        found[-1].seen = float(seen)
    return sorted(found, key=lambda pid: (pid.seen, pid))


def temp_folders(folder: Path) -> list[Path]:
    """What these helpers have in the folder for temporary files."""
    left = Path(os.environ["TEMP"]).glob("pry-clrhost-*")
    return [path for path in left if int(path.name.split("-")[2]) in pids(folder)]


def is_running(pid: int) -> bool:
    """Whether the process runs; of a :class:`Pid`, this process and no later one."""
    k = ctypes.WinDLL("kernel32")
    k.OpenProcess.restype = ctypes.c_void_p
    k.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    k.CloseHandle.argtypes = [ctypes.c_void_p]
    k.GetProcessTimes.argtypes = [ctypes.c_void_p] * 5
    handle = k.OpenProcess(0x00101000, False, pid)        # SYNCHRONIZE, QUERY_LIMITED
    if not handle:
        return False
    try:
        times = (ctypes.c_uint64 * 4)()
        k.GetProcessTimes(handle, *(ctypes.byref(times, 8 * n) for n in range(4)))
        if times[0] / 1e7 - 11644473600 > getattr(pid, "seen", float("inf")):
            return False
        return k.WaitForSingleObject(handle, 0) == 0x102  # WAIT_TIMEOUT
    finally:
        k.CloseHandle(handle)


async def gone(*pids: int) -> None:
    """Return when these processes have ended; TimeoutError if they do not."""
    import asyncio
    async with asyncio.timeout(5):
        while any(map(is_running, pids)):
            await asyncio.sleep(0.02)


# ---------------------------------------------------------------- the helper ----

class Helper:
    def __init__(self, exe: str) -> None:
        self.folder = Path(exe).parents[1]
        self.arch = "x86" if Path(exe).parent.name == "win-x86" else "x64"
        self.options = json.loads((self.folder / "options.json").read_text("utf-8"))
        self.options.update(self.options.get(self.arch, {}))
        self.stdin, self.stdout = sys.stdin.buffer, sys.stdout.buffer
        self.calls: queue.Queue = queue.Queue()
        self.data: queue.Queue = queue.Queue()
        self.cancelled = 0        # id of the call that was
        self.call_id = 0
        self.op = ""
        self.read_id = 1000
        self.temp = Path(os.environ["TMP"], f"pry-clrhost-{os.getpid()}-fake")
        self.stop = 0             # status of the first read that was cut off
        self.holes = 0

    # the wire

    def send(self, kind: int, id_: int, payload: bytes) -> None:
        self.raw(struct.pack("<IBBHI", len(payload), kind, 0, 0, id_) + payload)

    def raw(self, data: bytes) -> None:
        self.stdout.write(data)
        self.stdout.flush()

    def exactly(self, size: int) -> bytes:
        data = self.stdin.read(size)
        if len(data) != size:     # pry is gone, or wants us to go
            if self.options.get("immortal"):
                time.sleep(1e6)
            shutil.rmtree(self.temp, ignore_errors=True)
            os._exit(0)
        return data

    def listen(self) -> None:
        while True:
            size, kind, _, _, id_ = struct.unpack("<IBBHI", self.exactly(12))
            payload = self.exactly(size)
            if kind == 1:
                self.calls.put((id_, json.loads(payload)))
            elif kind == 4:
                self.data.put((id_, payload))
            elif kind == 5:
                self.cancelled = id_
                self.data.put((0, b""))
            else:
                os._exit(77)

    def read(self, spans: list) -> tuple[int, list[bytes]]:
        """One READ: its status and parts. After a stop there are no more."""
        if self.stop or self.cancelled == self.call_id:
            return self.stop, [b""] * len(spans)
        self.read_id += 1
        self.send(3, self.read_id, struct.pack("<II", self.call_id, len(spans))
                  + b"".join(struct.pack("<QI", *span) for span in spans))
        while True:
            id_, payload = self.data.get()
            if self.cancelled == self.call_id:
                return 0, [b""] * len(spans)
            if id_ == self.read_id:
                break
        status, zero, count = struct.unpack_from("<B3sI", payload)
        assert zero == bytes(3) and count == len(spans)
        at, parts = 8, []
        for _ in range(count):
            got, = struct.unpack_from("<I", payload, at)
            parts.append(payload[at + 4:at + 4 + got])
            at += 4 + got
        assert at == len(payload)
        self.stop = status
        if not status:
            self.holes += sum(not part for part in parts)
        return status, parts

    # the ops

    def serve(self) -> None:
        try:
            self.answer()
        except BaseException:      # else pry would wait for the answer until its time is up
            traceback.print_exc()
            sys.stderr.flush()
            os._exit(70)

    def answer(self) -> None:
        while True:
            self.call_id, call = self.calls.get()
            self.stop = self.holes = 0
            self.op, args = call["op"], call["args"]
            op = self.op
            with open(self.folder / f"calls-{os.getpid()}.jsonl", "ab") as log:
                # one clock for all processes; time.time() can stand still for 15 ms
                log.write(json.dumps({"pid": os.getpid(), "at": time.perf_counter_ns(),
                                      **call}).encode()
                          + b"\n")
            if op in self.options.get("errors", {}):
                kind, error, hint = self.options["errors"][op]
                result = {"ok": False, "kind": kind, "error": error, "hint": hint}
            else:
                data = getattr(self, "op_" + op, self.canned)(args)
                stop = _STOPS[self.stop]
                if self.cancelled == self.call_id:
                    stop = stop or "cancelled"
                result = {"ok": True, "data": data, "stop": stop, "holes": self.holes}
                if op == "open":
                    result.update(self.options.get("open", {}))
                gaps = self.options.get("gaps", {}).get(op)
                if gaps is None:
                    gaps = {"refused": result["holes"]} if result["holes"] else {}
                else:
                    result["holes"] = sum(gaps.values())
                if not self.options.get("is_old"):
                    result.setdefault("gaps", gaps)
            self.send(2, self.call_id, json.dumps(result).encode())

    def canned(self, args: dict) -> dict:
        return self.options.get("results", {}).get(self.op, {})

    def op_open(self, args: dict) -> dict:
        time.sleep(self.options.get("slow_open", 0))
        for span in self.options.get("open_reads", ()):
            self.read([span])
        runtimes = self.options.get("runtimes", [CORE])
        if self.options.get("needs_module"):
            there = {(module["base"], module["name"]) for module in args["modules"]}
            runtimes = [row for row in runtimes if (row["base"], row["module"]) in there]
        good = self.options.get("needs_dac")
        if good:
            path = args["dac"]["path"]
            if path and self.options.get("dies_with_dac"):
                os._exit(5)
            for row in runtimes:
                self.find_dac(row, good if isinstance(good, str) else "",
                              *([(Path(path), "config")] if path else []),
                              *((file, "cache") for place in
                                sorted(Path(args["dac"]["cache_dir"]).iterdir())[:self.options.get("reach", 1000)]
                                if len(place.name) == 64 for file in place.iterdir()))
        if (text := self.options.get("downloads")) is not None:
            for row in runtimes:
                row["dac"] = {"name": "mscordaccore.dll", "origin": "symbol_server",
                              "sha256": self.offer(text)}
        for row in runtimes:
            row["dac"].update(self.options.get("dac", {}))
        return {"runtimes": runtimes}

    def offer(self, text: str) -> str:
        sha256 = hashlib.sha256(text.encode()).hexdigest()
        self.options.setdefault("files", {})[sha256] = text
        return sha256

    def op_file_piece(self, args: dict) -> dict:
        data = self.options.get("files", {}).get(args["sha256"], "").encode()
        piece = data[args["from"]:][:self.options.get("piece", 8 << 20)]
        return {"bytes": base64.b64encode(piece).decode(), "size": len(data)} if piece else {}

    def find_dac(self, row: dict, tail: str, *places: tuple[Path, str]) -> None:
        row["status"], reasons = "dac_missing", []
        row["dac"] = {"name": row["dac"]["name"], "origin": "", "sha256": ""}
        for path, origin in places:
            data = path.read_bytes()
            if not data.startswith(GOOD_DAC):
                row["status"] = "dac_untrusted"
                reasons.append(f"{path.name} ({origin}) is not signed by Microsoft")
            elif tail and not data[len(GOOD_DAC):].startswith(
                    tail.format(base=row["base"]).encode()):
                reasons.append(f"{path.name} ({origin}) is for another runtime")
            else:
                row["status"], row["reason"] = "ready", None
                row["dac"].update(origin=origin, sha256=hashlib.sha256(data).hexdigest())
                return
        row["reason"] = "; ".join([*reasons, "downloads are off"])

    def op_refresh(self, args: dict) -> dict:
        return {}

    def op_echo(self, args: dict) -> dict:
        return {"args": args, "pid": os.getpid()}

    def op_env(self, args: dict) -> dict:
        return {"env": dict(os.environ), "cwd": os.getcwd(), "needed": sys.argv[2:],
                "console": ctypes.WinDLL("kernel32").GetConsoleCP()}

    def op_spawn(self, args: dict) -> dict:
        """Tries to start another program: the error of Windows, 0 when it runs."""
        try:
            subprocess.run([sys.executable, "-I", "-S", "-c", ""], timeout=20)
        except OSError as exc:
            return {"error": exc.winerror}
        return {"error": 0}

    def op_read(self, args: dict) -> dict:
        """``reads``: a list of READs, each a list of spans. ``sizes``: do not
        return the bytes."""
        answers = [self.read(spans) for spans in args["reads"]]
        if args.get("sizes"):
            return {"answers": [[status, [len(part) for part in parts]]
                                for status, parts in answers]}
        return {"answers": [[status, [part.hex() for part in parts]]
                            for status, parts in answers]}

    def op_walk(self, args: dict) -> dict:
        """Reads page after page until it is stopped."""
        pages = 0
        while not self.stop and self.cancelled != self.call_id:
            _, parts = self.read([[0x10000 + pages * 0x1000, 0x1000]])
            pages += bool(parts[0])
        return {"pages": pages}

    def op_think(self, args: dict) -> dict:
        """Works without reading: for ``s`` seconds, or until cancelled."""
        until = time.monotonic() + args.get("s", 1e9)
        while time.monotonic() < until and self.cancelled != self.call_id:
            time.sleep(0.005)
        return {"rows": [{"n": 1}]}

    def op_hang(self, args: dict) -> dict:
        """Deaf to everything, but its stdin."""
        while True:
            time.sleep(1)

    def op_die(self, args: dict) -> dict:
        sys.stderr.write("the last words")
        sys.stderr.flush()
        os._exit(args.get("code", 3))

    def op_die_reading(self, args: dict) -> dict:
        self.send(3, 1, struct.pack("<IIQI", self.call_id, 1, 0x10000, 0x1000))
        os._exit(4)

    def op_garbage(self, args: dict) -> dict:
        self.raw(bytes.fromhex(args["hex"]))
        time.sleep(30)
        return {}

    def op_other_id(self, args: dict) -> dict:
        self.send(2, self.call_id + 41, b'{"ok": true, "data": {}, "stop": "", "holes": 0}')
        return {}

    def op_foreign_read(self, args: dict) -> dict:
        self.send(3, 1, struct.pack("<IIQI", self.call_id + 1, 1, 0x10000, 0x1000))
        time.sleep(30)
        return {}

    def op_malformed(self, args: dict) -> dict:
        self.send(2, self.call_id, args["result"].encode())
        time.sleep(30)
        return {}

    def op_flood(self, args: dict) -> dict:
        for _ in range(64):
            sys.stderr.write("x" * 65536)
        sys.stderr.write("END")
        sys.stderr.flush()
        return {}

    def op_large(self, args: dict) -> dict:
        return {"text": "y" * args["size"]}


def _greet(helper: Helper) -> None:
    how = helper.options.get("start", "")
    if how == "silent":
        time.sleep(60)
    if how == "die":
        sys.stderr.write("cannot start")
        sys.stderr.flush()
        os._exit(9)
    if how == "text":
        print("Hello, this is not a frame", flush=True)
        time.sleep(60)
    hello = {"protocol": 2 if how == "protocol" else 1, "version": "0.0.4",
             "arch": "arm" if how == "arch" else helper.arch, "clrmd": "4.2.751201"}
    if not helper.options.get("is_old"):
        hello["not_in_force"] = helper.options.get("not_in_force", [])
    helper.send(7, 0, json.dumps(hello).encode())


def main() -> None:
    if sys.platform == "win32":
        import msvcrt
        for stream in (sys.stdin, sys.stdout):
            msvcrt.setmode(stream.fileno(), os.O_BINARY)
    helper = Helper(sys.argv[1])
    (helper.folder / f"started-{time.time():.7f}-{os.getpid()}").touch()
    _greet(helper)
    helper.temp.mkdir()
    (helper.temp / "empty.dll").write_bytes(b"MZ")
    threading.Thread(target=helper.serve, daemon=True).start()
    helper.listen()


if __name__ == "__main__":
    main()
