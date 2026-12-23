"""Common bookkeeping for the emulator package: session registry, id
allocator, event-ring defaults, and the abstract ``_Engine`` contract
that Speakeasy / Unicorn backends implement.
"""

from __future__ import annotations

import atexit
from typing import TYPE_CHECKING, Any

from ..codegen import _load_capstone

if TYPE_CHECKING:
    from .session import EmuSession

# ---------------------------------------------------------------------------
# Session registry
# ---------------------------------------------------------------------------

EMU_SESSIONS: dict[str, "EmuSession"] = {}
_SESSION_SEQ = [0]


def _shutdown_sessions() -> None:
    # Free every engine while the interpreter (and the native unicorn /
    # speakeasy module state) is still healthy. If sessions survive to
    # module teardown, the native backends free in the wrong order and
    # Windows fatal exceptions (access violations) print at exit.
    for sid in list(EMU_SESSIONS):
        sess = EMU_SESSIONS.get(sid)
        if sess is None:
            continue
        try:
            sess.engine.close()
        except Exception:  # pragma: no cover - best-effort teardown
            pass
    EMU_SESSIONS.clear()


atexit.register(_shutdown_sessions)

# Hook events one run answers with; the total is always reported.
EVENTS_CAP = 200
# Idle-close TTL. The MCP layer runs a cleanup pass whenever `list` is
# called, so this is the wall-clock idle threshold after which a session
# is treated as abandoned.
SESSION_TTL_S = 1800.0


def _next_id() -> str:
    _SESSION_SEQ[0] += 1
    return f"e{_SESSION_SEQ[0]:04d}"


class _EventLog:
    """What the hooks saw during one run. A hook in a loop fires without
    end, so only the first rows are kept, next to how many there were."""

    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.rows: list[dict[str, Any]] = []
        self.total = 0

    def add(self, row: dict[str, Any]) -> None:
        self.total += 1
        if len(self.rows) < EVENTS_CAP:
            self.rows.append(row)

    def report(self) -> dict[str, Any]:
        """The ``events`` part of a run's answer."""
        out: dict[str, Any] = {"events": list(self.rows)}
        if self.total > len(self.rows):
            out["events_total"] = self.total
            out["truncated"] = True
        return out


def callee_pops(code: bytes, address: int, arch: str) -> int:
    """How many bytes of arguments the function at *address* takes off the
    stack when it returns: the N of its ``ret N``, 0 when it has none. A
    hook that returns in the function's place has to do the same."""
    if arch != "x86":
        return 0
    cs = _load_capstone()
    for ins in cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32).disasm(code, address):
        if ins.mnemonic == "ret":
            return int(ins.op_str or "0", 0)
    return 0


# ---------------------------------------------------------------------------
# Engine abstraction
# ---------------------------------------------------------------------------


class _Engine:
    """Common contract implemented by both Speakeasy and Unicorn backends.

    Only the operations the ``emulate_manage`` MCP surface reaches are
    exposed. Anything richer stays inside the concrete engine class.

    ``run`` and ``step`` say in ``halt_reason`` why the CPU stopped:

    * ``ok``                 the code ran to its end (it returned or exited)
    * ``until_reached``      execution arrived at ``until``
    * ``stepped``            ``step`` executed the instructions asked for
    * ``instruction_limit``  ``max_ins`` was used up
    * ``time_limit``         ``timeout_s`` was used up
    * anything else          the code failed; the text says how

    Only the first three are what the caller asked for; every other one
    comes with a ``warnings`` entry. ``events`` holds what the hooks saw
    during this run, not earlier ones.

    Both go on from where the CPU stopped. Once the code has ended
    (``ok``) they start again at the entry; memory stays as it is. A run
    that already stands at its ``until`` runs on to the next arrival.
    """

    arch: str = "x64"
    #: What load_shellcode takes: the arch of `create`. `arch` is that of the
    #: loaded image, which load_pe may have changed.
    code_arch: str = "x64"
    entry: int = 0
    kind: str = "abstract"
    #: What the last load put there: "" | "shellcode" | "pe".
    loaded: str = ""

    def load_shellcode(self, data: bytes, entry: int) -> int: ...
    def load_pe(self, path: str, cmdline: str = "") -> int: ...
    def run(self, *, until: int = 0, max_ins: int = 0,
            timeout_s: float = 0.0) -> dict[str, Any]: ...
    def step(self, n: int = 1) -> dict[str, Any]: ...
    def read_regs(self) -> dict[str, int]: ...
    def write_regs(self, regs: dict[str, int]) -> None: ...
    def mem_map(self, address: int, size: int, prot: str = "rwx",
                label: str = "") -> None: ...
    def mem_unmap(self, address: int, size: int) -> None: ...
    def mem_read(self, address: int, size: int) -> bytes: ...
    def mem_write(self, address: int, data: bytes) -> int: ...
    def add_hook(self, spec: dict[str, Any]) -> str: ...
    def remove_hook(self, hook_id: str) -> bool: ...
    def snapshot(self) -> dict[str, Any]: ...
    def restore(self, snap: dict[str, Any]) -> None: ...
    def close(self) -> None: ...
