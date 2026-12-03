"""Per-class display of trace rows (proc_trace).

The agent decodes each record into ``cls``, ``op``, ``path``, ``path2`` and a
``detail_json`` object whose keys depend on the class. This module turns one row
into the two things the tool shows:

* ``display``: the one-line text of the ``path`` column. A file row reads
  ``path -> path2`` for a rename; a registry value reads ``key [value] = preview``;
  a handle reads ``source -> target [access names] SUSPICIOUS``. Other classes show
  their path unchanged.
* ``brief``: the structured fields behind that line (value name and preview,
  access names, the suspicious flag), for ``fields=['brief']`` and full rows.

Callers pass values that have already been redacted (see :mod:`pry.trace.redact`);
this module never reads the raw record and never logs. Everything it returns is
target-authored text and stays data.

Row field contract (the agent's decoders, ``agent/src/trace/dec``):

* file: ``path`` the file, ``path2`` the rename destination; detail ``offset``,
  ``length``, ``payload_len``.
* reg: ``path`` the key, ``path2`` the value name for ``*_value`` ops (the new name
  for ``rename_key``); detail ``type``, ``size``, ``preview_text`` (text types),
  ``preview_hex``, ``data_truncated``.
* handle: ``path`` the TARGET image (pid), ``path2`` the SOURCE image (pid); detail
  ``operation``, ``access_names``, ``original_access``, ``suspicious``, ``object``.
* syscall (hal_etw source, agent ``dec/dec_syscall.cpp``): ``path`` the syscall name,
  ``path2`` the decoded name (the UTF-16 name, else the file name). Detail keys:
  ``ssn``, ``arg_count``, ``args`` (hex strings), ``decode_kind``, ``user_rip``,
  ``user_rsp``, ``decoded`` (bool), ``kmode_excluded`` (bool, when set), and the decoded
  fields the call carried: ``target_pid`` and ``target_tid`` (ints), ``object_type``
  (int), ``name`` and ``file_name`` (text), ``region_base``, ``region_size``,
  ``protection``, ``access``, ``section_attrs``, ``apc_routine``, ``context_reg`` (hex
  strings). The TOCTOU-or-unresolved flag is a row flag bit (``flags``, 0x800), not a
  detail key; ``result`` is the row's status text.
* object (hal_etw source): ``op`` the object kind (mutant, section, named_pipe, alpc_port,
  token, job), ``path`` the object name; detail ``access``, ``syscall`` (the call that
  created or opened it); the same row flag bit marks a TOCTOU or unresolved object.
"""

from __future__ import annotations

from typing import Any

from .redact import REDACTION_TOKEN

__all__ = ["describe_row", "process_access_names"]

#: Preview text shown in a display line (longer previews are cut with "...").
PREVIEW_CHARS = 80
#: Preview hex shown when a binary value has no text form.
PREVIEW_HEX_CHARS = 32
#: Syscall argument display names (decoded key -> label), in display order.
_SYSCALL_ARGS: tuple[tuple[str, str], ...] = (
    ("target_pid", "target_pid"), ("target_tid", "target_tid"), ("object_type", "type"),
    ("name", "name"), ("file_name", "file"), ("access", "access"),
    ("region_base", "base"), ("region_size", "size"), ("protection", "prot"),
    ("section_attrs", "attrs"), ("apc_routine", "apc"), ("context_reg", "ctx"),
)
#: Keys shown as hex / as a plain number / as a protection name / as text.
_SYSCALL_HEX = frozenset({"region_base", "access", "section_attrs", "apc_routine"})
_SYSCALL_NUMBER = frozenset({"target_pid", "target_tid", "region_size"})
#: PAGE_* base protection (the low byte) to its short name.
_PAGE_PROTECTION: dict[int, str] = {0x01: "NA", 0x02: "R", 0x04: "RW", 0x08: "WC",
                                    0x10: "X", 0x20: "RX", 0x40: "RWX", 0x80: "WCX"}
#: Name shown in a syscall or object display line when the row carries none.
_NO_NAME = "<unnamed>"
#: The agent's row flag for a syscall row whose handle, buffer or name could not be resolved
#: at decode time, or changed before it was read (agent: kRecSyscallToctou). Mirrors the agent.
SYSCALL_FLAG_TOCTOU_OR_UNRESOLVED = 0x800

#: PROCESS_* access rights, bit to name. Used only when the agent gave no
#: ``access_names`` (the agent's own table is the authority).
_PROCESS_ACCESS: tuple[tuple[int, str], ...] = (
    (0x0001, "PROCESS_TERMINATE"),
    (0x0002, "PROCESS_CREATE_THREAD"),
    (0x0004, "PROCESS_SET_SESSIONID"),
    (0x0008, "PROCESS_VM_OPERATION"),
    (0x0010, "PROCESS_VM_READ"),
    (0x0020, "PROCESS_VM_WRITE"),
    (0x0040, "PROCESS_DUP_HANDLE"),
    (0x0080, "PROCESS_CREATE_PROCESS"),
    (0x0100, "PROCESS_SET_QUOTA"),
    (0x0200, "PROCESS_SET_INFORMATION"),
    (0x0400, "PROCESS_QUERY_INFORMATION"),
    (0x0800, "PROCESS_SUSPEND_RESUME"),
    (0x1000, "PROCESS_QUERY_LIMITED_INFORMATION"),
)


def process_access_names(mask: Any) -> list[str]:
    """Names of the PROCESS_* bits set in *mask* (hex when a bit is unnamed)."""
    try:
        bits = int(mask)
    except (TypeError, ValueError):
        return []
    names = [name for bit, name in _PROCESS_ACCESS if bits & bit]
    known = 0
    for bit, _name in _PROCESS_ACCESS:
        known |= bit
    if bits & ~known & 0xFFFFFFFF:
        names.append(f"0x{bits & ~known & 0xFFFFFFFF:08X}")
    return names


def _short(text: str, limit: int) -> str:
    flat = " ".join(str(text).split())
    return flat if len(flat) <= limit else flat[: max(0, limit - 3)] + "..."


def _as_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _value_preview(detail: dict[str, Any]) -> str:
    text = detail.get("preview_text")
    if isinstance(text, str) and text:
        return '"' + _short(text, PREVIEW_CHARS) + '"'
    hexed = detail.get("preview_hex")
    if isinstance(hexed, str) and hexed:
        return "hex:" + _short(hexed, PREVIEW_HEX_CHARS)
    return ""


def _file(path: str, path2: str, detail: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    display = f"{path} -> {path2}" if path2 else path
    brief: dict[str, Any] = {}
    for key in ("offset", "length", "payload_len"):
        value = _as_int(detail.get(key))
        if value is not None:
            brief[key] = value
    return display, brief


def _reg(op: str, path: str, path2: str, detail: dict[str, Any],
         value_secret: bool) -> tuple[str, dict[str, Any]]:
    if op.endswith("_value"):                      # set_value, query_value, enum_value, ...
        name = path2
        preview = ""
        if op != "delete_value":
            preview = REDACTION_TOKEN if value_secret else _value_preview(detail)
        display = f"{path} [{name}]" if name else path
        if preview:
            display += f" = {preview}"
        brief: dict[str, Any] = {"key": path, "value_name": name,
                                 "value_type": str(detail.get("type") or ""),
                                 "value_preview": preview,
                                 "data_truncated": bool(detail.get("data_truncated"))}
        return display, brief
    display = f"{path} -> {path2}" if path2 else path
    return display, {"key": path, **({"new_name": path2} if path2 else {})}


def _handle(path: str, path2: str, detail: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    source, target = path2, path
    names = detail.get("access_names")
    if isinstance(names, list):
        access = [str(n) for n in names]
    elif str(detail.get("object") or "") == "thread":
        access = []
    else:
        access = process_access_names(detail.get("original_access")
                                      or detail.get("desired_access") or 0)
    suspicious = detail.get("suspicious") is True
    display = f"{source} -> {target}"
    if access:
        display += f" [{', '.join(access)}]"
    if suspicious:
        display += " SUSPICIOUS"
    brief: dict[str, Any] = {
        "source": source,
        "target": target,
        "access": access,
        "suspicious": suspicious,
        "operation": str(detail.get("operation") or ""),
        "object": str(detail.get("object") or ""),
        "remote": detail.get("remote") is True,
    }
    return display, brief


def _num(value: Any) -> int | None:
    """An agent number as an int: ints, decimal strings and ``0x`` hex strings (the agent
    sends addresses, masks and protections as hex text). None for anything else."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            return int(text, 16) if text.lower().startswith("0x") else int(text)
        except ValueError:
            return None
    return None


def _protection(value: Any) -> str:
    n = _num(value)
    if n is None:
        return _short(str(value), 32) if value not in (None, "") else ""
    return _PAGE_PROTECTION.get(n & 0xFF, f"0x{n:x}")


def _syscall_arg(key: str, value: Any) -> str:
    if key == "protection":
        return _protection(value)
    n = _num(value)
    if key in _SYSCALL_HEX and n is not None:
        return f"0x{n:x}"
    if key in _SYSCALL_NUMBER and n is not None:
        return str(n)
    return _short(str(value), PREVIEW_CHARS)


def _flagged(row_flags: int) -> bool:
    """The agent's TOCTOU-or-unresolved bit on the row (its args are exact, the resolved
    handle, buffer or name is not)."""
    return bool(int(row_flags or 0) & SYSCALL_FLAG_TOCTOU_OR_UNRESOLVED)


def _syscall(path: str, path2: str, detail: dict[str, Any], result: str,
             row_flags: int) -> tuple[str, dict[str, Any]]:
    """``NtWriteVirtualMemory(target_pid=1234, base=0x..., size=..., prot=RWX) -> STATUS``."""
    name = path or "syscall"
    args: dict[str, str] = {}
    parts: list[str] = []
    for key, label in _SYSCALL_ARGS:
        if key not in detail or detail[key] in (None, ""):
            continue
        text = _syscall_arg(key, detail[key])
        args[label] = text
        parts.append(f"{label}={text}")
    flagged = _flagged(row_flags)
    display = f"{name}({', '.join(parts)})"
    if result:
        display += f" -> {result}"
    if flagged:
        display += " TOCTOU/UNRESOLVED"
    brief: dict[str, Any] = {"syscall": name, "args": args, "flagged": flagged,
                             "result": result}
    if isinstance(detail.get("args"), list):
        brief["arg_values"] = [str(v) for v in detail["args"]]
    if path2:
        brief["decoded_name"] = path2
    return display, brief


def _object(op: str, path: str, detail: dict[str, Any], result: str,
            row_flags: int) -> tuple[str, dict[str, Any]]:
    """``mutant \\BaseNamedObjects\\X access=0x1f0001 -> SUCCESS``."""
    name = path or _NO_NAME
    access = _num(detail.get("access"))
    access_text = f"0x{access:x}" if access is not None else ""
    display = f"{op or 'object'} {name}"
    if access_text:
        display += f" access={access_text}"
    if result:
        display += f" -> {result}"
    flagged = _flagged(row_flags)
    if flagged:
        display += " TOCTOU/UNRESOLVED"
    brief: dict[str, Any] = {"object_type": op, "name": path, "access": access_text,
                             "flagged": flagged, "result": result}
    if detail.get("syscall"):
        brief["syscall"] = str(detail["syscall"])
    return display, brief


def describe_row(cls: str, op: str, path: str, path2: str, detail: Any, *,
                 value_secret: bool = False, result: str = "",
                 flags: int = 0) -> tuple[str, dict[str, Any]]:
    """(display line, brief fields) for one redacted row.

    ``detail`` is the redacted detail object (a dict) or, when it could not be
    parsed or was revealed, its text; text yields no structured fields. ``result`` is
    the row's status text and ``flags`` the row's flag bits (the syscall and object
    lines use them: the TOCTOU-or-unresolved bit). Classes without a renderer keep
    their path as the display line and an empty brief."""
    d = detail if isinstance(detail, dict) else {}
    if cls == "file":
        return _file(path, path2, d)
    if cls == "reg":
        return _reg(op, path, path2, d, value_secret)
    if cls == "handle":
        return _handle(path, path2, d)
    if cls == "syscall":
        return _syscall(path, path2, d, result, flags)
    if cls == "object":
        return _object(op, path, d, result, flags)
    return path, {}
