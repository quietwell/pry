"""Windows paths and registry values as services and autostart entries spell
them, for plugins that judge a program by where it lives.
"""
from __future__ import annotations

import ntpath
import re
from collections.abc import Iterable
from typing import Any

_ENVIRONMENT = {
    "systemroot": r"C:\Windows",
    "windir": r"C:\Windows",
    "systemdrive": "C:",
    "programfiles": r"C:\Program Files",
    "programfiles(x86)": r"C:\Program Files (x86)",
    "commonprogramfiles": r"C:\Program Files\Common Files",
    "programdata": r"C:\ProgramData",
    "allusersprofile": r"C:\ProgramData",
}
# An unquoted command may hold spaces in its path; Windows finds the program
# by its extension, and so does this.
_PROGRAM = re.compile(
    r"(.+?\.(?:exe|sys|dll|com|scr|bat|cmd|ps1|vbs|js))(?=[\s,\"]|$)", re.I)


def reg_value(entry: dict[str, Any], default: Any = "") -> Any:
    """The data of a ``client.reg_get`` answer, whatever its registry type:
    int for a DWORD, str for a string, list for a MULTI_SZ, hex for binary."""
    if "value" in entry:
        return entry["value"]
    if "qword" in entry or "str" in entry:
        # raw_hex=True carries every rendering; the type says which is real.
        kind = entry.get("type")
        if kind in (4, 5, 11):
            return entry.get("qword", default)
        if kind in (1, 2, 7):
            return entry.get("multi_sz" if kind == 7 else "str", default)
    return entry.get("hex", default)


class RegistryReader:
    """Registry reads that remember what could not be read, so that a plugin
    cannot mistake an unreadable key for an empty one."""

    def __init__(self, client: Any) -> None:
        self._client = client
        self.unread: list[dict[str, str]] = []

    def _failed(self, where: str, exc: Exception) -> bool:
        if re.search(r"\bgle=2\b", str(exc)):
            return False            # it does not exist, which is an answer
        self.unread.append({"key": where, "error": str(exc)[:200]})
        return True

    async def names(self, hive: str, key: str, *, values: bool) -> list[str]:
        """Names of the values (or subkeys) of a key; empty if unreadable."""
        try:
            found = await self._client.reg_enum(
                hive, key, want_subkeys=not values, want_values=values)
        except Exception as exc:  # noqa: BLE001 - noted in ``unread``
            self._failed(f"{hive}\\{key}", exc)
            return []
        if values:
            return [str(v.get("name", "")) for v in found.get("values") or []]
        return list(found.get("subkeys") or [])

    async def value(self, hive: str, key: str, name: str,
                    default: Any = "") -> Any:
        """The data; *default* if there is no such value, None if it could
        not be read."""
        try:
            return reg_value(await self._client.reg_get(hive, key, name), default)
        except Exception as exc:  # noqa: BLE001 - noted in ``unread``
            return None if self._failed(f"{hive}\\{key}\\{name}", exc) else default


def full_path(raw: Any) -> str:
    r"""``\SystemRoot\...``, ``\??\C:\...``, ``%windir%\...`` and
    ``system32\...`` as a plain ``C:\...`` path. A bare name stays one."""
    s = str(raw or "").strip().strip("\"'")
    for prefix in ("\\??\\", "\\\\?\\"):
        if s.startswith(prefix):
            s = s[len(prefix):]
    s = re.sub(r"%([^%]+)%",
               lambda m: _ENVIRONMENT.get(m[1].lower(), m[0]), s)
    low = s.lower()
    if low.startswith("\\systemroot\\"):
        s = _ENVIRONMENT["systemroot"] + s[len("\\systemroot"):]
    elif low.startswith(("system32\\", "syswow64\\")):
        s = _ENVIRONMENT["systemroot"] + "\\" + s
    return ntpath.normpath(s) if "\\" in s else s


def command_program(command: Any) -> str:
    """The program a command line starts, as a full path."""
    s = str(command or "").strip()
    if s.startswith('"'):
        return full_path(s[1:].split('"', 1)[0])
    found = _PROGRAM.match(s)
    return full_path(found[1] if found else s.split(None, 1)[0] if s else "")


def is_under(path: str, folders: Iterable[str]) -> bool:
    """Whether *path* lies inside one of *folders* (any depth or case).
    ``..`` parts are resolved first, so they cannot fake a location."""
    p = ntpath.normpath(path).lower() if path else ""
    return any(p.startswith(f.rstrip("\\").lower() + "\\") for f in folders)
