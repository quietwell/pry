"""Per-view security-posture cache for :class:`.core.Session` (fix plan §12a).

``memory_manage va_translate`` needs to know whether VBS/HVCI is *running*
on the view it just walked so it can caveat the reported guest page-table
permissions (SLAT/EPT can be stricter). Re-running the whole ``sysinfo``
probes per translate would be silly, and silently dropping the caveat
would be dishonest — so the small security slice of ``Agent.HostInfo`` is
cached per view.

The cache is deliberately tiny and best-effort:

* one dict per view holding only the VBS/HVCI running state
  (``{"vbs_running": bool|None, "hvci_running": bool|None, "fetched_at": float}``
  — ``None`` means the probe reported unknown, never false);
* seeded by ``target_manage(action='sysinfo')`` (``do_sysinfo``) and by any
  verb that had to fetch ``host_info()`` for the caveat anyway;
* invalidated whenever the boot-identity classifier (``note_boot_identity``,
  the shared detector used by ``status()`` / connect / the boot monitor)
  sees a reboot or an agent restart — VBS/HVCI is a boot-time property, so
  a boot change is exactly when the cached posture can be stale;
* a cold cache is never an error: callers fetch ``host_info()`` once or
  simply skip the caveat. Nothing here may fail the verb it annotates.
"""

from __future__ import annotations

import time
from typing import Any


def security_posture(host_info: dict[str, Any]) -> dict[str, Any]:
    """Extract the cached posture slice from a ``host_info()`` reply.

    ``host_info`` security probes arrive as ``{"value", "source"}`` pairs;
    a pair whose source is "unknown" is a proto default, not a
    measurement, so it maps to ``None`` — unknown, never false.
    """
    sec = (host_info or {}).get("security") or {}
    out: dict[str, Any] = {}
    for key in ("vbs_running", "hvci_running"):
        pair = sec.get(key)
        if isinstance(pair, dict) and "value" in pair and \
                str(pair.get("source") or "unknown") != "unknown":
            out[key] = bool(pair.get("value"))
        else:
            out[key] = None
    out["fetched_at"] = time.time()
    return out


def vbs_hvci_note(posture: dict[str, Any] | None) -> str:
    """The SLAT/EPT caveat when the posture says VBS or HVCI is running.

    Empty string otherwise (off, or the probes reported unknown — we do
    not caveat what we cannot see).
    """
    if not posture:
        return ""
    if posture.get("vbs_running") is True or posture.get("hvci_running") is True:
        return ("VBS/HVCI on: SLAT/EPT permissions can be stricter than "
                "the guest page tables shown here")
    return ""


class SessionSysinfoCacheMixin:
    """Per-view security-posture cache surface.

    Duck-typed at the call sites (``getattr(session, "sysinfo_posture",
    None)``) so stub sessions without it keep working — the same contract
    as ``set_link_heal_hook`` / ``set_view_released_hook``.
    """

    # State owned by :class:`.core.Session.__init__`.
    _sysinfo_cache: dict[str, dict[str, Any]]

    def sysinfo_posture(self, name: str) -> dict[str, Any] | None:
        """Cached posture for view ``name``, or ``None`` when cold.
        Returns a copy so callers cannot mutate the cache."""
        entry = self._sysinfo_cache.get(name)
        return dict(entry) if entry else None

    def note_sysinfo_posture(self, name: str, posture: dict[str, Any]) -> None:
        """Store ``posture`` (as produced by :func:`security_posture`) for
        view ``name``. Swallows bad input — the cache is best-effort."""
        if not name or not isinstance(posture, dict):
            return
        self._sysinfo_cache[name] = dict(posture)

    def invalidate_sysinfo(self, name: str | None = None) -> None:
        """Drop the cached posture for ``name`` (or every view when
        ``name`` is None). Called on boot-identity change — see
        :meth:`.boot_monitor.SessionBootMonitorMixin.note_boot_identity`."""
        if name is None:
            self._sysinfo_cache.clear()
        else:
            self._sysinfo_cache.pop(name, None)
