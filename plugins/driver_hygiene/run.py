"""Driver hygiene — cross-check registered services vs loaded modules vs
on-disk .sys files.

Detects five anomaly classes:

  * orphan       — service key exists, ImagePath resolves to a missing file
  * phantom      — service Start<=2 (Boot/System/Auto) but not currently loaded
  * uncanonical  — service ImagePath outside C:\\Windows\\System32\\drivers\\
  * duplicate    — two service keys pointing at the same .sys
  * leftover     — .sys file present on disk with no matching service key

Fully read-only; the entire cross-check is one Services enum + one
kernel-modules list + one list_dir under System32\\drivers.
"""
from __future__ import annotations

from pathlib import PureWindowsPath
from typing import Any

from pry.sdk.winpath import RegistryReader, full_path, is_under

_SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
_DRIVERS_DIR = r"C:\Windows\System32\drivers"
# Drivers in here belong to a device and load when it is there, whatever
# their start type says.
_DRIVER_STORE = r"C:\Windows\System32\DriverStore"

# --- Helpers ---------------------------------------------------------------


def _is_canonical(path: str) -> bool:
    return is_under(path, [_DRIVERS_DIR])


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


async def _enumerate_services(reg: RegistryReader) -> list[dict]:
    out: list[dict] = []
    for name in await reg.names("HKLM", _SERVICES_KEY, values=False):
        key = f"{_SERVICES_KEY}\\{name}"
        # Filter down to kernel_driver + fs_driver only.
        kind = _int(await reg.value("HKLM", key, "Type", 0), 0)
        if (kind & 0xFF) not in (0x001, 0x002):
            continue
        row: dict[str, Any] = {"name": name, "subkey": key, "type": kind}
        for value in ("ImagePath", "Start", "DisplayName", "Group",
                      "ObjectName"):
            row[value.lower()] = await reg.value("HKLM", key, value)
        # Without ImagePath a driver loads from the default place; one that
        # could not be read says nothing about where it loads from.
        row["resolved_path"] = "" if row["imagepath"] is None else full_path(
            row["imagepath"] or f"system32\\drivers\\{name}.sys")
        out.append(row)
    return out


class _Disk:
    """Folder listings on the target, each read once."""

    def __init__(self, client) -> None:
        self._client = client
        self._folders: dict[str, dict[str, dict] | None] = {}
        self.unread: list[dict[str, str]] = []

    async def folder(self, path: str) -> dict[str, dict] | None:
        """lower-case file name -> row; None when it could not be listed."""
        key = path.lower().rstrip("\\")
        if key not in self._folders:
            try:
                entries = await self._client.file_list_dir(
                    path, recursive=False, max_entries=8192)
            except Exception as exc:
                self._folders[key] = None
                self.unread.append({"folder": path, "error": str(exc)[:200]})
            else:
                # DirEntry.name is the full path on current agents.
                self._folders[key] = {
                    base.lower(): {"path": f"{path}\\{base}",
                                   "basename": base.lower(),
                                   "size": e.get("size", 0)}
                    for e in entries if not e.get("dir")
                    and (base := PureWindowsPath(str(e.get("name", ""))).name)}
        return self._folders[key]

    async def missing(self, path: str) -> bool:
        """True only when the folder was read and the file is not in it."""
        p = PureWindowsPath(path)
        listing = await self.folder(str(p.parent)) if p.is_absolute() else None
        return listing is not None and p.name.lower() not in listing

    async def drivers(self, folders: list[str]) -> list[dict]:
        out: list[dict] = []
        for path in folders:
            out.extend(row for name, row in (await self.folder(path) or {}).items()
                       if name.endswith(".sys"))
        return out


def _index_by_basename(rows: list[dict], get_path) -> dict[str, list[dict]]:
    idx: dict[str, list[dict]] = {}
    for r in rows:
        path = get_path(r)
        if not path:
            continue
        base = PureWindowsPath(path).name.lower()
        idx.setdefault(base, []).append(r)
    return idx


# --- Entry -----------------------------------------------------------------

async def run(sdk, params: dict) -> dict:
    include_ms = bool(params.get("include_microsoft", False))
    extra_dirs = list(params.get("extra_scan_dirs") or [])
    min_severity = str(params.get("min_severity", "warning"))
    tier_order = {"info": 0, "warning": 1, "high": 2}
    min_tier = tier_order.get(min_severity, 1)

    client = sdk.mem.view("kernel").client

    reg = RegistryReader(client)
    services = await _enumerate_services(reg)
    if not services:
        problem = (reg.unread[0]["error"] if reg.unread
                   else "the key lists no kernel drivers")
        # Every Windows has driver services. Without them every file on disk
        # would look left over and every other check would look clean.
        return {
            "ok": False, "status": "failed", "severity": "warning",
            "summary": "driver_hygiene: could not read the driver services "
                       f"from the registry ({problem}); nothing was checked",
        }
    modules = await sdk.mods.list(pid=0, kernel=True)
    disk = _Disk(client)
    disk_files = await disk.drivers([_DRIVERS_DIR, *extra_dirs])

    module_index = _index_by_basename(
        modules,
        lambda r: str(r.get("path") or r.get("name", "")))
    disk_index = _index_by_basename(disk_files, lambda r: r["path"])

    findings: list[dict] = []
    counts = {"orphan": 0, "phantom": 0, "uncanonical": 0,
              "duplicate": 0, "leftover": 0, "canonical_suppressed": 0}

    # Detect duplicates first (multiple services pointing at same file).
    by_path: dict[str, list[dict]] = {}
    for svc in services:
        p = svc.get("resolved_path", "")
        if not p:
            continue
        by_path.setdefault(p.lower(), []).append(svc)
    duplicates: list[list[dict]] = [group for group in by_path.values()
                                     if len(group) > 1]

    # Per-service passes.
    for svc in services:
        resolved = svc.get("resolved_path", "")
        canonical = _is_canonical(resolved)
        # orphan — no file on disk. Worth telling wherever it points.
        orphan = await disk.missing(resolved)
        if canonical and not orphan and not include_ms:
            counts["canonical_suppressed"] += 1
            continue

        anomalies: list[str] = ["orphan"] if orphan else []
        base = PureWindowsPath(resolved).name.lower()
        # phantom — Boot/System/Auto start but not loaded
        start = _int(svc.get("start"), 4)
        if start <= 2 and base and base not in module_index \
                and not is_under(resolved, [_DRIVER_STORE]):
            anomalies.append("phantom")
        # uncanonical — path outside canonical drivers dir
        if resolved and not canonical:
            anomalies.append("uncanonical")

        if not anomalies:
            continue

        severity = "warning" if anomalies != ["uncanonical"] else "info"
        for anom in anomalies:
            counts[anom] = counts.get(anom, 0) + 1
        if tier_order.get(severity, 0) < min_tier:
            continue
        findings.append({
            "kind": "service",
            "anomalies": anomalies,
            "service": svc.get("name"),
            "image_path": svc.get("imagepath"),
            "resolved_path": resolved,
            "start": start,
            "type": svc.get("type"),
            "canonical": canonical,
            "severity": severity,
        })

    # Duplicates — one finding per group.
    for group in duplicates:
        first = group[0].get("resolved_path", "")
        if _is_canonical(first) and not include_ms:
            # Tcpip/Tcpip6 and a few more share one file on every Windows.
            counts["canonical_suppressed"] += 1
            continue
        counts["duplicate"] += len(group) - 1
        findings.append({
            "kind": "duplicate",
            "anomalies": ["duplicate"],
            "path": first,
            "services": [g.get("name") for g in group],
            "severity": "warning",
        })

    # Leftover files — .sys on disk with no service pointing at it.
    for base, files in disk_index.items():
        # Does any service resolve to this basename?
        matched = False
        for svc in services:
            r = svc.get("resolved_path", "")
            if r and PureWindowsPath(r).name.lower() == base:
                matched = True
                break
        if matched:
            continue
        # Suppress canonical .sys with no registered service? These are
        # legit inbox drivers Windows may install lazily — keep at info
        # unless the analyst asked for a self-audit.
        f0 = files[0]
        canonical = _is_canonical(f0["path"])
        if canonical and not include_ms:
            counts["canonical_suppressed"] += 1
            continue
        counts["leftover"] += 1
        findings.append({
            "kind": "leftover",
            "anomalies": ["leftover"],
            "path": f0["path"],
            "size": f0.get("size"),
            "canonical": canonical,
            "severity": "info" if canonical else "warning",
        })

    # File findings that beat the min-severity threshold.
    filed = []
    for hit in findings:
        sev = hit.get("severity", "info")
        if tier_order.get(sev, 0) < min_tier:
            continue
        try:
            title = f"{sev.upper()} driver_hygiene/{','.join(hit['anomalies'])}: " \
                    f"{hit.get('resolved_path') or hit.get('path') or hit.get('service')}"
            desc = "; ".join(f"{k}={v!r}" for k, v in hit.items()
                              if k not in ("severity", "kind"))
            fid = sdk.findings.record(sev, title, desc,
                                        refs=f"drv_hyg:{hit.get('kind')}")
            import json
            sdk.findings.evidence(fid, "driver_hygiene_entry",
                                    json.dumps(hit, indent=2, default=str))
            hit["finding_id"] = fid
        except Exception as exc:
            hit["finding_id"] = f"(unfiled: {exc})"
        filed.append(hit)

    unread = reg.unread + disk.unread
    severity_out = "warning" if filed or unread else "info"
    return {
        "ok": True,
        "status": "partial" if unread else "scanned",
        "unread": unread[:50],
        "severity": severity_out,
        "summary": (f"driver_hygiene: {counts['orphan']} orphan, "
                    f"{counts['phantom']} phantom, "
                    f"{counts['uncanonical']} uncanonical, "
                    f"{counts['duplicate']} duplicate, "
                    f"{counts['leftover']} leftover"
                    + (f"; {len(unread)} registry values or folders could not "
                       "be read, so more may be there" if unread else "")),
        "counts": counts,
        "filed": filed,
        "totals": {
            "services_scanned": len(services),
            "loaded_modules": len(modules),
            "disk_sys_files": sum(len(v) for v in disk_index.values()),
        },
        "hint": "run with include_microsoft=true for a self-audit of canonical Windows drivers",
    }
