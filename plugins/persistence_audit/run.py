"""Windows persistence-surface audit.

Enumerates Run/RunOnce keys (HKLM + HKCU + WOW64), Services (Type 0x1|0x2
with Start <= 3), Winlogon shell/userinit, Image File Execution Options
debuggers, and AppInit_DLLs. For every entry, extracts the on-disk path
it will execute (from the value or ImagePath), classifies as "microsoft
canonical" or "third-party / unusual", and files per-entry findings above
`min_severity`.

Purely read-only from the target's perspective; the classifier is entirely
path-based (no signature check) — that's for a follow-up (`driver_hygiene`
already touches signer analysis for the kernel driver surface).
"""
from __future__ import annotations

from typing import Any

from pry.sdk.winpath import (
    RegistryReader,
    command_program,
    full_path,
    is_under,
)

# --- Config ----------------------------------------------------------------

_DEFAULT_CATEGORIES = ("run_keys", "services", "winlogon", "ifeo", "appinit")

_RUN_KEYS = [
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServices"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunServicesOnce"),
    ("HKLM", r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
]

_SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
_WINLOGON_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
_IFEO_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
_APPINIT_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"

# Windows' own folders — anything in there is almost never a persistence
# surprise.
_CANONICAL_FOLDERS = (
    r"c:\windows\system32",
    r"c:\windows\syswow64",
    r"c:\windows\servicing",
    r"c:\program files\windowsapps",
    r"c:\programdata\microsoft",
)
# Programs of Windows whose job is to run something else.
_LAUNCHERS = {"cmd", "powershell", "pwsh", "rundll32", "regsvr32", "mshta",
              "wscript", "cscript", "forfiles", "conhost", "explorer"}
# What Windows itself puts in Winlogon. Shell is a bare name there.
_WINLOGON_DEFAULTS = {
    "shell": {"explorer.exe", r"c:\windows\explorer.exe"},
    "userinit": {r"c:\windows\system32\userinit.exe"},
}


def _looks_canonical(path: str) -> bool:
    return is_under(path, _CANONICAL_FOLDERS)


def _judge(command: Any) -> tuple[str, bool]:
    """What a command line runs, and whether that is part of Windows. For a
    launcher like rundll32 or cmd that is the whole line: the program is
    Windows' own, what it was told to start need not be."""
    target = command_program(command)
    base = target.rsplit("\\", 1)[-1].lower().removesuffix(".exe")
    if base in _LAUNCHERS and full_path(command) != target:     # has arguments
        return str(command).strip(), False
    return target, _looks_canonical(target)


def _tier_for(canonical: bool) -> tuple[str, str]:
    if canonical:
        return "info", "canonical (System32/SysWOW64/Servicing)"
    return "warning", "path outside canonical Windows locations"


# --- Category walkers ------------------------------------------------------

async def _walk_run_keys(reg: RegistryReader) -> list[dict]:
    out: list[dict] = []
    for hive, subkey in _RUN_KEYS:
        for vname in await reg.names(hive, subkey, values=True):
            cmd = str(await reg.value(hive, subkey, vname) or "")
            if not cmd:
                continue
            target, canonical = _judge(cmd)
            out.append({
                "category": "run_keys",
                "hive": hive, "subkey": subkey, "value": vname,
                "command": cmd, "target": target,
                "canonical": canonical,
            })
    return out


def _int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


async def _walk_services(reg: RegistryReader) -> list[dict]:
    out: list[dict] = []
    for name in await reg.names("HKLM", _SERVICES_KEY, values=False):
        key = f"{_SERVICES_KEY}\\{name}"
        svc_type = _int(await reg.value("HKLM", key, "Type", 0), 0)
        # Kernel/user services with Start <= 3 (Boot/System/Auto/Manual)
        if (svc_type & 0xFF) not in (0x001, 0x002, 0x010, 0x020, 0x050, 0x060):
            continue
        start = _int(await reg.value("HKLM", key, "Start", 4), 4)
        if start >= 4:  # disabled
            continue
        row: dict[str, Any] = {"category": "services", "name": name,
                               "subkey": key, "type": svc_type, "start": start}
        for value in ("ImagePath", "Group", "ObjectName", "DisplayName"):
            row[value.lower()] = await reg.value("HKLM", key, value)
        image = row["imagepath"]
        if image == "" and svc_type & 0x3:
            # A driver without ImagePath loads from the default place.
            image = f"system32\\drivers\\{name}.sys"
        if not image:
            continue
        row["target"], row["canonical"] = _judge(image)
        out.append(row)
    return out


async def _walk_winlogon(reg: RegistryReader) -> list[dict]:
    out: list[dict] = []
    for value in ("Shell", "Userinit", "Taskman", "System", "GinaDLL"):
        cmd = str(await reg.value("HKLM", _WINLOGON_KEY, value) or "")
        # Winlogon starts every program of a comma-separated list, and
        # appending one is the classic trick: judge each on its own, with its
        # arguments, because "explorer.exe x.exe" starts x.exe.
        targets = [full_path(p) for p in cmd.split(",") if p.strip()]
        if not targets:
            continue
        usual = _WINLOGON_DEFAULTS.get(value.lower(), set())
        odd = [t for t in targets if t.lower() not in usual]
        out.append({
            "category": "winlogon", "hive": "HKLM", "subkey": _WINLOGON_KEY,
            "value": value, "command": cmd, "target": (odd or targets)[0],
            "canonical": not odd,
        })
    return out


async def _walk_ifeo(reg: RegistryReader) -> list[dict]:
    out: list[dict] = []
    for name in await reg.names("HKLM", _IFEO_KEY, values=False):
        key = f"{_IFEO_KEY}\\{name}"
        cmd = str(await reg.value("HKLM", key, "Debugger") or "")
        if not cmd:
            continue
        out.append({
            "category": "ifeo", "target_image": name,
            "hive": "HKLM", "subkey": key,
            "value": "Debugger", "command": cmd,
            "target": command_program(cmd),
            # Windows sets none by itself, and the sticky-keys backdoor is
            # just this with Windows' own cmd.exe.
            "canonical": False,
        })
    return out


async def _walk_appinit(reg: RegistryReader) -> list[dict]:
    dlls = str(await reg.value("HKLM", _APPINIT_KEY, "AppInit_DLLs") or "").strip()
    loads = _int(await reg.value("HKLM", _APPINIT_KEY, "LoadAppInit_DLLs", 0), 0)
    if not dlls and not loads:
        return []       # both values exist, empty and 0, on a normal machine
    return [{
        "category": "appinit", "hive": "HKLM", "subkey": _APPINIT_KEY,
        "value": "AppInit_DLLs", "command": dlls,
        "load_enabled": bool(loads),
        "signature_required": bool(_int(await reg.value(
            "HKLM", _APPINIT_KEY, "RequireSignedAppInit_DLLs", 0), 0)),
        # AppInit_DLLs is dangerous by existence, not by target — no
        # canonical-path pass here.
        "canonical": False,
    }]


# --- Entry -----------------------------------------------------------------

async def run(sdk, params: dict) -> dict:
    categories = tuple(params.get("categories") or _DEFAULT_CATEGORIES)
    include_microsoft = bool(params.get("include_microsoft", False))
    min_severity = str(params.get("min_severity", "warning"))
    tier_order = {"info": 0, "warning": 1, "high": 2}
    min_tier = tier_order.get(min_severity, 1)

    reg = RegistryReader(sdk.mem.view("kernel").client)

    rows: list[dict] = []
    if "run_keys" in categories:
        rows.extend(await _walk_run_keys(reg))
    if "services" in categories:
        rows.extend(await _walk_services(reg))
    if "winlogon" in categories:
        rows.extend(await _walk_winlogon(reg))
    if "ifeo" in categories:
        rows.extend(await _walk_ifeo(reg))
    if "appinit" in categories:
        rows.extend(await _walk_appinit(reg))

    filed: list[dict] = []
    counts = {"total": len(rows), "canonical_suppressed": 0,
              "info": 0, "warning": 0, "high": 0}

    for row in rows:
        canonical = row.get("canonical", False)
        if canonical and not include_microsoft:
            counts["canonical_suppressed"] += 1
            continue
        severity = "warning" if not canonical else "info"
        if row.get("category") == "appinit":
            severity = "high"       # AppInit_DLLs enabled at all is noteworthy
        counts[severity] = counts.get(severity, 0) + 1
        if tier_order.get(severity, 0) < min_tier:
            continue
        ref = _ref_for(row)
        title = _title_for(row, severity)
        desc = _description_for(row)
        try:
            fid = sdk.findings.record(severity, title, desc, refs=ref)
            sdk.findings.evidence(fid, "persistence_entry",
                                    _evidence_blob(row))
        except Exception as exc:
            fid = f"(unfiled: {exc})"
        filed.append({"category": row.get("category"),
                       "target": row.get("target"),
                       "severity": severity,
                       "canonical": canonical,
                       "finding_id": fid})

    # No Windows is without services: reading none means the reads failed.
    blind = "services" in categories and not any(
        r["category"] == "services" for r in rows)
    found = counts["warning"] + counts["high"]
    return {
        "ok": not blind,
        "severity": "warning" if found or reg.unread or blind else "info",
        "status": "failed" if blind else "partial" if reg.unread else "scanned",
        "summary": (f"persistence_audit: {counts['warning']} warning, "
                    f"{counts['high']} high, {counts['canonical_suppressed']} "
                    "canonical suppressed"
                    + ("; no service could be read, so this says nothing "
                       "about them" if blind else "")
                    + (f"; {len(reg.unread)} registry reads failed"
                       if reg.unread else "")),
        "mode": "audit",
        "categories": list(categories),
        "counts": counts,
        "filed": filed,
        "unread": reg.unread[:50],
        "hint": "run with include_microsoft=true for a self-audit of canonical entries; "
                "raw rows are in each finding's evidence blob",
    }


def _ref_for(row: dict) -> str:
    cat = row.get("category", "misc")
    sub = row.get("subkey") or row.get("hive", "") + "\\" + row.get("value", "")
    return f"persist:{cat}:{sub}"


def _title_for(row: dict, severity: str) -> str:
    cat = row.get("category")
    tgt = row.get("target") or row.get("command", "")
    return f"{severity.upper()} persist/{cat}: {tgt}"


def _description_for(row: dict) -> str:
    cat = row.get("category")
    parts = [f"category={cat}"]
    for k in ("hive", "subkey", "value", "target", "target_image",
              "command", "start", "type", "displayname"):
        if row.get(k) is not None:
            parts.append(f"{k}={row.get(k)!r}")
    return "; ".join(parts)


def _evidence_blob(row: dict) -> str:
    import json
    return json.dumps(row, indent=2, default=str)
