"""driver_candidates — enumerate every driver candidate (loaded + SCM-
registered + raw on-disk .sys with no service at all) and filter by
imported kernel APIs associated with BYOVD-class primitives.

This is an import-table heuristic over UNKNOWN drivers, not a lookup
against a known-vulnerable-driver database — there is no such list
vendored here, on purpose. A hit means "this driver imports an API a
vulnerable driver would need", not "this driver is vulnerable"; treat
matches as a shortlist for `bin_manage(action='irp_surface'|
'ioctl_surface')`, never as a verdict on its own.

Three enumeration sources, unioned by basename:
  * loaded  — sdk.mods.list(kernel=True)
  * service — HKLM\\...\\Services (Type=kernel/fs driver), running or not
  * disk    — .sys files under System32\\drivers (+ extra_scan_dirs),
              whether or not any service points at them. A .sys dropped
              with no service entry is the classic BYOVD staging pattern
              and is kept, not dropped, just because it isn't "running".

Import extraction is PE-header-only (no disassembly, no xref/reachability
resolution — that heavier pass already exists as
`pry.analysis.driver.driver_surface`/`ioctl_surface` for the handful of
candidates this shortlists). For candidates with an on-disk copy the file
is downloaded and parsed directly. A loaded module with NO on-disk copy at
all is itself flagged (`loaded_no_disk_image`) and, up to
`max_dump_fallback` times, reconstructed from live kernel memory the same
way the `moddump` plugin does, so a stealthy/manually-mapped driver isn't
silently skipped just because disk-side parsing has nothing to read.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path, PureWindowsPath
from typing import Any

from pry.analysis import pe as _pe
from pry.analysis.driver import KERNEL_PRIMITIVES as _BASE_PRIMITIVES
from pry.sdk import Reader, parse_pe

_SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
# NOT r"...\\" — in a raw string that is TWO trailing backslashes, which
# would never match a normal single-backslash path. Non-raw string with
# escaped backslashes to get exactly one trailing backslash.
_CANONICAL_PREFIX = "c:\\windows\\system32\\drivers\\"
_DEFAULT_DIR = r"C:\Windows\System32\drivers"

# Mirrors plugin.yaml's suspect_classes default — inlined here too (same
# convention as every other plugin's params.get(key, <matching default>))
# so run() behaves correctly when called directly (tests, SDK use)
# without going through plugins.validate_params's yaml-default merge.
_DEFAULT_SUSPECT_CLASSES = ["physical-mem", "kernel-rw", "loader",
                            "callback", "io-port", "stealth-alloc"]

# Extra primitive class this plugin layers on top of analysis.driver's
# catalog. Kept local rather than added to KERNEL_PRIMITIVES itself, so
# bin_manage irp_surface/ioctl_surface's existing output shape (and its
# tests) are untouched — this plugin merges its own copy at call time.
_STEALTH_ALLOC = {
    "severity": 2,
    "apis": {"mmallocateindependentpages", "mmallocateindependentpagesex",
             "mmallocateindependentpagesexprivate", "mmfreeindependentpages",
             "mmsetpagepermissions"},
    "note": ("PFN-independent page allocation — bypasses the normal PFN "
             "database bookkeeping some scanners/forensics walk; a "
             "stealth-allocation primitive, distinct from classic "
             "physmem/kernel-rw"),
}


def _primitive_catalog(classes: list[str]) -> dict[str, dict]:
    """Merge analysis.driver's KERNEL_PRIMITIVES with the local addition,
    then keep only the requested class names. Empty list -> empty catalog
    (pure suspect_imports hunting)."""
    merged = dict(_BASE_PRIMITIVES)
    merged["stealth-alloc"] = _STEALTH_ALLOC
    if not classes:
        return {}
    wanted = {c.strip().lower() for c in classes if c.strip()}
    return {k: v for k, v in merged.items() if k.lower() in wanted}


# --- Enumeration -------------------------------------------------------------

def _resolve_image_path(raw: str) -> str:
    r"""Normalize a service ImagePath ('\SystemRoot\...', '\??\C:\...',
    'System32\drivers\foo.sys') to an absolute C:\ path, best-effort."""
    if not raw:
        return ""
    s = raw.strip().strip('"').strip("'")
    low = s.lower()
    if low.startswith(r"\??\\"):
        return s[4:]
    if low.startswith(r"\systemroot\\"):
        return r"C:\Windows" + s[len(r"\systemroot"):]
    if low.startswith("system32\\"):
        return r"C:\Windows\\" + s
    if low.startswith(r"\\?\\"):
        return s[4:]
    return s


def _is_canonical(path: str) -> bool:
    return bool(path) and path.lower().startswith(_CANONICAL_PREFIX)


def _basename(path: str) -> str:
    return PureWindowsPath(path).name.lower() if path else ""


async def _enumerate_services(client) -> list[dict]:
    try:
        enum = await client.reg_enum("HKLM", _SERVICES_KEY,
                                      want_subkeys=True, want_values=False)
    except Exception:
        return []
    out: list[dict] = []
    for name in enum.get("subkeys", []):
        key = f"{_SERVICES_KEY}\\{name}"
        row: dict[str, Any] = {"name": name}
        for value in ("ImagePath", "Start", "Type"):
            try:
                v = await client.reg_get("HKLM", key, value)
            except Exception:
                continue
            # The default (non-raw_hex) reg_get shape is shape-driven: one
            # canonical 'value' field holding the properly-typed data (int
            # for REG_DWORD, str for REG_SZ/EXPAND_SZ, ...). 'str'/'qword'/
            # 'hex' only appear with raw_hex=True — checking those alone
            # (as this plugin and driver_hygiene both originally did)
            # silently read "" for every value, which fails the Type
            # filter below for every service and enumerates nothing.
            row[value.lower()] = v.get("value") if "value" in v else (
                v.get("str") or v.get("qword") or v.get("hex") or "")
        svc_type = row.get("type", 0)
        if not isinstance(svc_type, int):
            try:
                svc_type = int(svc_type)
            except Exception:
                svc_type = 0
        if (svc_type & 0xFF) not in (0x001, 0x002):   # kernel/fs driver only
            continue
        row["resolved_path"] = _resolve_image_path(str(row.get("imagepath", "")))
        out.append(row)
    return out


async def _scan_disk(client, dirs: list[str], recursive: bool) -> list[dict]:
    out: list[dict] = []
    for i, d in enumerate(dirs):
        try:
            # The canonical dir (index 0) is always scanned flat; extras
            # honor recursive_extra_dirs.
            entries = await client.file_list_dir(
                d, recursive=(recursive and i > 0), max_entries=8192)
        except Exception:
            continue
        for e in entries:
            if e.get("dir"):
                continue
            raw_name = str(e.get("name", ""))
            if not raw_name.lower().endswith(".sys"):
                continue
            # The wire proto's DirEntry has only {name, dir, size,
            # mtime_unix} — no separate 'path' field — and the live agent
            # returns 'name' as the full resolved path, not a bare
            # filename (confirmed against a real target: treating it as a
            # bare filename silently doubled the directory prefix and
            # made every download fail). Detect either shape rather than
            # assume one.
            path = raw_name if ("\\" in raw_name or "/" in raw_name) \
                else f"{d}\\{raw_name}"
            out.append({"path": path, "basename": PureWindowsPath(path).name.lower(),
                        "size": e.get("size", 0)})
    return out


# --- Image acquisition -------------------------------------------------------

async def _download_bytes(client, remote_path: str, scratch_dir: Path) -> bytes | None:
    local = scratch_dir / f"{uuid.uuid4().hex}.sys"
    try:
        await client.file_download(remote_path, str(local))
        return local.read_bytes()
    except Exception:
        return None
    finally:
        try:
            local.unlink(missing_ok=True)
        except Exception:
            pass


def _u32(buf: bytes | bytearray, off: int) -> int:
    return int.from_bytes(buf[off:off + 4], "little")


async def _dump_from_memory(sdk, base: int) -> bytes | None:
    """Trimmed version of the moddump plugin's reconstruction: stream the
    live image via the sdk.pe parser, then remap sections into
    file-layout offsets so analysis.pe.parse can walk the import
    directory. Best-effort — returns None on any failure rather than
    raising, since this runs inside a filter loop over many modules."""
    try:
        async def kread(addr: int, n: int) -> bytes:
            return await sdk.mem.read(0, addr, n, space="kernel")

        info = await parse_pe(Reader(kread), base)
        image = bytearray()
        off = 0
        chunk = 1 << 18
        while off < info.size_of_image:
            n = min(chunk, info.size_of_image - off)
            part = await kread(base + off, n)
            if not part:
                break
            image += part
            off += len(part)
        if len(image) < info.size_of_image:
            image += b"\x00" * (info.size_of_image - len(image))

        opt = _u32(image, 0x3C) + 24
        size_of_headers = _u32(image, opt + 60)
        out_size = size_of_headers
        for s in info.sections:
            out_size = max(out_size, s["raw_ptr"] + s["raw_size"])
        fout = bytearray(out_size)
        fout[:size_of_headers] = image[:size_of_headers]
        for s in info.sections:
            raw = image[s["virtual_address"]:s["virtual_address"] + s["raw_size"]]
            if len(raw) < s["raw_size"]:
                raw += b"\x00" * (s["raw_size"] - len(raw))
            fout[s["raw_ptr"]:s["raw_ptr"] + s["raw_size"]] = raw
        return bytes(fout)
    except Exception:
        return None


# --- Matching -----------------------------------------------------------------

def _match_imports(img, catalog: dict[str, dict], extra: set[str]) -> list[dict]:
    import_names: set[str] = set()
    for d in img.imports:
        for e in d.get("entries", []):
            nm = e.get("name")
            if nm:
                import_names.add(nm.lower())
    hits: list[dict] = []
    for cls, meta in catalog.items():
        for api in meta["apis"] & import_names:
            hits.append({"api": api, "class": cls, "severity": meta["severity"],
                        "note": meta["note"], "source": "catalog"})
    for api in extra & import_names:
        hits.append({"api": api, "class": "custom", "severity": 3,
                    "note": "user-supplied suspect_imports entry",
                    "source": "custom"})
    hits.sort(key=lambda h: (-h["severity"], h["class"], h["api"]))
    return hits


# --- Entry ---------------------------------------------------------------------

async def run(sdk, params: dict) -> dict:
    extra_dirs = list(params.get("extra_scan_dirs") or [])
    recursive = bool(params.get("recursive_extra_dirs", False))
    suspect_imports = {s.strip().lower() for s in (params.get("suspect_imports") or [])
                       if s.strip()}
    suspect_classes_raw = params.get("suspect_classes")
    suspect_classes = (list(suspect_classes_raw) if suspect_classes_raw is not None
                       else list(_DEFAULT_SUSPECT_CLASSES))
    hits_only = bool(params.get("hits_only", False))
    min_severity = int(params.get("min_severity", 0))
    max_dump_fallback = max(0, int(params.get("max_dump_fallback", 10)))
    include_ms = bool(params.get("include_microsoft", False))

    catalog = _primitive_catalog(suspect_classes)

    client = sdk.mem.view("kernel").client
    scratch = Path(sdk.artifacts_dir) / "scratch" / "driver_candidates"
    scratch.mkdir(parents=True, exist_ok=True)

    services = await _enumerate_services(client)
    disk_files = await _scan_disk(client, [_DEFAULT_DIR] + extra_dirs, recursive)
    # The loaded-module list needs the pry driver (PsLoadedModuleList
    # walk); registry + disk enumeration do not. Degrade to an empty
    # loaded-set rather than aborting the whole scan when the driver
    # isn't loaded — the caller still gets service+disk coverage, with
    # modules_coverage making the gap explicit (empty != absent).
    modules: list[dict] = []
    modules_coverage = {"status": "complete"}
    try:
        modules = await sdk.mods.list(pid=0, kernel=True)
    except Exception as exc:
        modules_coverage = {"status": "unknown", "reason": str(exc)}

    svc_by_base: dict[str, list[dict]] = {}
    for s in services:
        b = _basename(s.get("resolved_path", ""))
        if b:
            svc_by_base.setdefault(b, []).append(s)
    mod_by_base: dict[str, list[dict]] = {}
    for m in modules:
        b = _basename(str(m.get("path") or m.get("name", "")))
        if b:
            mod_by_base.setdefault(b, []).append(m)
    disk_by_base: dict[str, list[dict]] = {}
    for f in disk_files:
        disk_by_base.setdefault(f["basename"], []).append(f)

    all_bases = set(svc_by_base) | set(mod_by_base) | set(disk_by_base)

    candidates: list[dict] = []
    dump_budget = max_dump_fallback
    for base in sorted(all_bases):
        svc_rows = svc_by_base.get(base, [])
        mod_rows = mod_by_base.get(base, [])
        disk_rows = disk_by_base.get(base, [])

        provenance: list[str] = []
        if mod_rows:
            provenance.append("loaded")
        if svc_rows:
            provenance.append("service")
        if disk_rows:
            provenance.append("disk")

        disk_path = (disk_rows[0]["path"] if disk_rows
                     else svc_rows[0].get("resolved_path", "") if svc_rows else "")
        canonical = _is_canonical(disk_path)

        flags: list[str] = []
        if "loaded" in provenance and "disk" not in provenance:
            flags.append("loaded_no_disk_image")
        if "disk" in provenance and "service" not in provenance:
            flags.append("unregistered_on_disk")
        if disk_path and not canonical:
            flags.append("uncanonical_path")

        data: bytes | None = None
        acquire = "none"
        if disk_rows:
            data = await _download_bytes(client, disk_rows[0]["path"], scratch)
            acquire = "disk" if data else "disk_failed"
        elif mod_rows and dump_budget > 0:
            try:
                base_va = int(mod_rows[0].get("base", 0) or 0)
            except Exception:
                base_va = 0
            if base_va:
                dump_budget -= 1
                data = await _dump_from_memory(sdk, base_va)
                acquire = "memory" if data else "memory_failed"

        matched: list[dict] = []
        parse_error = None
        if data:
            try:
                img = _pe.parse(data, layout="file")
                matched = _match_imports(img, catalog, suspect_imports)
            except Exception as exc:
                parse_error = str(exc)
        elif acquire in ("none", "disk_failed", "memory_failed"):
            parse_error = f"no_bytes_available ({acquire})"

        if min_severity:
            matched = [h for h in matched if h["severity"] >= min_severity]

        canonical_quiet = canonical and not include_ms and not flags and not matched
        if canonical_quiet:
            continue
        if hits_only and not matched and not flags:
            continue

        candidates.append({
            "name": base,
            "provenance": provenance,
            "disk_path": disk_path,
            "canonical": canonical,
            "flags": flags,
            "acquire": acquire,
            "parse_error": parse_error,
            "matched_imports": matched,
            "match_count": len(matched),
            "max_severity": max((h["severity"] for h in matched), default=0),
            "services": [s.get("name") for s in svc_rows],
        })

    def _rank(c: dict) -> tuple:
        flag_bonus = 1 if ("loaded_no_disk_image" in c["flags"]
                           or "unregistered_on_disk" in c["flags"]) else 0
        return (-c["max_severity"], -c["match_count"], -flag_bonus, c["name"])
    candidates.sort(key=_rank)

    filed: list[str] = []
    for c in candidates:
        if not (c["matched_imports"] or c["flags"]):
            continue
        try:
            sev = "high" if c["max_severity"] >= 3 else "warning"
            title = (f"driver_candidates: {c['name']} — "
                     f"{c['match_count']} suspect import(s), flags={c['flags']}")
            desc = json.dumps(c, indent=2, default=str)
            fid = sdk.findings.record(sev, title, desc,
                                       refs=f"driver_candidates:{c['name']}")
            c["finding_id"] = fid
        except Exception as exc:
            c["finding_id"] = f"(unfiled: {exc})"
        filed.append(c["name"])

    return {
        "ok": True,
        "severity": "warning" if filed else "info",
        "summary": (f"driver_candidates: {len(candidates)} shown "
                    f"({len(all_bases)} discovered total), "
                    f"{sum(1 for c in candidates if c['matched_imports'])} with import hits, "
                    f"{len(filed)} filed as findings"),
        "candidates": candidates,
        "totals": {
            "services": len(services), "loaded_modules": len(modules),
            "disk_sys_files": len(disk_files), "unique_names": len(all_bases),
        },
        "coverage": {"loaded_modules": modules_coverage},
        "catalog_used": {"classes": sorted(catalog.keys()),
                          "custom_imports": sorted(suspect_imports)},
        "hint": ("a match means this driver imports an API a vulnerable "
                 "driver would need, not that it IS vulnerable — escalate "
                 "with bin_manage(action='irp_surface'|'ioctl_surface', "
                 "path=<disk_path, or a file_manage dump_module output for "
                 "the memory-only cases>) for the reachability-confirmed "
                 "static surface before trusting a hit"),
    }
