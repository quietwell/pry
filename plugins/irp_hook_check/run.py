"""irp_hook_check — live DRIVER_OBJECT dispatch table vs static expectation.

Reads the live ``_DRIVER_OBJECT`` at ``driver_object`` (kernel VA) and
extracts ``MajorFunction[28]`` (+0x70) plus ``FastIoDispatch`` (+0x50).
When ``module_path`` resolves to a parseable PE, the static ``irp_surface``
pass recovers the driver's *expected* dispatch entries; each live slot is
then classified:

  matched          — live pointer == DriverStart + static RVA
  patched_inside   — differs from static but still inside the module
                     image (runtime rebind or in-module trampoline)
  redirected_out   — points outside [DriverStart, DriverStart+DriverSize)
                     entirely — the classic IRP hook. ``live_module`` names
                     where it leads
  framework        — points into a module the driver's file imports
                     (Wdf01000.sys, storport.sys, CLASSPNP.SYS, …), which
                     supplies the handlers of drivers built on it. Needs
                     ``module_path``
  kernel_default   — the driver never set the slot: it holds the kernel's own
                     "invalid device request" routine
  unresolved_live  — live read failed / slot null where static expected
                     a handler
  unresolved_static— slot live but no static evidence; absence of static
                     proof is NOT proof of a hook (knife convention)

Without ``module_path`` the plugin still flags ``redirected_out`` rows —
a dispatch pointer outside its own module needs no baseline to be wrong.
"""

from __future__ import annotations

from pathlib import Path

from pry.sdk import Reader, PryError

# _DRIVER_OBJECT x64 offsets (see analysis/driver.py for the same table).
_DO = {
    "DeviceObject": 0x08, "DriverStart": 0x18, "DriverSize": 0x20,
    "DriverExtension": 0x30, "DriverName": 0x38, "FastIoDispatch": 0x50,
    "DriverInit": 0x58, "DriverStartIo": 0x60, "DriverUnload": 0x68,
    "MajorFunction": 0x70,
}
_MAJOR_COUNT = 28
_FASTIO_COUNT = 28  # slot 0 is SizeOfFastIoDispatch

# nt!IopInvalidDeviceRequest: "mov dword [rdx+30h], STATUS_INVALID_DEVICE_REQUEST"
# (Irp->IoStatus.Status) and "mov eax, STATUS_INVALID_DEVICE_REQUEST".
_DEFAULT_CODE = (bytes.fromhex("c74230100000c0"), bytes.fromhex("b8100000c0"))

IRP_NAMES = [
    "IRP_MJ_CREATE", "IRP_MJ_CREATE_NAMED_PIPE", "IRP_MJ_CLOSE",
    "IRP_MJ_READ", "IRP_MJ_WRITE", "IRP_MJ_QUERY_INFORMATION",
    "IRP_MJ_SET_INFORMATION", "IRP_MJ_QUERY_EA", "IRP_MJ_SET_EA",
    "IRP_MJ_FLUSH_BUFFERS", "IRP_MJ_QUERY_VOLUME_INFORMATION",
    "IRP_MJ_SET_VOLUME_INFORMATION", "IRP_MJ_DIRECTORY_CONTROL",
    "IRP_MJ_FILE_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CONTROL",
    "IRP_MJ_INTERNAL_DEVICE_CONTROL", "IRP_MJ_SHUTDOWN",
    "IRP_MJ_LOCK_CONTROL", "IRP_MJ_CLEANUP", "IRP_MJ_CREATE_MAILSLOT",
    "IRP_MJ_QUERY_SECURITY", "IRP_MJ_SET_SECURITY", "IRP_MJ_POWER",
    "IRP_MJ_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CHANGE",
    "IRP_MJ_QUERY_QUOTA", "IRP_MJ_SET_QUOTA", "IRP_MJ_PNP",
]

FASTIO_SLOTS = [
    "FastIoCheckIfPossible", "FastIoRead", "FastIoWrite",
    "FastIoQueryBasicInfo", "FastIoQueryStandardInfo", "FastIoLock",
    "FastIoUnlockSingle", "FastIoUnlockAll", "FastIoUnlockAllByKey",
    "FastIoDeviceControl", "AcquireFileForNtCreateSection",
    "ReleaseFileForNtCreateSection", "FastIoDetachDevice",
    "FastIoQueryNetworkOpenInfo", "AcquireForModWrite", "MdlRead",
    "MdlReadComplete", "PrepareMdlWrite", "MdlWriteComplete",
    "FastIoReadCompressed", "FastIoWriteCompressed",
    "MdlReadCompleteCompressed", "MdlWriteCompleteCompressed",
    "FastIoQueryOpen", "ReleaseForModWrite", "AcquireForCcFlush",
    "ReleaseForCcFlush",
]


def _kr(sdk, view: str) -> Reader:
    return Reader(lambda addr, n: sdk.mem.read(
        0, addr, n, space="kernel", view=view or "kernel"))


async def _live_surface(r: Reader, obj: int) -> dict:
    """Read the live _DRIVER_OBJECT fields we diff on."""
    out: dict = {"driver_object": obj}
    out["driver_start"] = await r.u64(obj + _DO["DriverStart"])
    out["driver_size"] = await r.u32(obj + _DO["DriverSize"])
    name_ptr = await r.u64(obj + _DO["DriverName"] + 0x8)
    name_len = await r.u16(obj + _DO["DriverName"])
    out["driver_name"] = (await r.wstr(name_ptr, name_len // 2)
                          if name_ptr and name_len else "")
    out["fastio_va"] = await r.u64(obj + _DO["FastIoDispatch"])
    major = []
    for i in range(_MAJOR_COUNT):
        major.append(await r.u64(obj + _DO["MajorFunction"] + i * 8))
    out["major"] = major
    fastio = []
    if out["fastio_va"]:
        for i in range(1, _FASTIO_COUNT):
            try:
                fastio.append(await r.u64(out["fastio_va"] + i * 8))
            except PryError:
                fastio.append(0)
    out["fastio"] = fastio
    return out


def _static_surface(module_path: str) -> dict | None:
    """Expected dispatch entries from the on-disk image. Returns None when
    the file can't be parsed/analyzed — callers then fall back to the
    outside-module check only."""
    try:
        from pry.analysis import driver as _drv
        from pry.analysis import engine as _eng
        from pry.analysis import pe as _pe
    except ImportError:
        return None
    p = Path(module_path)
    if not p.is_file():
        return None
    data = p.read_bytes()
    img = None
    for lay in ("file", "image"):
        try:
            img = _pe.parse(data, layout=lay)
            break
        except Exception:
            continue
    if img is None:
        return None
    try:
        an = _eng.analyze_image(_eng.ImageView(img))
    except Exception:
        return None
    surf = _drv.driver_surface(_eng.ImageView(img), an)
    # slot -> rvas: which handler DriverEntry stores can depend on its branches
    expected: dict[int, list[int]] = {}
    for d in surf.get("irp_dispatch", []):
        if d["confidence"] == "proven":
            expected.setdefault(d["slot"], []).append(
                d["handler_va"] - img.image_base)
    fastio: dict[int, list[int]] = {}
    for row in surf.get("fastio", []):
        if row.get("va"):
            fastio[row["index"]] = [row["va"] - img.image_base]
    return {"expected_major_rva": expected, "expected_fastio_rva": fastio,
            "imports": {str(i["dll"]).lower() for i in img.imports}}


def _classify(live: int, expected_rva: list[int] | None, base: int,
              size: int) -> str:
    """One slot's verdict."""
    inside = base <= live < base + size if size else False
    if expected_rva is None:
        return ("redirected_out" if live and not inside
                else "unresolved_static")
    if live - base in expected_rva:
        return "matched"
    if not live:
        return "unresolved_live"
    return "patched_inside" if inside else "redirected_out"


def _is_framework(module: str, static: dict | None) -> bool:
    """Whether the driver is built on *module*: imports it, or for KMDF its
    loader. Every driver imports the kernel, so that says nothing."""
    imports = static["imports"] if static else ()
    name = module.lower()
    return name != "ntoskrnl.exe" and (
        name in imports or (name == "wdf01000.sys" and "wdfldr.sys" in imports))


async def _outside(sdk, r: Reader, view: str, pointers: set[int]
                   ) -> dict[int, tuple[str, bool]]:
    """For each pointer that leaves the driver: the module it leads to ("" for
    none) and whether it is the kernel's default for a slot never set."""
    mods = [(int(m["base"]), int(m["size"]), str(m["name"]))
            for m in await sdk.mods.list(pid=0, kernel=True, view=view)]
    out = {}
    for va in pointers:
        module = next((n for b, size, n in mods if b <= va < b + size), "")
        default = False
        if module.lower() == "ntoskrnl.exe":
            code = (await r.read(va, 48)).split(b"\xCC\xCC")[0]
            default = all(part in code for part in _DEFAULT_CODE)
        out[va] = (module, default)
    return out


async def run(sdk, params: dict) -> dict:
    obj_raw = params.get("driver_object")
    try:
        obj = int(obj_raw) if isinstance(obj_raw, int) else \
            int(str(obj_raw), 0)
    except (TypeError, ValueError):
        return {"ok": False, "kind": "bad_arg",
                "error": f"driver_object {obj_raw!r} is not a VA"}
    view = str(params.get("view") or "kernel")
    module_path = str(params.get("module_path") or "")

    r = _kr(sdk, view)
    try:
        live = await _live_surface(r, obj)
    except PryError as exc:
        return {"ok": False, "kind": "read_failed",
                "error": f"kernel read of _DRIVER_OBJECT failed: {exc}"}

    base, size = live["driver_start"], live["driver_size"]
    static = _static_surface(module_path) if module_path else None

    try:
        outside = await _outside(sdk, r, view, {
            va for va in live["major"] + live["fastio"]
            if va and not base <= va < base + size})
    except PryError as exc:
        return {"ok": False, "kind": "read_failed",
                "error": f"kernel module list or code read failed: {exc}"}

    slots = []
    findings = 0
    for i, va in enumerate(live["major"]):
        name = IRP_NAMES[i] if i < len(IRP_NAMES) else f"IRP_MJ_{i}"
        exp = static["expected_major_rva"].get(i) if static else None
        verdict = _classify(va, exp, base, size)
        module, default = outside.get(va, ("", False))
        if exp is None and default:
            verdict = "kernel_default"
        elif exp is None and _is_framework(module, static):
            verdict = "framework"
        if verdict in ("redirected_out", "patched_inside"):
            findings += 1
        slots.append({"slot": i, "name": name, "live": va,
                      "expected_rva": exp, "verdict": verdict,
                      **({"live_module": module}
                         if verdict in ("redirected_out", "framework")
                         else {})})
    fastio_rows = []
    if live["fastio_va"]:
        for i, va in enumerate(live["fastio"], start=1):
            name = (FASTIO_SLOTS[i - 1] if i - 1 < len(FASTIO_SLOTS)
                    else f"fastio_{i}")
            exp = (static["expected_fastio_rva"].get(i)
                   if static else None)
            verdict = _classify(va, exp, base, size)
            if verdict in ("redirected_out", "patched_inside"):
                findings += 1
            fastio_rows.append({"slot": name, "index": i, "live": va,
                                "expected_rva": exp, "verdict": verdict,
                                **({"live_module": outside[va][0]}
                                   if verdict == "redirected_out" else {})})

    verdict_counts: dict[str, int] = {}
    for row in slots + fastio_rows:
        verdict_counts[row["verdict"]] = verdict_counts.get(
            row["verdict"], 0) + 1

    return {
        "ok": True,
        "severity": "high" if findings else "info",
        "summary": (f"{live['driver_name'] or hex(obj)}: {findings} "
                    f"dispatch entries redirected/patched "
                    f"({verdict_counts.get('matched', 0)} matched)"),
        "driver_name": live["driver_name"],
        "driver_object": obj,
        "driver_start": base,
        "driver_size": size,
        "static_baseline": bool(static),
        "major_function": slots,
        "fastio": fastio_rows,
        "verdict_counts": verdict_counts,
        "note": ("'unresolved_static' = live pointer present but no "
                 "static evidence — not proof of a hook. "
                 "'redirected_out' needs no baseline: the pointer left "
                 "its own module for live_module ('' = no loaded module). "
                 "Without module_path that includes drivers built on a "
                 "framework (Wdf01000.sys, storport.sys, ...). "
                 "'kernel_default' = the driver never set the slot."),
    }
