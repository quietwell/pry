"""Crash capture for a process we perturb — ``dump_manage``'s
``arm_crash_dumps`` / ``disarm_crash_dumps`` / ``collect_crash``.

Three times in the reported session a target process died mid-experiment
with no dump, and the fault had to be inferred from log lines. The pieces
to prevent that were all present and unconnected:

* the usermode minidump parser already decoded the exception record;
* ``reg_manage`` could write the registry;
* ``file_manage`` could list, fetch and hash remote files.

What was missing was the arming, the cleanup, and the attribution. WER
LocalDumps is the right mechanism: it is per-image, it fires however the
process dies — including ``WerFault`` from a fault in injected code,
which is exactly how ``exec_manage call`` / ``memory_manage inject``
take a target down — it needs no debugger attached, and it perturbs
nothing while the process runs.

Two contracts worth stating plainly, because getting them wrong is what
makes a tool like this untrustworthy:

* **Arming records what was there before.** ``disarm`` restores the
  prior values, or deletes the key when it did not exist. Without that,
  "arm" is a one-way machine-wide change.
* **The setting applies to processes started AFTER the write.** An
  already-running target must be restarted for it to take effect. The
  arm response says so in a sentence — one that was worth an hour.
"""

from __future__ import annotations

import time
from typing import Any

from ._runtime.response import _j

_HIVE = "HKLM"
_LOCALDUMPS = (r"SOFTWARE\Microsoft\Windows\Windows Error Reporting"
               r"\LocalDumps")

#: REG_ types (winnt.h)
_REG_SZ = 1
_REG_EXPAND_SZ = 2
_REG_DWORD = 4

#: DumpType values. 1 = mini (stack only), 2 = full. Full is the default
#: here: a mini dump of a faulting shellcode thread often lacks the
#: private page the fault was in, which is the thing we came for.
DUMP_TYPE_MINI = 1
DUMP_TYPE_FULL = 2

DEFAULT_DUMP_DIR = r"C:\pry\crashdumps"
DEFAULT_DUMP_COUNT = 10


def _key_for(image: str) -> str:
    return f"{_LOCALDUMPS}\\{image}"


def _u32(v: int) -> bytes:
    return int(v).to_bytes(4, "little")


def _sz(v: str) -> bytes:
    return (str(v) + "\x00").encode("utf-16-le")


async def _image_for_pid(c, pid: int) -> str:
    """Image basename for *pid*, or ``""``."""
    try:
        rows = await c.process_list()
    except Exception:  # noqa: BLE001
        return ""
    if isinstance(rows, dict):
        rows = rows.get("processes") or rows.get("rows") or []
    for r in rows or []:
        if isinstance(r, dict) and int(r.get("pid") or 0) == pid:
            img = str(r.get("image") or r.get("name") or "")
            return img.rsplit("\\", 1)[-1]
    return ""


async def _read_prior(c, image: str) -> dict[str, Any]:
    """What the LocalDumps subkey holds now, so disarm can restore it."""
    prior: dict[str, Any] = {"existed": False}
    key = _key_for(image)
    for name, field in (("DumpFolder", "dump_folder"),
                        ("DumpCount", "dump_count"),
                        ("DumpType", "dump_type")):
        try:
            got = await c.reg_get(_HIVE, key, name)
        except Exception:  # noqa: BLE001 — absent key reads as absent
            continue
        if isinstance(got, dict) and got.get("ok"):
            prior["existed"] = True
            prior[field] = got.get("value", got.get("str", got.get("qword")))
    return prior


async def do_arm(ctx, c, *, pid: int = 0, image: str = "",
                 dump_dir: str = "", dump_type: int = 0,
                 dump_count: int = 0, name: str = "") -> str:
    """Arm WER LocalDumps for an image."""
    img = (image or "").strip() or (await _image_for_pid(c, pid) if pid
                                    else "")
    if not img:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "arm_crash_dumps: image= or a resolvable pid= "
                            "is required",
                   "hint": "image is the executable's basename, e.g. "
                           "'notepad.exe'"})
    folder = (dump_dir or "").strip() or DEFAULT_DUMP_DIR
    dt = int(dump_type) or DUMP_TYPE_FULL
    if dt not in (DUMP_TYPE_MINI, DUMP_TYPE_FULL):
        return _j({"ok": False, "kind": "bad_arg",
                   "error": f"arm_crash_dumps: dump_type must be 1 (mini) "
                            f"or 2 (full), got {dt}"})
    dc = int(dump_count) or DEFAULT_DUMP_COUNT
    key = _key_for(img)

    prior = await _read_prior(c, img)
    writes = [("DumpFolder", _REG_EXPAND_SZ, _sz(folder)),
              ("DumpCount", _REG_DWORD, _u32(dc)),
              ("DumpType", _REG_DWORD, _u32(dt))]
    done: list[str] = []
    for vname, vtype, data in writes:
        try:
            res = await c.reg_set(_HIVE, key, vname, vtype, data,
                                   create_subkey=True)
        except Exception as exc:  # noqa: BLE001
            return _j({"ok": False, "kind": "write_failed",
                       "error": f"arm_crash_dumps: {vname}: {exc}",
                       "written": done, "prior": prior,
                       "hint": "an HKLM write needs an elevated agent"})
        if isinstance(res, dict) and res.get("ok") is False:
            # The common case: HKLM needs elevation. Same hint as the
            # raised path — a refusal is not useful without it.
            return _j({"ok": False, "kind": "write_failed",
                       "error": (f"arm_crash_dumps: {vname}: "
                                 f"{res.get('error')}"),
                       "written": done, "prior": prior,
                       "hint": ("an HKLM write needs an elevated agent; "
                                "nothing was left half-armed — "
                                "'written' lists what did go through")})
        done.append(vname)

    # Remember the prior state for disarm / session teardown.
    try:
        view = ctx.session.resolve_view_name(name)
    except Exception:  # noqa: BLE001
        view = name or ""
    ctx._crash_arm[(view, img.lower())] = {
        "image": img, "prior": prior, "dump_dir": folder,
        "armed_at_ms": int(time.time() * 1000),
    }

    mkdir_note = ""
    try:
        await c.file_list_dir(folder)
    except Exception:  # noqa: BLE001 — absent dir is the normal case
        mkdir_note = (f"{folder} does not exist yet; WER creates it on the "
                      "first crash, but create it yourself if the first "
                      "dump goes missing")

    return _j({
        "ok": True, "armed": True, "image": img, "key": f"{_HIVE}\\{key}",
        "dump_dir": folder, "dump_type": dt,
        "dump_type_name": "full" if dt == DUMP_TYPE_FULL else "mini",
        "dump_count": dc, "prior": prior, "written": done,
        "note": ("LocalDumps is read when a process STARTS, so this "
                 "applies to processes launched from now on — restart the "
                 "target if it is already running, or the crash will "
                 "leave no dump"),
        "next": ("after the crash: dump_manage(action='collect_crash', "
                 f"image='{img}') for the exception record and faulting "
                 "module/RVA; dump_manage(action='disarm_crash_dumps', "
                 f"image='{img}') to restore the prior registry state"),
        **({"warnings": [mkdir_note]} if mkdir_note else {}),
    })


async def do_disarm(ctx, c, *, image: str = "", pid: int = 0,
                    name: str = "") -> str:
    """Restore whatever ``arm_crash_dumps`` found before it wrote."""
    img = (image or "").strip() or (await _image_for_pid(c, pid) if pid
                                    else "")
    if not img:
        return _j({"ok": False, "kind": "bad_arg",
                   "error": "disarm_crash_dumps: image= is required"})
    try:
        view = ctx.session.resolve_view_name(name)
    except Exception:  # noqa: BLE001
        view = name or ""
    rec = ctx._crash_arm.pop((view, img.lower()), None)
    key = _key_for(img)
    prior = (rec or {}).get("prior") or {}

    if not rec:
        # Nothing recorded: deleting a key this session did not create
        # would be destroying operator state, so refuse and say what to do.
        return _j({"ok": False, "kind": "not_found",
                   "error": (f"disarm_crash_dumps: this session has no "
                             f"armed record for {img!r}"),
                   "hint": ("only an arm from THIS session is restored, so "
                            "a key you set up yourself is never deleted "
                            "behind your back. Remove it by hand with "
                            f"reg_manage(action='delete', hive='{_HIVE}', "
                            f"subkey='{key}') if that is what you want")})

    if not prior.get("existed"):
        try:
            res = await c.reg_delete(_HIVE, key, recursive=True)
        except Exception as exc:  # noqa: BLE001
            return _j({"ok": False, "kind": "write_failed",
                       "error": f"disarm_crash_dumps: delete: {exc}"})
        ok = not (isinstance(res, dict) and res.get("ok") is False)
        return _j({"ok": ok, "image": img, "restored": "deleted",
                   "key": f"{_HIVE}\\{key}",
                   "note": "the subkey did not exist before arming, so it "
                           "was removed"})

    restored: list[str] = []
    for field, vname, vtype in (("dump_folder", "DumpFolder",
                                 _REG_EXPAND_SZ),
                                ("dump_count", "DumpCount", _REG_DWORD),
                                ("dump_type", "DumpType", _REG_DWORD)):
        if field not in prior:
            continue
        val = prior[field]
        data = (_u32(int(val)) if vtype == _REG_DWORD
                else _sz(str(val)))
        try:
            await c.reg_set(_HIVE, key, vname, vtype, data)
            restored.append(vname)
        except Exception as exc:  # noqa: BLE001
            return _j({"ok": False, "kind": "write_failed",
                       "error": f"disarm_crash_dumps: {vname}: {exc}",
                       "restored": restored})
    return _j({"ok": True, "image": img, "restored": restored,
               "prior": prior, "key": f"{_HIVE}\\{key}"})


async def do_collect(ctx, c, *, image: str = "", pid: int = 0,
                     dump_dir: str = "", since_ms: int = 0,
                     fetch: bool = True, resolve: bool = True,
                     injected_base: int = 0, injected_size: int = 0,
                     name: str = "") -> str:
    """Fetch and parse the newest crash dump for an image.

    Listing and fetching reuse ``dump_manage``'s existing
    ``_list_dumps`` / ``_download_atomic`` helpers (ranged signature
    probe, atomic landing under ``artifacts/dumps/``, path-safe local
    names) rather than a second implementation of the same thing.
    """
    from pathlib import Path as _P

    from .dump import _download_atomic, _list_dumps

    img = (image or "").strip() or (await _image_for_pid(c, pid) if pid
                                    else "")
    try:
        view = ctx.session.resolve_view_name(name)
    except Exception:  # noqa: BLE001
        view = name or ""
    rec = ctx._crash_arm.get((view, (img or "").lower())) or {}
    folder = (dump_dir or "").strip() or rec.get("dump_dir") \
        or DEFAULT_DUMP_DIR
    cutoff_ms = int(since_ms) or int(rec.get("armed_at_ms") or 0)
    cutoff_unix = cutoff_ms // 1000 if cutoff_ms else 0

    try:
        cands = await _list_dumps(c, folder)
    except Exception as exc:  # noqa: BLE001
        return _j({"ok": False, "kind": "not_found",
                   "error": f"collect_crash: cannot list {folder}: {exc}",
                   "hint": ("arm it first with "
                            "dump_manage(action='arm_crash_dumps', "
                            f"image={img or '<exe>'!r}) — and remember "
                            "LocalDumps only applies to processes started "
                            "AFTER that write")})
    seen = len(cands)
    stem = img.lower().rsplit(".", 1)[0] if img else ""
    matches = []
    for e in cands:
        nm = str(e.get("name") or "")
        if stem and stem not in nm.lower():
            continue
        mt = int(e.get("mtime_unix") or 0)
        if cutoff_unix and mt and mt < cutoff_unix:
            continue
        matches.append(e)
    if not matches:
        return _j({"ok": False, "kind": "not_found",
                   "error": (f"collect_crash: no .dmp for "
                             f"{img or '<any image>'} in {folder}"
                             + (" newer than the arm" if cutoff_unix
                                else "")),
                   "dumps_seen": seen,
                   "hint": ("the process may not have crashed, or it "
                            "started BEFORE arm_crash_dumps wrote the key "
                            "(LocalDumps is read at process start) — "
                            "restart the target and retry. "
                            "since_ms=1 ignores the arm timestamp")})

    top = matches[0]
    remote = folder.rstrip("\\/") + "\\" + str(top["name"])
    out: dict[str, Any] = {
        "ok": True,
        "image": img,
        "dump": {"remote_path": remote, "name": str(top["name"]),
                 "size": int(top.get("size") or 0),
                 "mtime_unix": int(top.get("mtime_unix") or 0)},
        "dumps_matched": len(matches),
        "dumps_seen": seen,
    }
    if not fetch:
        out["note"] = ("fetch=false: the dump was left on the target, so "
                       "no exception record was parsed")
        return _j(out)

    art = _P(ctx.cfg.artifacts_dir()) / "dumps"
    art.mkdir(parents=True, exist_ok=True)
    from .._artifacts import safe_basename
    local = art / safe_basename(str(top["name"]), default="crash.dmp")
    if not await _download_atomic(c, remote, local):
        return _j({"ok": False, "kind": "read_failed",
                   "error": f"collect_crash: could not download {remote}",
                   "dump": out["dump"]})
    out["dump"]["local_path"] = str(local)

    from ...minidump import parse_dump
    parsed = parse_dump(str(local))
    if not parsed.get("ok"):
        out["ok"] = False
        out["kind"] = parsed.get("kind", "bad_dump")
        out["error"] = parsed.get("error", "could not parse the dump")
        return _j(out)
    if parsed.get("format") != "mdmp":
        out["warnings"] = [
            f"this is a {parsed.get('format')} dump, not a usermode "
            "minidump — a kernel bugcheck dump belongs on "
            "dump_manage(action='parse')"]

    exc_rec = parsed.get("exception") or {}
    code = int(exc_rec.get("code")
               or (parsed.get("bugcheck") or {}).get("code") or 0)
    faulting = dict(parsed.get("faulting") or {})
    va = int(parsed.get("faulting_va") or 0)
    if (injected_base and injected_size and va
            and not faulting.get("in_module")
            and injected_base <= va < injected_base + injected_size):
        faulting.update({
            "in_injected_page": True,
            "injected_base": hex(injected_base),
            "offset_in_blob": va - injected_base,
            "note": ("the fault is inside the page this session "
                     "injected — offset_in_blob is the byte offset into "
                     "the blob"),
        })
    out.update({
        "exception": {
            "code": hex(code),
            "name": (parsed.get("bugcheck") or {}).get("name"),
            "address": hex(va) if va else None,
            "parameters": [hex(int(x)) for x in (parsed.get("params") or [])],
        },
        "faulting": faulting,
        "context": parsed.get("context"),
        "stack_qwords": parsed.get("stack_qwords"),
        "modules_total": parsed.get("modules_total", 0),
        "format": parsed.get("format"),
    })
    if resolve and parsed.get("modules"):
        out["modules"] = parsed["modules"][:64]
    return _j(out)


__all__ = ["do_arm", "do_collect", "do_disarm", "DEFAULT_DUMP_DIR",
           "DUMP_TYPE_FULL", "DUMP_TYPE_MINI"]
