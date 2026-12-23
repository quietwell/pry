"""Dump tool registration for the pry MCP server.

``dump_manage`` wraps the pure-Python parser in ``pry.minidump``:
``parse`` answers {bugcheck, params[4], faulting_module, context,
stack_qwords} for a local/artifact/remote dump, ``latest`` pulls the
newest ``C:\\Windows\\Minidump\\*.dmp`` off the target and parses it in
one call. The module-level ``_latest_minidump`` / ``_parse_artifact``
helpers are shared with ``crash_state`` (target.py) and the boot
monitor so every path converges on the same pull+parse pipeline.

Registration mirrors files.py: ``*_ACTIONS`` list + ``_*_ACTION_HELP``
map + ``Annotated[..., json_schema_extra={"enum": ...}]`` wire enum +
``_guard`` funnel.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from collections import Counter

from ...minidump import (
    dump_epoch_ms as _dump_epoch_ms,
)
from ...minidump import (
    parse_dump as _parse_dump,
)
from ...minidump import (
    read_triage_stack as _read_triage_stack,
)
from ...minidump import (
    resolve_va as _resolve_va,
)
from ...minidump import (
    sig_check as _sig_check,
)
from .._artifacts import listing_leaf, safe_basename
from .._coverage import coverage as _coverage

# Part 3 evidence envelope (detail=/retention); aliased to keep the
# closure namespace untouched.
from ..evidence.store import split_detail as _ev_split_detail
from ..evidence.store import with_evidence as _ev_with
from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context

DEFAULT_DUMP_DIR = r"C:\Windows\Minidump"
_PROBE_BYTES = 4096
_MAX_LATEST_CANDIDATES = 3
_MAX_LIVE_SYMBOLIZED_FRAMES = 64

DUMP_ACTIONS = ["parse", "latest", "stack", "process_snapshot",
                # live kernel dump via
                # NtSystemDebugControl(SysDbgGetLiveKernelDump). Umagent-
                # only (agent view surfaces kind='not_supported' with
                # hint='use name=user'). Gated by
                # security.allow_live_kernel_dump.
                "create_kernel_dump",
                # crash capture for a process we perturb: arm WER
                # LocalDumps, then collect the exception record and the
                # faulting module/RVA after it dies. Orchestrator-side
                # compositions over reg/file verbs — no new agent RPC.
                "arm_crash_dumps", "disarm_crash_dumps", "collect_crash",
                "actions"]


def _dump_cov(partial: bool, limit: str = "driver_list_truncated") -> dict:
    """dump-threads coverage: complete when every thread/frame the dump
    carries was walked; partial + a machine-readable reason otherwise."""
    return _coverage("dump-threads",
                     "partial" if partial else "complete",
                     *([limit] if partial else []))

_DUMP_ACTION_HELP = {
    "actions": {"one_liner": "this list — per-verb help",
                "key_args": "none",
                "example": "dump_manage(action='actions')"},
    "parse": {"one_liner": "parse a crash dump — bugcheck code+name, "
                           "params, context, stack qwords, watchdog "
                           "self-identification",
              "key_args": "path | sha256 | remote_path, name, resolve, "
                          "assume_fresh",
              "example": "dump_manage(action='parse', "
                         "remote_path='C:\\\\Windows\\\\Minidump\\\\"
                         "Mini100526-01.dmp')"},
    "latest": {"one_liner": "pull the newest .dmp from the target's "
                            "minidump dir and parse it",
               "key_args": "dir, name, resolve, assume_fresh",
               "example": "dump_manage(action='latest')"},
    "stack": {"one_liner": "walk a dump's saved stack — triage dumps "
                           "resolve offline via the embedded driver "
                           "list + KernBase (works on stale-boot "
                           "dumps); live map symbolizes when connected; "
                           "drivers=true adds the dump's driver list",
              "key_args": "path | sha256 | remote_path, count, drivers, "
                          "name, resolve, assume_fresh",
              "example": "dump_manage(action='stack', "
                         "remote_path='C:\\\\Windows\\\\Minidump\\\\"
                         "Mini100526-01.dmp')"},
    "arm_crash_dumps": {"one_liner": "arm WER LocalDumps for an image so "
                                     "a crash leaves a dump behind — "
                                     "including a WerFault kill from a "
                                     "fault in injected code. Records the "
                                     "prior registry state for disarm. "
                                     "NOTE: LocalDumps is read when a "
                                     "process STARTS, so restart the "
                                     "target if it is already running",
                        "key_args": "image | pid, dir (dump folder), "
                                    "dump_type (1 mini | 2 full, default "
                                    "full), dump_count, name",
                        "example": "dump_manage(action='arm_crash_dumps', "
                                   "image='target.exe')"},
    "disarm_crash_dumps": {"one_liner": "restore the LocalDumps state "
                                        "arm_crash_dumps saved (or delete "
                                        "the subkey when it did not exist "
                                        "before). Only an arm from THIS "
                                        "session is restored, so a key you "
                                        "set up yourself is never deleted "
                                        "behind your back",
                           "key_args": "image | pid, name",
                           "example": "dump_manage(action="
                                      "'disarm_crash_dumps', "
                                      "image='target.exe')"},
    "collect_crash": {"one_liner": "fetch + parse the newest crash dump "
                                   "for an image: exception record, "
                                   "faulting module and RVA, context and "
                                   "stack. A fault in private memory "
                                   "(injected code) is reported as "
                                   "in_module=false with the private "
                                   "base, not as a failed lookup",
                      "key_args": "image | pid, dir (dump folder), "
                                  "since_ms, fetch, resolve, "
                                  "injected_base, injected_size, name",
                      "example": "dump_manage(action='collect_crash', "
                                 "image='target.exe')"},
    "process_snapshot": {"one_liner": "SI #14 — capture a live process "
                                       "minidump via PssCaptureSnapshot "
                                       "+ MiniDumpWriteDump with a "
                                       "stepped access-mask ladder "
                                       "(non-PP targets only; PP wait "
                                       "for feature #23, Wave 3)",
                          "key_args": "pid, dump_flags, output_path, "
                                      "use_snapshot, name",
                          "example": "dump_manage(action="
                                      "'process_snapshot', pid=1234, "
                                      "dump_flags=['WithFullMemory',"
                                      "'WithThreadInfo'])"},
    # live kernel dump.
    "create_kernel_dump": {"one_liner": "NtSystemDebugControl("
                                        "SysDbgGetLiveKernelDump) — "
                                        "live kernel dump written to "
                                        "the TARGET's disk; orchestrator "
                                        "sees {path,size,sha256} only. "
                                        "Umagent-only (agent view "
                                        "degrades to kind='not_supported'"
                                        ", hint='use name=user'). "
                                        "Default-off; set "
                                        "security.allow_live_kernel_dump"
                                        "=true to enable.",
                           "key_args": "output_path, dump_flags, "
                                       "compression, allow_cancel, name",
                           "example": "dump_manage(action="
                                      "'create_kernel_dump', "
                                      "output_path='C:\\\\dumps\\\\live"
                                      ".dmp', dump_flags=['stack_only',"
                                      "'compression'], name='user')"},
}


# SI #14 helpers (flag resolver, dispatch envelope) live in
# dump_snapshot.py so this module stays under the 700-line cap. Re-export
# the names tests use so the public import path from this module keeps
# working.
from .dump_snapshot import (  # noqa: F401 — public re-exports
    _DEFAULT_MINIDUMP_FLAGS,
    _LIVE_KERNEL_FLAG_MAP,
    _MINIDUMP_FLAG_MAP,
    _mem_live_kernel_dump,
    _mem_process_snapshot,
    _resolve_live_kernel_flags,
    _resolve_minidump_flags,
)


def _int_or_0(v) -> int:
    """Accept an int or a ``'0x...'``/decimal string, like every other
    address kwarg in the kit. Junk reads as 0 rather than raising."""
    if isinstance(v, int):
        return v
    s = str(v or "").strip()
    if not s:
        return 0
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    except ValueError:
        return 0


async def _list_dumps(c, dump_dir: str = DEFAULT_DUMP_DIR) -> list[dict]:
    """``.dmp`` rows in the remote minidump dir (newest mtime first)."""
    entries = await c.file_list_dir(dump_dir, recursive=False)
    cands: list[dict] = []
    for e in entries or []:
        if e.get("dir"):
            continue
        # the agent names each entry by its full path: keep the leaf as the name, the path apart
        leaf = listing_leaf(e.get("name"))
        if leaf.lower().endswith(".dmp"):
            cands.append({**e, "name": leaf, "path": str(e.get("name") or "")})
    cands.sort(key=lambda e: int(e.get("mtime_unix") or 0), reverse=True)
    return cands


async def _latest_minidump(ctx, c, dump_dir: str = DEFAULT_DUMP_DIR) -> dict | None:
    """Pull the newest parseable ``.dmp`` from ``dump_dir`` into
    ``artifacts/dumps/`` and describe it.

    Returns ``{remote_path, local_path, name, mtime_unix, size, dir,
    entries}`` or None when the dir holds no dumps / none pass the
    signature probe. The probe is a ranged 4 KiB download (per the WP1
    contract) so a bad candidate costs almost nothing before the full
    pull. ``entries`` carries the raw candidate list so the boot
    monitor's dir-watch can re-seed its seen-set without a second
    ListDir.
    """
    cands = await _list_dumps(c, dump_dir)
    if not cands:
        return None
    art = Path(ctx.cfg.artifacts_dir()) / "dumps"
    art.mkdir(parents=True, exist_ok=True)
    # Per-call probe name: two concurrent `latest` calls (chat + boot
    # monitor) used to share `.latest_probe.dmp` and read each other's
    # half-written probe.
    probe = art / f".latest_probe.{uuid.uuid4().hex[:12]}.tmp"
    try:
        for e in cands[:_MAX_LATEST_CANDIDATES]:
            remote_name = str(e["name"])
            remote = dump_dir.rstrip("\\/") + "\\" + remote_name
            try:
                await c.file_download(remote, str(probe), offset=0,
                                      length=_PROBE_BYTES)
                head = probe.read_bytes()[:8]
            except Exception:
                continue
            if not _sig_check(head):
                continue
            # The name comes from the TARGET's directory listing — reduce
            # it to one safe local component before it touches a path.
            local = art / safe_basename(remote_name, default="latest.dmp")
            if not await _download_atomic(c, remote, local):
                continue
            return {"remote_path": remote, "local_path": str(local),
                    "name": e["name"],
                    "mtime_unix": int(e.get("mtime_unix") or 0),
                    "size": int(e.get("size") or 0),
                    "dir": dump_dir, "entries": cands}
        return None
    finally:
        try:
            probe.unlink()
        except OSError:
            pass


async def _download_atomic(c, remote: str, local: Path) -> bool:
    """Download to a unique temp name next to ``local`` and rename it into
    place — a concurrent reader never sees a half-written dump, and two
    pulls of the same dump never interleave writes."""
    tmp = local.with_name(f".{local.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        await c.file_download(remote, str(tmp))
        if tmp.exists():
            os.replace(tmp, local)
        return True
    except Exception:
        return False
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


async def _boot_epoch_ms(c) -> int:
    """Live boot_epoch_ms for the freshness check; 0 when unknown."""
    if c is None:
        return 0
    try:
        st = await c.status()
    except Exception:
        return 0
    return int(st.get("boot_epoch_ms") or 0)


def _boot_freshness(res: dict, boot_epoch_ms: int,
                    assume_fresh: bool) -> tuple[bool, str]:
    """Is the dump's crash time inside the current boot lifetime?

    KASLR re-randomizes every boot, so module bases in the live map only
    line up with dump VAs when the dump was captured during THIS boot
    (manual/livedump) — a post-reboot crash dump is honestly stale.
    """
    if assume_fresh:
        return True, "assumed_fresh"
    if not boot_epoch_ms:
        return True, "unknown_boot"
    dump_ms = _dump_epoch_ms(res)
    if not dump_ms:
        return True, "unknown_dump_time"
    if dump_ms >= boot_epoch_ms:
        return True, "same_boot"
    return False, "stale_boot"


async def _parse_artifact(ctx, c, local_path: str, *, resolve: bool = True,
                          assume_fresh: bool = False,
                          boot_epoch_ms: int = 0) -> dict:
    """Parse ``local_path`` and, when the dump is same-boot-fresh,
    resolve params/faulting/stack pointers against the live module map.
    """
    # Pure-Python parse of a possibly multi-GB dump: keep it off the loop.
    res = await asyncio.to_thread(_parse_dump, local_path)
    if not res.get("ok"):
        return res
    if not resolve:
        res["resolution"] = "disabled"
        res["faulting_module"] = None
        return res
    if c is None:
        res["resolution"] = "no_target"
        res["faulting_module"] = None
        return res
    fresh, why = _boot_freshness(res, int(boot_epoch_ms or 0),
                                 bool(assume_fresh))
    res["resolution"] = why
    if not fresh:
        res["faulting_module"] = None
        return res
    resolved = []
    for p in res.get("params") or []:
        resolved.append(
            await _resolve_va(ctx, c, int(p)) if p else None)
    res["params_resolved"] = resolved
    fault_va = res.get("faulting_va") or (res.get("context") or {}).get("rip")
    fr = await _resolve_va(ctx, c, int(fault_va)) if fault_va else None
    if fr is not None:
        res["faulting"] = fr
        res["faulting_module"] = fr.get("module")
    else:
        res["faulting_module"] = None
    for q in res.get("stack_qwords") or []:
        r = await _resolve_va(ctx, c, int(q.get("value") or 0))
        if r is not None:
            q["text"] = r["text"]
    return res


def _hx(v):
    """An address or register as hex; anything else unchanged."""
    return f"0x{v:x}" if isinstance(v, int) else v


def _hex_values(res: dict) -> dict:
    """Puts addresses and registers in hex, under their own keys."""
    if isinstance(res.get("params"), list):
        res["params"] = [_hx(p) for p in res["params"]]
    for k in ("faulting_va", "faulting_pc", "dtb", "kd_data_block",
              "kernbase"):
        if k in res:
            res[k] = _hx(res[k])
    if isinstance(res.get("context"), dict):
        res["context"] = {k: _hx(v) for k, v in res["context"].items()}
    for q in (res.get("stack_qwords") or []) + (res.get("frames") or []):
        q["va"], q["value"] = _hx(q.get("va")), _hx(q.get("value"))
    return res


def _slim_row(q: dict) -> tuple[dict, str]:
    """One stack row as answered, and what attributed it."""
    row = {"va": q["va"], "value": q["value"]}
    text = q.get("text")
    source = str(q.get("attribution") or "")
    live = q.get("live_module")
    if live:
        live_text = f"{live}+0x{q['live_offset']:x}"
        module = str(q.get("module") or "")
        if not module:
            text, source = live_text, "live_map"
        elif (q.get("offset") == q["live_offset"]
              and module.lower() in ("nt", live.lower())):
            text = live_text
        else:
            row["live"] = live_text
    if text and text != f"0x{int(q['value'], 16):016x}":
        row["text"] = text
    if q.get("symbol"):
        row["symbol"] = f"{q['symbol']}+0x{q.get('symbol_disp') or 0:x}"
    return row, source


def _slim_answer(out: str, drivers: bool) -> str:
    """Drops what a parse / latest / stack answer says twice or was not
    asked for. The evidence record is written before this, complete."""
    res = json.loads(out)
    for k in ("frames", "stack_qwords"):
        if k not in res:
            continue
        rows = [_slim_row(q) for q in res[k]]
        res[k] = [row for row, _source in rows]
        sources = Counter(source for _row, source in rows if source)
        if sources:
            res["attribution"] = dict(sources)
    res.pop("lines", None)    # text / symbol per row say the same
    if not drivers and res.pop("drivers", None):
        res["drivers_hint"] = "drivers=true lists them"
    return _j(res)


async def _symbolize_frames_live(ctx, c, res: dict, assume_fresh: bool
                                 ) -> None:
    """Best-effort live-map symbolization for stack frames — mutates
    ``res`` in place. Only when a target is connected AND the dump is
    same-boot fresh (KASLR): the offline driver-list attribution from
    ``read_triage_stack`` stays the base layer otherwise."""
    frames = res.get("frames") or []
    if not frames:
        return
    boot_epoch_ms = await _boot_epoch_ms(c)
    fresh, why = _boot_freshness(res, boot_epoch_ms, assume_fresh)
    res["resolution"] = why
    if not fresh:
        return
    try:
        mods = await c.mem_modules(0, True)
    except Exception:
        return
    if not mods:
        return
    parsed = [(-1, int(m.get("base") or 0), int(m.get("size") or 0),
               str(m.get("name") or "?"))
              for m in mods]
    sym_texts: dict[int, str] = {}
    sym_budget = _MAX_LIVE_SYMBOLIZED_FRAMES
    for q in frames:
        val = int(q.get("value") or 0)
        hit = None
        for i, (_idx, base, size, mname) in enumerate(parsed):
            if base and size and base <= val < base + size:
                hit = (i, base, size, mname)
                break
        if hit is None:
            continue
        _i, base, _size, mname = hit
        off = val - base
        q["live_module"] = mname
        q["live_offset"] = off
        if sym_budget > 0:
            sym_budget -= 1
            try:
                from ... import symbols as _sym
                from .symbols import _resolve_image
                img, _img_name = _resolve_image(ctx, mname, "")
                if img:
                    cfg = ctx.cfg
                    pdb_cache = (str(cfg.pdb_cache_dir())
                                 if hasattr(cfg, "pdb_cache_dir")
                                 else str(getattr(
                                     getattr(cfg, "artifacts", None),
                                     "pdb_cache", "") or ""))
                    symcfg = getattr(cfg, "symbols", None)
                    h = await asyncio.to_thread(
                        _sym.lookup_rva, img, off, pdb_cache,
                        getattr(symcfg, "allow_download", True),
                        getattr(symcfg, "servers", None) or None)
                    if isinstance(h, dict) and h.get("found"):
                        disp = int(h.get("displacement") or 0)
                        q["symbol"] = h["name"]
                        q["symbol_disp"] = disp
                        sym_texts[int(q.get("va") or 0)] = \
                            f"{mname}!{h['name']}+0x{disp:x}"
            except Exception:
                pass
    if sym_texts:
        res["lines"] = [
            sym_texts.get(int(q.get("va") or 0))
            or str(q.get("text") or f"0x{int(q.get('value') or 0):x}")
            for q in frames
        ]
        res["resolution"] = (res.get("resolution") or "") + \
            "+live_symbols"


async def _resolve_source(ctx, c, path: str, sha256: str,
                          remote_path: str) -> tuple[str | None, dict | None]:
    """``parse`` source selector -> ``(local_path, source_dict)`` or
    ``(None, error_dict)``."""
    if path:
        p = Path(path).expanduser()
        if not p.is_file():
            # Canonical store resolution: 'dumps/x.sys',
            # 'artifacts/dumps/x.sys', absolute-under-root all land on
            # the same file.
            from .._artifacts import resolve_artifact_path as _rap
            rp = _rap(ctx.cfg, path)
            if rp is not None and rp.is_file():
                p = rp
            else:
                alt = Path(ctx.cfg.artifacts_dir()) / path
                if alt.is_file():
                    p = alt
        if not p.is_file():
            return None, {"ok": False, "kind": "not_found",
                          "error": f"parse: {path!r} not found locally "
                                   "or under artifacts/"}
        return str(p), {"via": "path", "local_path": str(p)}
    if sha256:
        from .._artifacts import find_artifact_by_sha_async, valid_sha_prefix
        if valid_sha_prefix(sha256) is None:
            return None, {"ok": False, "kind": "bad_arg",
                          "error": f"parse: sha256 {sha256!r} is not a hex "
                                   "prefix (1-64 hex chars)"}
        hit = await find_artifact_by_sha_async(ctx.cfg, sha256,
                                               ledger=ctx.ledger)
        if hit is None:
            return None, {"ok": False, "kind": "not_found",
                          "error": f"parse: no artifact with sha256 "
                                   f"prefix {sha256!r}",
                          "hint": "file_manage(action='list_artifacts') "
                                  "to browse the store"}
        return hit[0], {"via": "artifact", "sha256": hit[1],
                        "local_path": hit[0]}
    if remote_path:
        if c is None:
            return None, {"ok": False, "kind": "no_target",
                          "error": "parse remote_path needs a connected "
                                   "view",
                          "hint": "target_manage(action='connect') first"}
        art = Path(ctx.cfg.artifacts_dir()) / "dumps"
        art.mkdir(parents=True, exist_ok=True)
        # `C:\x\..`, `c:evil.dmp`, `..` used to land outside dumps/ (or
        # drive-relative); one safe component only.
        local = art / safe_basename(remote_path, default="remote.dmp")
        tmp = local.with_name(f".{local.name}.{uuid.uuid4().hex[:8]}.tmp")
        try:
            r = await c.file_download(remote_path, str(tmp))
            if tmp.exists():
                os.replace(tmp, local)
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass
        return str(local), {"via": "remote", "remote_path": remote_path,
                            "local_path": str(local),
                            "downloaded_bytes": r.get("bytes"),
                            "sha256": r.get("sha256")}
    return None, {"ok": False, "kind": "bad_arg",
                  "error": "parse: one of path= | sha256= | remote_path= "
                           "is required"}


def register(mcp, ctx: Context) -> None:
    """Register the ``dump_manage`` tool on *mcp*, using *ctx* for state."""

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def dump_manage(action: Annotated[str, Field(json_schema_extra={"enum": DUMP_ACTIONS})],
                          path: str = "", sha256: str = "",
                          remote_path: str = "", dir: str = "",
                          name: str = "",
                          resolve: bool = True,
                          assume_fresh: bool = False,
                          count: int = 256,
                          drivers: Annotated[bool, Field(description=(
                              "stack: include the dump's driver list"))] = False,
                          detail: str = "complete",
                          # SI #14 process_snapshot kwargs
                          pid: int = 0,
                          dump_flags: list[str] | None = None,
                          output_path: str = "",
                          use_snapshot: bool = True,
                          # live-kernel-dump kwargs
                          compression: bool = False,
                          allow_cancel: bool = False,
                          # ---- crash capture (arm/disarm/collect) ----
                          # image is the executable basename WER keys
                          # LocalDumps on; pid= resolves to it.
                          image: str = "",
                          dump_type: int = 0,
                          dump_count: int = 0,
                          # only dumps newer than this (default: the arm
                          # timestamp, so a stale dump is never mistaken
                          # for this run's crash). Pass 1 to ignore it.
                          since_ms: int = 0,
                          fetch: bool = True,
                          # when the fault may be inside a page this
                          # session injected, these let collect_crash
                          # report the offset into the blob.
                          injected_base: int | str = 0,
                          injected_size: int | str = 0) -> str:
        """Crash-dump triage: parse kernel dumps (DUMP_HEADER64) and
        usermode MDMP into bugcheck code+name, params, CONTEXT/EXCEPTION,
        stack qwords — pointers resolve to module!sym+off on same-boot
        dumps (pry watchdog fires self-identify). latest pulls the
        newest C:\\Windows\\Minidump .dmp. stack walks the dump's saved
        stack and attributes every frame — triage dumps resolve offline
        via the embedded driver list + KernBase, so stale-boot dumps
        work.

        For a USERMODE process you are perturbing: arm_crash_dumps
        (WER LocalDumps, per image) before the experiment, then
        collect_crash for the exception record, faulting module and RVA
        — a fault in injected private memory is reported as such with
        the offset into the blob. disarm_crash_dumps restores the
        registry state the arm saved. Per-verb help:
        dump_manage(action='actions')."""
        args = {"action": action,
                "path": path or sha256 or remote_path, "name": name}
        # Part 3: detail="summary" swaps the inline payload for a counts
        # view; both modes retain the complete record under artifacts/
        # evidence/ (see mcp/evidence/). Retention is best-effort and
        # never alters a non-applicable result.
        _ev_detail, _ = _ev_split_detail(detail)

        async def run() -> str:
            # Discovery verb first — must answer with nothing connected.
            if action == "actions":
                return _actions_help("dump_manage", _DUMP_ACTION_HELP)
            if action == "parse":
                c = None
                try:
                    c = ctx.session.require_client(name)
                except Exception:
                    c = None
                local, src = await _resolve_source(
                    ctx, c, path, sha256, remote_path)
                if local is None:
                    return _j(src)
                res = await _parse_artifact(
                    ctx, c, local, resolve=resolve,
                    assume_fresh=assume_fresh,
                    boot_epoch_ms=await _boot_epoch_ms(c))
                res["source"] = src
                if res.get("ok") is not False:
                    # All streams the dump carries were walked; the
                    # parser's notes list carries honest truncation
                    # reasons (driver-list cutoff, missing callstack...).
                    notes = res.get("notes") or []
                    res["coverage"] = _dump_cov(bool(notes))
                return _j(_hex_values(res))
            if action == "latest":
                c = ctx.session.require_client(name)
                dump_dir = (dir or "").strip() or DEFAULT_DUMP_DIR
                got = await _latest_minidump(ctx, c, dump_dir)
                if got is None:
                    return _j({"ok": False, "kind": "not_found",
                               "error": f"no parseable .dmp files in "
                                        f"{dump_dir}",
                               "hint": "the target may not have "
                                       "bugchecked, or crash-dump "
                                       "collection is off (System "
                                       "Properties -> Startup and "
                                       "Recovery)"})
                entries = got.pop("entries", None)
                res = await _parse_artifact(
                    ctx, c, got["local_path"], resolve=resolve,
                    assume_fresh=assume_fresh,
                    boot_epoch_ms=await _boot_epoch_ms(c))
                res["source"] = {
                    k: got[k] for k in
                    ("remote_path", "local_path", "name",
                     "mtime_unix", "size", "dir")}
                res["source"]["dumps_seen"] = len(entries or [])
                return _j(_hex_values(res))
            if action == "stack":
                c = None
                try:
                    c = ctx.session.require_client(name)
                except Exception:
                    c = None
                local, src = await _resolve_source(
                    ctx, c, path, sha256, remote_path)
                if local is None:
                    return _j(src)
                res = await asyncio.to_thread(
                    _read_triage_stack, local, max(1, min(int(count), 4096)))
                if not res.get("ok"):
                    return _j(res)
                res["source"] = src
                # Layers: (1) offline driver-list attribution (always —
                # this is the stale-boot path), (2) live-map
                # symbolization when connected + same-boot fresh.
                if c is not None and resolve:
                    await _symbolize_frames_live(ctx, c, res, assume_fresh)
                elif not resolve:
                    res["resolution"] = "disabled"
                frames_total = int(res.get("frames_total")
                                   or len(res.get("frames") or []))
                capped = len(res.get("frames") or []) < frames_total
                res["coverage"] = _dump_cov(capped, "frame_cap_reached")
                return _j(_hex_values(res))
            if action == "process_snapshot":
                # SI #14 — PssCaptureSnapshot + MiniDumpWriteDump with
                # the stepped access-mask ladder. Non-PP only — PP
                # targets surface kind='pp_target_requires_feature_23'
                # until SI #23 (Wave 3) lands.
                c = ctx.session.require_client(name)
                res = await _mem_process_snapshot(
                    ctx, c, pid=pid, dump_flags=dump_flags,
                    output_path=output_path,
                    use_snapshot=use_snapshot, name=name)
                return _j(res)
            if action in ("arm_crash_dumps", "disarm_crash_dumps",
                          "collect_crash"):
                from . import dump_crash as _crash
                c = ctx.session.require_client(name)
                if action == "arm_crash_dumps":
                    return await _crash.do_arm(
                        ctx, c, pid=pid, image=image, dump_dir=dir,
                        dump_type=dump_type, dump_count=dump_count,
                        name=name)
                if action == "disarm_crash_dumps":
                    return await _crash.do_disarm(
                        ctx, c, image=image, pid=pid, name=name)
                return await _crash.do_collect(
                    ctx, c, image=image, pid=pid, dump_dir=dir,
                    since_ms=since_ms, fetch=fetch, resolve=resolve,
                    injected_base=_int_or_0(injected_base),
                    injected_size=_int_or_0(injected_size), name=name)
            if action == "create_kernel_dump":
                # live kernel dump via
                # NtSystemDebugControl(SysDbgGetLiveKernelDump).
                # Config gate (allow_live_kernel_dump) + machine-trust
                # gate land in Session.assert_allowed +
                # _check_actuator_trust; by here they've been passed.
                # Umagent-only — the agent view answers with
                # kind='not_supported' hint='use name=user'.
                c = ctx.session.require_client(name)
                res = await _mem_live_kernel_dump(
                    ctx, c, output_path=output_path,
                    flags=dump_flags, compression=bool(compression),
                    allow_cancel=bool(allow_cancel), name=name)
                return _j(res)
            return _unknown_action("dump_manage", action, DUMP_ACTIONS,
                                   _DUMP_ACTION_HELP)

        stamped = _ev_with(ctx, "dump_manage", action, args, run, _ev_detail)

        async def answer() -> Any:
            out = await stamped()
            if action in ("parse", "latest", "stack"):
                return _slim_answer(out, drivers)
            return out

        return await _guard(ctx, "dump_manage", action, args, answer)
