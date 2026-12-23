"""Files tool registration for the pry MCP server.

Wraps the exact code that used to live inline inside ``build_server``.
Every symbol the closure closes over is re-exported by ``.common`` —
``from .common import *`` brings in the pydantic types, the
``AgentClient`` / ``FindingsLedger`` / ``IdaBridge`` handles, the
``READONLY_*`` annotations, the ``PRIMARY_TARGET`` default, and every
``_helper`` function.
"""

from __future__ import annotations

import ntpath

from .. import _artifacts as _art_index  # noqa: E402
from .. import _remote_text  # noqa: E402
from .._coverage import coverage as _coverage  # noqa: E402
from .._envelope.opts import resolve_limit  # noqa: E402
from .._envelope.paging import decode_cursor  # noqa: E402
from ._runtime.guard import _raw_call_args  # noqa: E402
from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context
from .follow import (  # noqa: F401 — file_manage closure calls these directly
    _auto_key,
    _auto_kick_start,
    _auto_kick_status,
    _auto_kick_stop,
    _follow_key,
    _follow_list,
    _follow_poll,
    _follow_start,
    _follow_stop,
)

#: entry cap asked of the agent's ListDir, which stops there without saying so
_LIST_DIR_CAP = 2000
_LIST_DIR_PAGE = 200


def _one_remote_path(action: str, remote_path: str,
                     path: str) -> tuple[str, dict | None]:
    """The target of a verb that takes ``remote_path=`` or its alias
    ``path=``: ``(target, None)`` or ``("", bad_arg)``. Reading only one of
    the two sent an EMPTY path to the agent, which lists the drive root."""
    if remote_path and path and remote_path != path:
        error = (f"{action}: remote_path= and path= name different targets "
                 "— pass one")
    elif not (remote_path or path):
        error = f"{action}: remote_path=<target path> is required"
    else:
        return remote_path or path, None
    return "", {"ok": False, "kind": "bad_arg", "error": error}


def _outside_artifacts(action: str, local_path: str) -> dict:
    return {"ok": False, "kind": "bad_arg",
            "error": f"{action}: local_path={local_path!r} leads out of "
                     "artifacts/",
            "hint": "a relative local_path is taken from artifacts/; pass an "
                    "absolute path to write anywhere else"}


def _artifact_sha256(p, chunk: int = 1 << 20) -> str:
    """sha256 for a local artifacts file, cached on (path, size, mtime)
    in the shared artifact index (which also feeds sha lookups). Returns
    "" when the file vanishes mid-walk or hashing fails. Blocking — the
    tool paths below call it from worker threads."""
    return _art_index.artifact_sha256(p, chunk)


def _ingest_copy(src_p, dest_dir, module: str) -> tuple[Any, str, int]:
    """Blocking half of ``ingest``: hash the source once, pick the
    destination (suffix on a same-name/different-content clash), copy
    atomically (tmp + replace). Returns ``(dest, digest, size)``."""
    import shutil as _sh
    import uuid as _uuid
    from pathlib import Path as _P
    # The source lives OUTSIDE the store: hash it without indexing it.
    h = hashlib.sha256()
    with open(src_p, "rb") as fh:
        for buf in iter(lambda: fh.read(1 << 20), b""):
            h.update(buf)
    digest = h.hexdigest()
    size = _P(src_p).stat().st_size
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_name = _art_index.safe_basename(module or _P(src_p).name,
                                         default="ingested.bin")
    dest = dest_dir / dest_name
    if dest.exists() and _artifact_sha256(dest) != digest:
        alt = f"{_P(src_p).stem}_{digest[:8]}{_P(src_p).suffix}"
        dest = dest_dir / _art_index.safe_basename(alt, default=dest_name)
    tmp = dest.with_name(f".{dest.name}.{_uuid.uuid4().hex[:8]}.tmp")
    try:
        _sh.copy2(src_p, tmp)
        os.replace(tmp, dest)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    _art_index.note_artifact(dest, digest)
    return dest, digest, size


async def _download_defaulted(c, art_dir, remote: str) -> dict:
    """``download`` with no ``local_path``: land the remote file under its
    OWN basename in ``artifacts/`` and never clobber a different file.

    The old default was a single shared ``artifacts/download.bin`` (and it
    read the basename off ``path=`` only, so the documented ``remote_path=``
    form always fell through to it) — two downloads in one session
    overwrote each other and only a sha256 comparison showed the loss.

    Collision rules, matching ``ingest``'s:

    * free name          -> land on it;
    * same content       -> keep the existing file, report ``reused``;
    * different content   -> ``<stem>_<sha8><suffix>`` beside it.

    Every transfer goes to a per-call temp name first and is then renamed
    without replacing: two racing downloads both saw a free name and the
    second overwrote the first. The existing file also survives a failed
    transfer.
    """
    import uuid as _uuid
    from pathlib import Path as _P
    art = _P(art_dir)
    await asyncio.to_thread(art.mkdir, parents=True, exist_ok=True)
    dest = art / _art_index.safe_basename(remote, default="download.bin")
    tmp = dest.with_name(f".{dest.name}.{_uuid.uuid4().hex[:8]}.part")
    try:
        r = await c.file_download(remote, str(tmp))
        digest = str((r or {}).get("sha256") or "") or \
            await asyncio.to_thread(_artifact_sha256, tmp)
        names = [dest.name] + [
            _art_index.safe_basename(
                f"{dest.stem[:120]}_{sha}{dest.suffix}",
                default=f"download_{sha}.bin")
            for sha in (digest[:8], digest)]
        final, reused = await asyncio.to_thread(
            _art_index.publish_no_clobber, tmp, names, digest)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    out = dict(r or {})
    out["path"] = str(final)
    try:
        out["abs_path"] = str(final.resolve())
    except Exception:  # noqa: BLE001 — cosmetic
        out["abs_path"] = str(final)
    if final == dest and not reused:
        return out
    out["name_collision"] = True
    if reused:
        out["reused"] = True
        out["note"] = (f"{final.name} already held these exact bytes — "
                       "kept it instead of rewriting")
    else:
        out["note"] = (f"{dest.name} already held DIFFERENT bytes — "
                       f"landed on {final.name} instead of overwriting "
                       "it (pass local_path= to choose the name)")
    if digest:
        _art_index.note_artifact(final, digest)
    return out


async def _dump_defaulted(c, dumps_dir, machine: str, *, pid: int,
                          module: str, quiesce: bool, dump_type: str,
                          kernel: bool) -> dict:
    """``dump_module`` with no ``local_path``: ``dumps/<module>`` while that
    name is free or already holds these bytes, else a per-machine/process
    variant — two processes dumping ``ntdll.dll`` used to overwrite each
    other. Re-dumping identical bytes refreshes the mtime, which is what
    bare-module-name lookups go by."""
    import uuid as _uuid
    base = module.replace("\\", "/").split("/")[-1] or "module.bin"
    if "." not in base:
        base += ".dll"
    base = _art_index.safe_basename(base, default="module.bin")
    await asyncio.to_thread(dumps_dir.mkdir, parents=True, exist_ok=True)
    tmp = dumps_dir / f".{base}.{_uuid.uuid4().hex[:8]}.tmp"
    try:
        result = await c.file_dump_module(pid, module, str(tmp),
                                          quiesce=quiesce,
                                          dump_type=dump_type, kernel=kernel)
        if not tmp.is_file():       # nothing landed on disk
            result["path"] = str(dumps_dir / base)
            return result
        # the client's digest first: hashing tmp would index a temp path
        digest = str(result.get("sha256") or "") or \
            await asyncio.to_thread(_artifact_sha256, tmp)
        final, reused = await asyncio.to_thread(
            _art_index.publish_no_clobber, tmp,
            _art_index.dump_names(base, machine, pid, kernel, digest), digest)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass
    if reused:
        try:
            os.utime(final)
        except OSError:
            pass
    _art_index.note_artifact(final, digest)
    result["path"] = str(final)
    if final.name != base:
        result.setdefault("warnings", []).append(
            f"dumps/{base} holds a different image and was kept — this "
            f"dump is {final}")
    return result


async def _register_dump_async(ctx, dest: str, module: str,
                               kernel: bool) -> None:
    """``_register_dumped_module`` with the hash moved off the event loop
    and the dump recorded in the sha->path index (so sha256= lookups of
    a fresh dump never walk the store). Same ledger rows as before."""
    from pathlib import Path as _P
    if not dest or not os.path.exists(dest):
        return
    sha = await _art_index.hash_artifact_async(dest, ledger=ctx.ledger)
    try:
        size = _P(dest).stat().st_size
    except OSError:
        size = 0
    base = _P(dest).name
    alias = module.replace("\\", "/").split("/")[-1] or base
    cid = current_client_id()
    sid = ctx.get_current_session_id(cid) or ""
    if sha:
        ctx.ledger.upsert_artifact(
            sha, name=alias, kind=_kind_from_ext(alias), size=size,
            origin=("dump_module_kernel" if kernel else "dump_module_user"),
            alias=alias,
        )
    ctx.ledger.event(
        "file_manage", "dump_module", agent_id=cid, session_id=sid,
        artifact_sha=sha, module=alias,
        summary=f"{alias} → {dest} ({size} bytes, kernel={bool(kernel)})",
    )


def _grep_file(p, pattern: str, context: int) -> list[dict]:
    """Blocking half of ``grep_artifact`` (user regex over a whole file —
    kept off the event loop)."""
    import re as _re
    pat = _re.compile(pattern)
    text = p.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    hits = []
    for i, line in enumerate(lines):
        if pat.search(line):
            lo = max(0, i - int(context))
            hi = min(len(lines), i + int(context) + 1)
            hits.append({
                "line": i + 1,
                "match": line,
                "context": lines[lo:hi],
                "context_start_line": lo + 1,
            })
    return hits


#: inline write cap — a bigger body belongs on upload (streamed from disk)
_WRITE_MAX_BYTES = 1 << 20
_WRITE_ENCODINGS = ("utf-8", "utf-16le", "ascii", "hex", "base64")


def _encode_write_content(content: str, encoding: str) -> bytes:
    """``content`` → bytes per ``content_encoding``. utf-16le carries no BOM
    (prepend '\ufeff' to content for one). Raises ValueError on a bad
    encoding name or undecodable hex/base64."""
    enc = (encoding or "utf-8").strip().lower().replace("_", "-")
    if enc in ("utf8", "utf-8"):
        return content.encode("utf-8")
    if enc in ("utf-16le", "utf16le", "utf-16-le"):
        return content.encode("utf-16-le")
    if enc == "ascii":
        return content.encode("ascii")
    if enc == "hex":
        return bytes.fromhex("".join(content.split()))
    if enc in ("base64", "b64"):
        import base64 as _b64
        return _b64.b64decode("".join(content.split()), validate=True)
    raise ValueError(f"content_encoding must be one of {_WRITE_ENCODINGS}")


async def _do_write(c, remote_path: str, content: str, encoding: str, *,
                    create_parents: bool) -> dict:
    """``file_manage(action='write')``: encode, cap, stream via the Upload
    RPC (integrity-checked like upload)."""
    if not remote_path:
        return {"ok": False, "kind": "bad_arg",
                "error": "write: remote_path=<target file> is required"}
    try:
        data = _encode_write_content(content or "", encoding)
    except (ValueError, UnicodeEncodeError) as exc:
        return {"ok": False, "kind": "bad_arg",
                "error": f"write: cannot encode content as "
                         f"{encoding!r}: {exc}",
                "hint": f"content_encoding: one of {list(_WRITE_ENCODINGS)}"}
    if len(data) > _WRITE_MAX_BYTES:
        return {"ok": False, "kind": "bad_arg",
                "error": (f"write: {len(data)} bytes is over the "
                          f"{_WRITE_MAX_BYTES}-byte inline cap"),
                "hint": "write it locally and use action='upload'"}
    res = await c.file_upload_bytes(data, remote_path,
                                    create_parents=create_parents)
    if isinstance(res, dict):
        if res.get("error") == "":
            res.pop("error", None)
        if res.get("local_sha256") == res.get("sha256"):
            res.pop("local_sha256", None)
        res.setdefault("remote_path", remote_path)
        res.setdefault("encoding", encoding)
    return res


FILE_ACTIONS = ["upload", "write", "download", "read", "dump_module", "hash",
                "list_dir", "delete", "yara", "tail", "search", "wait",
                "follow_start", "follow_poll", "follow_stop",
                "follow_list",
                "grep_artifact",
                # auto-spill:
                "read_artifact",
                "list_artifacts",
                "ingest",
                # discoverability:
                "actions"]

_FILE_ACTION_HELP = {
    "actions": {"one_liner": "this list — per-verb help",
                "key_args": "none",
                "example": "file_manage(action='actions')"},
    "upload": {"one_liner": "local file -> remote path on the target "
                            "(create_parents=false refuses to create "
                            "missing parent folders)",
               "key_args": "local_path, remote_path, create_parents",
               "example": "file_manage(action='upload', "
                          "local_path='x.exe', "
                          "remote_path='C:\\\\Temp\\\\x.exe')"},
    "write": {"one_liner": "inline content -> remote file (overwrite; no "
                           "local temp file needed). content_encoding: "
                           "utf-8 (default) | utf-16le | ascii | hex | "
                           "base64; 1 MiB cap — bigger files use upload",
              "key_args": "remote_path, content, content_encoding, "
                          "create_parents",
              "example": "file_manage(action='write', "
                         "remote_path='C:\\\\Temp\\\\cmd.txt', "
                         "content='inject 1234')"},
    "download": {"one_liner": "remote file -> local artifacts dir. With no "
                              "local_path it lands on the remote file's own "
                              "basename under artifacts/ and NEVER "
                              "overwrites: same bytes reuse the file, "
                              "different bytes land on "
                              "<stem>_<sha8><ext>. A local_path you give is "
                              "overwritten; a relative one is under "
                              "artifacts/. recursive=true mirrors "
                              "a remote directory tree into "
                              "artifacts/downloads/; the response carries "
                              "path/abs_path for what was actually written",
                 "key_args": "remote_path, local_path, recursive",
                 "example": "file_manage(action='download', "
                            "remote_path='C:\\\\Temp\\\\out.bin')"},
    "read": {"one_liner": "read remote file bytes inline — ranged "
                          "(offset/length, 4 MiB cap); view= picks the "
                          "shape (auto=text or hex, text, hex, both=hex+"
                          "ascii+text, ascii=hex+ascii); decode= adds "
                          "typed values; side='orchestrator' reads an "
                          "artifacts/spill file instead of the target",
             "key_args": "remote_path, offset, length, view, decode, side",
             "example": "file_manage(action='read', "
                        "remote_path='C:\\\\Temp\\\\out.bin', offset=0, "
                        "length=4096)"},
    "dump_module": {"one_liner": "dump a loaded module as a VA-layout PE "
                                 "(quiesce/unrelocated options; kernel=true "
                                 "for .sys). Lands on artifacts/dumps/"
                                 "<module>; a different image already there "
                                 "is kept and this one gets <stem>_<machine>_"
                                 "<pid|kernel>_<sha8><ext> — use the returned "
                                 "path",
                    "key_args": "pid, module, dump_type, quiesce, kernel, "
                                "local_path",
                    "example": "file_manage(action='dump_module', "
                               "module='x.sys', kernel=true)"},
    "hash": {"one_liner": "sha256 of a remote file",
             "key_args": "remote_path",
             "example": "file_manage(action='hash', "
                        "remote_path='C:\\\\Windows\\\\x.dll')"},
    "list_dir": {"one_liner": "list a remote directory (paged; says so when "
                              "the agent's 2000-entry cap cut it short)",
                 "key_args": "remote_path, recursive, limit/offset/cursor, "
                             "fields, filter, summary",
                 "example": "file_manage(action='list_dir', "
                            "remote_path='C:\\\\Windows\\\\System32\\\\drivers')"},
    "delete": {"one_liner": "guarded remote delete (recycle-bin unless "
                            "no_trash)",
               "key_args": "remote_path, no_trash",
               "example": "file_manage(action='delete', "
                          "remote_path='C:\\\\Temp\\\\x.exe')"},
    "yara": {"one_liner": "scan a remote file with a YARA rule. Full YARA "
                          "needs the extra (pip install 'pry[yara]'); "
                          "without it a built-in fallback still runs rules "
                          "whose strings are hex byte patterns "
                          "({ 55 8B EC ?? }) with an any/all/N-of-them or "
                          "$id boolean condition. The response names the "
                          "engine that served it; a rule neither can run "
                          "is refused as kind='yara_absent' "
                          "(class='unavailable')",
             "key_args": "remote_path, rule | rule_path (artifacts-"
                         "relative)",
             "example": "file_manage(action='yara', "
                        "remote_path='C:\\\\x.sys', rule='rule r { ... }')"},
    "tail": {"one_liner": "last N bytes of a remote file (no full pull)",
             "key_args": "remote_path, bytes, line_align",
             "example": "file_manage(action='tail', "
                        "remote_path='C:\\\\log.txt', bytes=65536)"},
    "search": {"one_liner": "regex over a file on the target, no shell "
                            "needed: the last max_matches (default 50) with "
                            "line numbers, context= lines only if passed. "
                            "Matches line by line, case-sensitive ((?i) "
                            "ignores case). *, ? in the last path part "
                            "search up to 50 files, newest first. Scans the "
                            "last 64 MiB unless tail_bytes (max 1 GiB)",
               "key_args": "path, pattern, context, max_matches, tail_bytes, "
                           "limit, fields, filter, summary",
               "example": "file_manage(action='search', "
                          "path='C:\\Temp\\*.log', "
                          "pattern='(?i)error|fail', context=1)"},
    "wait": {"one_liner": "block server-side (timeout_s default 30, cap 50) "
                          "until a file exists, until a line matches "
                          "pattern= (the file may not exist yet) or, with "
                          "gone=true, until it is gone. Pass the answer's "
                          "next_offset as from_offset to wait for what comes "
                          "next; -1 ignores what is already there",
             "key_args": "path, pattern, timeout_s, from_offset, gone",
             "example": "file_manage(action='wait', "
                        "path='C:\\Temp\\run.log', pattern='^DONE', "
                        "timeout_s=45)"},
    "follow_start": {"one_liner": "tail -f — start streaming new file "
                                  "chunks into a ring buffer",
                     "key_args": "remote_path, from_offset, duration_s",
                     "example": "file_manage(action='follow_start', "
                                "remote_path='C:\\\\out.log')"},
    "follow_poll": {"one_liner": "drain buffered follow chunks",
                    "key_args": "follow_id, from_seq",
                    "example": "file_manage(action='follow_poll', "
                               "follow_id='f-1')"},
    "follow_stop": {"one_liner": "stop a follow session",
                    "key_args": "follow_id",
                    "example": "file_manage(action='follow_stop', "
                               "follow_id='f-1')"},
    "follow_list": {"one_liner": "list active follow sessions",
                    "key_args": "none",
                    "example": "file_manage(action='follow_list')"},
    "grep_artifact": {"one_liner": "regex over a spilled artifact (local, "
                                   "no target contact)",
                      "key_args": "sha256, pattern, context, max_matches",
                      "example": "file_manage(action='grep_artifact', "
                                 "sha256='...', pattern='CRITICAL')"},
    "read_artifact": {"one_liner": "read back a spilled response payload "
                                   "from artifacts/spill/ — ranged "
                                   "(offset/length), paged (page/"
                                   "page_size, .jsonl/.listing; offset is "
                                   "then a row/line index) or from the END "
                                   "(tail_lines/tail_bytes). Answers fit the "
                                   "response budget; next reads on",
                      "key_args": "sha256, offset, length, page, "
                                  "page_size, tail_lines, tail_bytes, "
                                  "max_bytes",
                      "example": "file_manage(action='read_artifact', "
                                 "sha256='...', tail_lines=50)"},
    "list_artifacts": {"one_liner": "list everything under the local "
                                    "artifacts dir",
                       "key_args": "path (kind / extension filter), "
                                   "sha256 (prefix filter)",
                       "example": "file_manage(action='list_artifacts')"},
    "ingest": {"one_liner": "copy a local file into artifacts/ so "
                            "bin_manage/ida_manage can work on it",
               "key_args": "local_path, module",
               "example": "file_manage(action='ingest', "
                          "local_path='sample.sys')"},
}


def register(mcp, ctx: Context) -> None:
    """Register the ``file_manage`` tool on *mcp*, using *ctx* for state."""
    # ------------------------------------------------------------- file_manage --

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def file_manage(action: Annotated[str, Field(json_schema_extra={"enum": FILE_ACTIONS})],
                          local_path: str = "", remote_path: str = "",
                          # fix #8 (upload): create missing parent folders
                          # of remote_path before the agent opens its temp
                          # file. Old agents ignore the wire field; the tool
                          # maps their opaque "cannot open temp file" error
                          # to kind=parent_missing when the parent is gone.
                          create_parents: bool = True,
                          # action='write': inline file body + how to
                          # turn it into bytes (see _encode_write_content).
                          content: str = "",
                          content_encoding: str = "utf-8",
                          module: str = "", pid: int = 0, path: str = "",
                          recursive: bool = False, no_trash: bool = False,
                          side: str = "", decode: Any = "",
                          # T2.3 (PR#1): read view mode.
                          # 'auto' = text when the content sniffs as text,
                          # else hex (new default — removes the ~3x hex
                          # noise on .log/.ps1/.txt reads). Set
                          # cfg.file_manage_default_view (or
                          # PRY_FILE_MANAGE_DEFAULT_VIEW) to 'both' to
                          # restore the pre-PR#1 shape. 'text' refuses
                          # binary files; 'hex' = hex only; 'both' = hex +
                          # ascii + text; 'ascii' = hex + ascii. Independent
                          # of decode= (typed values).
                          view: str = "",
                          quiesce: bool = False, dump_type: str = "as_loaded",
                          kernel: bool = False,
                          rule: str = "", rule_path: str = "",
                          bytes: int = 65536, line_align: bool = True,
                          follow_id: str = "", from_seq: int = 0,
                          from_offset: int = 0, initial_tail_bytes: int = 65536,
                          poll_interval_ms: int = 200, max_chunk_bytes: int = 65536,
                          follow_rotation: bool = True, duration_s: int = 600,
                          max_bytes: int = 0, ring_cap: int = 8192,
                          pattern: str = "", context: int = 3,
                          max_matches: int = 100,
                          sha256: str = "", offset: int = 0, length: int = 0,
                          page: int = 0, page_size: int = 64,
                          # read_artifact tail: read from the END without
                          # having to learn the artifact's size first.
                          # Mutually exclusive with offset.
                          tail_lines: int = 0, tail_bytes: int = 0,
                          # action='wait'
                          timeout_s: float = 30.0, gone: bool = False,
                          # unified paging (Layer 3)
                          limit: int = 0,
                          cursor: str = "",
                          verbosity: str = "normal",
                          filter: Any = "",
                          summary: bool = False,
                          fields: list[str] | None = None,
                          name: str = "") -> str:
        """File transfer (upload/download/read, recursive dir mirrors),
        module dumps (VA-layout PE, quiesce/kernel), hashing, listing,
        guarded delete, YARA, tail, regex search of and waiting on target
        files (no shell or sleep needed), tail -f follows, and
        orchestrator-side artifact reads/grep. Per-verb help:
        file_manage(action='actions')."""
        args = {"action": action, "path": path or remote_path, "no_trash": no_trash}

        async def run() -> str:
            # list_artifacts and the sha-addressed forms of
            # read_artifact / grep_artifact don't need a live target —
            # they're purely orchestrator-side spill_dir operations. Route
            # them BEFORE require_client() so an unconnected orchestrator
            # can still answer them.
            if action == "list_artifacts":
                from pathlib import Path as _P
                spill_dir = _P(ctx.cfg.spill_dir())
                art_dir = _P(ctx.cfg.artifacts_dir())
                sha_prefix = (sha256 or "").lower().strip()
                kind_filter = (path or "").strip().lower()
                rows: list[dict] = []

                def _spill_row(p: _P) -> dict | None:
                    # spill payloads are named <sha256>.<ext>; the stem IS
                    # the hash, no re-hash needed.
                    ext = p.suffix.lstrip(".").lower()
                    if ext == "idx":
                        return None
                    stem = p.stem.lower()
                    if sha_prefix and not stem.startswith(sha_prefix):
                        return None
                    if kind_filter and ext != kind_filter:
                        return None
                    try:
                        st = p.stat()
                    except OSError:
                        return None
                    return {"sha256": stem, "kind": ext,
                            "size": int(st.st_size),
                            "mtime_ts": st.st_mtime, "path": str(p),
                            "source": "spill"}

                def _store_row(p: _P, source: str) -> dict | None:
                    # dumps/ + ingested/ keep their original filenames; hash
                    # (cached) so about-by-sha and bin_manage path= work
                    # straight after dump_module.
                    if kind_filter and p.suffix.lstrip(".").lower() != kind_filter:
                        return None
                    try:
                        st = p.stat()
                    except OSError:
                        return None
                    digest = _artifact_sha256(p)
                    if sha_prefix and not digest.startswith(sha_prefix):
                        return None
                    try:
                        rel = p.resolve().relative_to(art_dir.resolve())
                        rel_posix = str(rel).replace("\\", "/")
                    except ValueError:
                        rel_posix = p.name
                    return {"sha256": digest,
                            "kind": p.suffix.lstrip(".").lower(),
                            "size": int(st.st_size),
                            "mtime_ts": st.st_mtime,
                            "path": rel_posix, "abs_path": str(p),
                            "source": source}

                def _collect() -> None:
                    # Blocking (stat + first-time hashing of dumps/
                    # ingested files) — runs in a worker thread.
                    seen: set[tuple[str, str]] = set()
                    for sub, source in ((spill_dir, "spill"),
                                        (art_dir / "dumps", "dumps"),
                                        (art_dir / "ingested", "ingested")):
                        if not sub.is_dir():
                            continue
                        for p in sub.iterdir():
                            if not p.is_file() or p.name.endswith((".tmp", ".partial")):
                                continue
                            row = (_spill_row(p) if source == "spill"
                                   else _store_row(p, source))
                            if row is None:
                                continue
                            key = (row["sha256"], row["path"])
                            if key in seen:
                                continue
                            seen.add(key)
                            rows.append(row)

                await asyncio.to_thread(_collect)
                _art_index.flush_index(ctx.ledger)
                rows.sort(key=lambda r: (-r["mtime_ts"], r["sha256"]))
                eff_limit = limit or max_matches
                return _j(_list_envelope(
                    rows, tool="file_manage", action="list_artifacts",
                    kind="artifacts",
                    limit=eff_limit, offset=offset,
                    fields=fields or (),
                    filter=filter,
                    summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    extras={"spill_dir": str(spill_dir),
                            "artifacts_dir": str(art_dir),
                            "sources": ["spill", "dumps", "ingested"]},
                ))
            if action == "ingest":
                # copy an arbitrary ORCHESTRATOR-LOCAL
                # file into artifacts/ingested/ so bin_manage / list_artifacts
                # can reach it without shelling a Copy-Item into the sandbox.
                # This is the explicit opt-in hole in the artifacts_dir
                # containment rule — deliberately a separate action, not a
                # bin_manage flag, so the read path stays sandboxed.
                from pathlib import Path as _P
                src_s = (local_path or "").strip() or (path or "").strip()
                if not src_s:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "ingest: local_path=<absolute local "
                                        "file path> required",
                               "hint": "copies an orchestrator-local file into "
                                       "artifacts/ingested/; analyze it via "
                                       "bin_manage(action='info', path=…)"})
                src_p = _P(src_s).expanduser()
                try:
                    if not src_p.is_file():
                        return _j({"ok": False, "kind": "not_found",
                                   "error": f"ingest: {src_s!r} is not a "
                                            "readable local file"})
                except OSError as exc:
                    return _j({"ok": False, "kind": "not_found",
                               "error": f"ingest: {exc}"})
                dest_dir = _P(ctx.cfg.artifacts_dir()) / "ingested"
                try:
                    # hash once + atomic copy, off the event loop
                    dest, digest, _sz = await asyncio.to_thread(
                        _ingest_copy, src_p, dest_dir, module)
                except OSError as exc:
                    return _j({"ok": False, "kind": "io_failed",
                               "error": f"ingest: {exc}"})
                _art_index.flush_index(ctx.ledger)
                rel = dest.resolve().relative_to(
                    _P(ctx.cfg.artifacts_dir()).resolve())
                rel_posix = str(rel).replace("\\", "/")
                return _j({"ok": True, "path": rel_posix,
                           "abs_path": str(dest), "sha256": digest,
                           "size": _sz,
                           "hint": f"bin_manage(action='info', "
                                   f"path='{rel_posix}')"})
            # discovery verb — pure compute, before require_client.
            if action == "actions":
                return _actions_help("file_manage", _FILE_ACTION_HELP)
            # grep_artifact + read_artifact never touch the agent — every
            # form of them is orchestrator-side spill_dir work. Skipping
            # require_client() lets an unconnected orchestrator still
            # answer them (matches list_artifacts' behaviour above). Same
            # for read side='orchestrator'.
            c = (None if action in ("read_artifact", "grep_artifact")
                 or (action == "read" and (side or "").lower() == "orchestrator")
                 else ctx.session.require_client(name))
            if action == "write":
                return _j(await _do_write(c, remote_path or path, content,
                                          content_encoding,
                                          create_parents=create_parents))
            if action == "upload":
                target, bad = _one_remote_path("upload", remote_path, path)
                if bad:
                    return _j(bad)
                res = await c.file_upload(
                    _art_index.local_source(ctx.cfg, local_path), target,
                    create_parents=create_parents)
                # strip default-case noise from the upload ack.
                # ``error: ""`` on success is uninformative; ``local_sha256``
                # duplicates ``sha256`` when the upload succeeded (which is
                # the vast majority of calls). A mismatch is a real signal
                # and we keep both in that case.
                if isinstance(res, dict):
                    if res.get("error") == "":
                        res.pop("error", None)
                    local = res.get("local_sha256")
                    remote = res.get("sha256")
                    if local and remote and local == remote:
                        res.pop("local_sha256", None)
                    # fix #8: old agents ignore create_parents and fail
                    # with the opaque "cannot open temp file ...". When the
                    # parent folder is the problem, say so and how to fix
                    # it instead of leaving the caller guessing.
                    if (res.get("ok") is False
                            and "cannot open temp file"
                                    in str(res.get("error") or "")):
                        parent = ntpath.dirname(target)
                        if parent:
                            try:
                                await c.file_list_dir(parent)
                            except Exception:  # noqa: BLE001 — any failure
                                # here means the parent is not listable, so
                                # the missing-folder diagnosis is the best
                                # next step either way.
                                res["kind"] = "parent_missing"
                                res["hint"] = (
                                    "create it first, e.g. "
                                    "exec_manage(run_cmd, "
                                    f"command='mkdir {parent}')")
                return _j(res)
            if action == "download":
                if recursive:
                    # mirror a remote directory tree into
                    # artifacts/downloads/<sanitized-root>/ preserving
                    # relative layout. ListDir(recursive) returns full
                    # remote paths; per-file failures collect into
                    # `skipped` rather than aborting the walk.
                    import re as _re
                    root = (remote_path or path or "").rstrip("\\/")
                    if not root:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": "download recursive: "
                                            "remote_path=<remote dir> "
                                            "required"})
                    try:
                        entries = await c.file_list_dir(
                            root, recursive=True, max_entries=_LIST_DIR_CAP)
                    except Exception as exc:
                        return _j({"ok": False, **_enrich_error(
                            "file_manage", "download",
                            f"list_dir({root}) failed: {exc}")})
                    files = [e for e in entries if not e.get("dir")]
                    FILE_CAP = 512
                    byte_cap = int(getattr(ctx.cfg.security,
                                           "max_transfer_mb", 512)) \
                        * 1024 * 1024
                    safe_root = _re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_",
                                        root).strip("._") or "root"
                    dest_root = _art_index.local_target(
                        ctx.cfg, local_path or f"downloads/{safe_root}")
                    if dest_root is None:
                        return _j(_outside_artifacts(action, local_path))
                    downloaded: list[dict] = []
                    skipped: list[dict] = []
                    total_bytes = 0
                    for e in files:
                        if len(downloaded) + len(skipped) >= FILE_CAP:
                            break
                        rname = str(e.get("name") or "")
                        if rname.lower().startswith(root.lower() + "\\") or \
                                rname.lower().startswith(root.lower() + "/"):
                            rel = rname[len(root):].lstrip("\\/")
                        else:
                            rel = _re.split(r"[\\/]+", rname)[-1]
                        segs = [_re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", s)
                                for s in _re.split(r"[\\/]+", rel)
                                if s and s not in (".", "..")]
                        if not segs:
                            skipped.append({"path": rname,
                                            "error": "empty relative path"})
                            continue
                        if total_bytes + int(e.get("size") or 0) > byte_cap:
                            skipped.append({
                                "path": rname,
                                "error": f"total-byte cap "
                                         f"({byte_cap} bytes) reached"})
                            continue
                        dest = dest_root.joinpath(*segs)
                        try:
                            r = await c.file_download(rname, str(dest))
                        except Exception as exc:
                            skipped.append({"path": rname,
                                            "error": str(exc)})
                            continue
                        got = int(r.get("bytes", 0) or 0)
                        total_bytes += got
                        downloaded.append({
                            "path": "/".join(segs), "size": got,
                            "sha256": r.get("sha256", "")})
                    remaining = len(files) - len(downloaded) - len(skipped)
                    # T2.3 (PR#1): mirror abs_path on recursive downloads
                    # so operators can jump straight to the local dir.
                    try:
                        _abs_root = str(dest_root.resolve())
                    except Exception:
                        _abs_root = str(dest_root)
                    out: dict[str, Any] = {
                        "ok": True, "dir": str(dest_root),
                        "abs_path": _abs_root,
                        "root": root,
                        "downloaded": downloaded, "skipped": skipped,
                        "counts": {"listed": len(files),
                                   "downloaded": len(downloaded),
                                   "skipped": len(skipped)},
                        "bytes": total_bytes}
                    if remaining > 0:
                        out["capped"] = True
                        out["remaining"] = remaining
                        out["hint"] = ("tree exceeds the download caps; "
                                       "re-run on a subdir or raise "
                                       "security.max_transfer_mb")
                    if len(entries) >= _LIST_DIR_CAP:
                        out["capped"] = True
                        out["listing_truncated"] = True
                        out["hint"] = ("re-run on each subdirectory of "
                                       "the tree")
                        out["warnings"] = [
                            "INCOMPLETE: the directory listing stopped at "
                            f"the agent's {_LIST_DIR_CAP}-entry cap (files "
                            "+ folders), so files beyond it were never "
                            "seen or downloaded"]
                        out["coverage"] = _coverage(
                            "enumeration", "partial", "agent_entry_cap")
                    return _j(out)
                if local_path:
                    # Caller named the landing point — write exactly
                    # there, overwrite included.
                    dest = _art_index.local_file_target(
                        ctx.cfg, local_path, remote_path or path)
                    if dest is None:
                        return _j(_outside_artifacts(action, local_path))
                    r = await c.file_download(remote_path or path, str(dest))
                else:
                    r = await _download_defaulted(
                        c, ctx.cfg.artifacts_dir(), remote_path or path)
                # T2.3 (PR#1): echo abs_path so a caller never has to
                # `Resolve-Path` the result to find where the file
                # landed. Matches ingest's shape.
                if isinstance(r, dict) and "path" in r:
                    try:
                        from pathlib import Path as _Pdl
                        r["abs_path"] = str(_Pdl(r["path"]).resolve())
                    except Exception:
                        pass
                return _j(r)
            if action == "read":
                # ranged inline read. offset/length ride the
                # Download stream's range fields; the bytes come back in
                # the envelope (hex + ascii preview + optional decode=),
                # NOT into artifacts — a scratch temp file is the staging
                # point because file_download writes to disk.
                import re as _re
                from pathlib import Path as _P
                READ_CAP = 4 * 1024 * 1024
                # text-shaped files come back as `text`, not a
                # hex blob to hand-decode. decode= still wins when the
                # caller wants typed values.
                _TEXT_EXTS = {".txt", ".log", ".ps1", ".psm1", ".md",
                              ".cmd", ".bat", ".ini", ".cfg", ".conf",
                              ".json", ".xml", ".yaml", ".yml", ".py",
                              ".c", ".h", ".cs", ".js", ".csv"}
                _TEXT_CAP = 256 * 1024
                off = max(0, int(offset or 0))
                want_len = int(length or 0)
                # T2.3 (PR#1): resolve view mode. Empty = pick up the
                # session-wide default (cfg + env). Legacy callers who
                # relied on the hex+ascii+text payload set the config to
                # 'both' and get byte-equivalent output.
                _VIEW_VALS = {"auto", "text", "hex", "both", "ascii"}
                eff_view = (view or "").strip().lower()
                if not eff_view:
                    eff_view = ctx.cfg.effective_file_manage_view()
                if eff_view not in _VIEW_VALS:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": f"read: view={view!r} invalid; "
                                        f"accepted: {sorted(_VIEW_VALS)}"})

                def _sniff_is_text(data: bytes, src: str) -> bool:
                    ext = _P(src).suffix.lower() if src else ""
                    if ext in _TEXT_EXTS:
                        return True
                    if not data:
                        return False
                    sample = data[:1024]
                    # NUL bytes in binary files are the fastest reject.
                    if b"\x00" in sample:
                        return False
                    try:
                        decoded = sample.decode("utf-8")
                    except UnicodeDecodeError:
                        return False
                    bad = sum(1 for ch in decoded
                              if ord(ch) < 32 and ch not in "\t\r\n\x0b\x0c")
                    return (bad / max(len(decoded), 1)) < 0.01

                def _finish_read(data: bytes, payload: dict) -> Any:
                    payload["size"] = len(data)
                    src = remote_path or path or ""
                    # Decide the resolved view for this specific result —
                    # 'auto' needs the sniff; everything else is literal.
                    resolved_view = eff_view
                    if resolved_view == "auto":
                        resolved_view = ("text" if _sniff_is_text(data, src)
                                         else "hex")
                    payload["view"] = resolved_view
                    want_hex = resolved_view in ("hex", "both", "ascii")
                    want_ascii = resolved_view in ("ascii", "both")
                    want_text = resolved_view in ("text", "both")
                    if want_hex:
                        payload["hex"] = data.hex()
                    if want_ascii:
                        payload["ascii"] = _ascii(data)
                    if want_text:
                        text_data = data
                        if len(text_data) > _TEXT_CAP:
                            payload["text_truncated"] = True
                            payload["text_note"] = (
                                f"text preview capped at {_TEXT_CAP} "
                                "bytes — use offset=/length= ranged reads "
                                "for the rest")
                            text_data = text_data[:_TEXT_CAP]
                        # 'text' mode refuses binary — forcing text on a
                        # byte stream with NULs would hand back a mangled
                        # payload. 'auto'-resolved-to-text and 'both' skip
                        # this gate (auto already sniffed; both deliberately
                        # also emits hex so partial decode is harmless).
                        if (resolved_view == "text"
                                and view == "text"
                                and not _sniff_is_text(data, src)):
                            return _j({"ok": False, "kind": "not_text",
                                       "error": ("read view='text': content "
                                                 "does not sniff as text "
                                                 "(binary / high replacement "
                                                 "rate). Use view='hex' or "
                                                 "view='both'."),
                                       "size": len(data),
                                       "hint": "view='both' returns hex "
                                               "and attempts text"})
                        payload["text"] = text_data.decode(
                            "utf-8", errors="replace")
                    if decode:
                        from ..conversions import ConversionError as _CvE
                        from ..conversions import decode_buffer as _d_buf
                        try:
                            decoded = _d_buf(data, decode)
                        except _CvE as exc:
                            return _j({"ok": False, "kind": exc.kind,
                                       "error": str(exc),
                                       "hint": getattr(exc, "hint", "")})
                        payload["values"] = decoded["values"]
                        payload["layout"] = decoded["layout"]
                        if decoded.get("truncated"):
                            payload["truncated"] = True
                        if decoded.get("remainder_hex"):
                            payload["remainder_hex"] = \
                                decoded["remainder_hex"]
                    return _j(payload)

                if (side or "").lower() == "orchestrator":
                    # read_artifact semantics: a bare 64-hex sha256 (or the
                    # sha256 kwarg) resolves into spill_dir; a path is
                    # contained to artifacts_dir / spill_dir like
                    # grep_artifact. No target contact.
                    target = remote_path or path or local_path
                    sha_val = sha256 or (
                        target if _re.fullmatch(r"[0-9a-fA-F]{64}",
                                                target or "") else "")
                    if sha_val:
                        from .._spill import read_page as _read_page
                        ask = dict(offset=off, length=want_len,
                                   budget=ctx.cfg.mcp_max_bytes(),
                                   max_bytes=max_bytes, verbosity=verbosity)
                        try:
                            return _read_page(sha_val.lower(),
                                              ctx.cfg.spill_dir(), **ask)
                        except FileNotFoundError:
                            # whole-store lookup — dumps/ingested
                            # payloads carry their content sha too, not
                            # just spill/.
                            hit = await _art_index.find_artifact_by_sha_async(
                                ctx.cfg, sha_val, ledger=ctx.ledger)
                            if hit is None:
                                return _j({
                                    "ok": False,
                                    "kind": "artifact_missing",
                                    "error": f"no artifact with sha256 "
                                             f"{sha_val[:12]}... in "
                                             "spill/, dumps/, or "
                                             "ingested/",
                                    "hint": "file_manage(action="
                                            "'list_artifacts') to see "
                                            "what's on disk"})
                            return _read_page(hit[1], ctx.cfg.spill_dir(),
                                              path=_P(hit[0]), **ask)
                        except ValueError as exc:
                            return _j({"ok": False, "kind": "bad_arg",
                                       "error": str(exc)})
                    if not target:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": "read side='orchestrator': "
                                            "pass sha256= or remote_path="
                                            "<file under artifacts/>"})
                    from .._artifacts import resolve_artifact_path
                    p = resolve_artifact_path(ctx.cfg, target)
                    if p is None:
                        return _j({"ok": False, "kind": "bad_arg",
                                   "error": f"read side='orchestrator': "
                                            f"{target!r} is outside "
                                            "artifacts_dir",
                                   "hint": "orchestrator-side reads are "
                                           "limited to files under "
                                           "artifacts/ (or the spill "
                                           "dir); pass sha256 for spill "
                                           "artifacts"})
                    if not p.is_file():
                        return _j({"ok": False, "kind": "not_found",
                                   "error": f"read side='orchestrator': "
                                            f"{target!r} is not a file"})
                    total = p.stat().st_size
                    want = min(want_len if want_len > 0 else total - off,
                               total - off, READ_CAP)
                    with p.open("rb") as fh:
                        fh.seek(off)
                        data = fh.read(max(0, want))
                    payload: dict[str, Any] = {
                        "path": str(p), "offset": off, "side": "orchestrator",
                        "total_size": total,
                        "sha256": await _art_index.hash_artifact_async(
                            p, ledger=ctx.ledger)}
                    if off + len(data) < total:
                        payload["truncated"] = True
                        payload["next_offset"] = off + len(data)
                    return _finish_read(data, payload)

                target = remote_path or path
                if not target:
                    from .._envelope.build import sanitize_received_args
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "file_manage read: remote_path/path "
                                        "arrived empty — if you sent one, "
                                        "the param was stripped in transit",
                               "received_args": sanitize_received_args({
                                   "remote_path": remote_path, "path": path,
                                   "offset": offset, "length": length,
                                   "action": action}),
                               "hint": "e.g. remote_path=r'C:\\Temp\\x.bin' "
                                       "with offset=/length= for a ranged "
                                       "read; side='orchestrator' reads a "
                                       "local artifact instead"})
                # length=0 means "to EOF" — probe the size so the inline
                # cap stays honest; when the probe fails the cap still
                # bounds what we pull.
                total = 0
                if want_len > 0:
                    want = min(want_len, READ_CAP)
                else:
                    want = READ_CAP
                    try:
                        meta = await c.file_hash(target)
                        total = int(meta.get("size", 0) or 0)
                    except Exception:
                        total = 0
                    if total:
                        want = min(max(total - off, 0), READ_CAP)
                dl: dict[str, Any] = {}
                if want <= 0:
                    data = b""
                else:
                    import tempfile as _tf
                    fd, tmp = _tf.mkstemp(prefix="pry_read_",
                                          suffix=".bin")
                    os.close(fd)
                    try:
                        dl = await c.file_download(target, tmp,
                                                   offset=off,
                                                   length=want)
                        data = _P(tmp).read_bytes()
                    finally:
                        try:
                            os.unlink(tmp)
                        except OSError:
                            pass
                payload = {"path": target, "offset": off,
                           "side": "target"}
                if total:
                    payload["total_size"] = total
                    if off + len(data) < total:
                        payload["truncated"] = True
                        payload["next_offset"] = off + len(data)
                elif want_len > READ_CAP:
                    payload["truncated"] = True
                    payload["next_offset"] = off + len(data)
                if dl.get("sha256"):
                    payload["sha256"] = dl["sha256"]
                if dl.get("via_snapshot"):
                    payload["via_snapshot"] = True
                    payload["note"] = dl.get("note", "")
                return _finish_read(data, payload)
            if action == "dump_module":
                if kernel:
                    guard = await _require_driver(ctx, "file_manage",
                                                  "dump_module", name)
                    if guard: return _j(guard)
                if local_path:
                    dest = _art_index.local_file_target(
                        ctx.cfg, local_path, module)
                    if dest is None:
                        return _j(_outside_artifacts(action, local_path))
                    result = await c.file_dump_module(
                        pid, module, str(dest), quiesce=quiesce,
                        dump_type=dump_type, kernel=kernel)
                else:
                    try:
                        machine = ctx.session.machine_of(
                            ctx.session.resolve_view_name(name))
                    except Exception:  # noqa: BLE001 — only names a file
                        machine = ""
                    result = await _dump_defaulted(
                        c, ctx.cfg.artifacts_dir() / "dumps", machine,
                        pid=pid, module=module, quiesce=quiesce,
                        dump_type=dump_type, kernel=kernel)
                    dest = result["path"]
                result["ida_hint"] = ("open via ida_manage(action='open', path='" + str(dest) + "')")
                # per-section residency — incomplete sections are
                # named explicitly so a grep over zeroed PAGE/INIT bytes
                # can't be misread as "the section is empty".
                incomplete = [s["name"] for s in result.get("sections", [])
                              if not s.get("complete")]
                if incomplete:
                    result.setdefault("warnings", []).append(
                        "partial sections (tail reads as zeros): "
                        + ", ".join(incomplete))
                # auto-breadcrumb: register the dumped binary in the KB
                # so a peer's about(alias=module) will surface this dump. Best
                # effort — a hashing/DB failure never fails the dump itself.
                try:
                    await _register_dump_async(ctx, str(dest), module,
                                               kernel)
                except Exception as _exc:  # pragma: no cover - defensive
                    log.debug("dump_module breadcrumb dropped: %s", _exc)
                return _j(result)
            if action == "hash":
                return _j(await c.file_hash(remote_path or path))
            if action == "tail":
                target = remote_path or path
                if not target:
                    from .._envelope.build import sanitize_received_args
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "file_manage tail: remote_path/path "
                                        "arrived empty — if you sent one, "
                                        "the param was stripped in transit",
                               "received_args": sanitize_received_args({
                                   "remote_path": remote_path, "path": path,
                                   "bytes": bytes, "action": action}),
                               "hint": "e.g. remote_path=r'C:\\Users\\Public\\Desktop\\pry_kernel.log'"})
                return _j(await c.file_tail(target, bytes_wanted=int(bytes),
                                            line_align=line_align))
            if action in ("search", "wait"):
                target, bad = _one_remote_path(action, remote_path, path)
                if bad:
                    return _j(bad)
                if action == "wait":
                    return _j(await _remote_text.wait(
                        c, target, pattern, timeout_s=timeout_s,
                        from_offset=from_offset, gone=gone))
                # context= and max_matches= are shared with grep_artifact,
                # whose defaults differ: only what the caller sent counts.
                sent = _raw_call_args("file_manage")
                asked = max_matches if "max_matches" in sent else limit
                keep = asked if asked > 0 else _remote_text.SEARCH_MATCHES
                global_cap = ctx.cfg.mcp_max_items()
                capped = 0 < global_cap < keep
                if capped:
                    keep = global_cap
                found = await _remote_text.search(
                    c, target, pattern,
                    context=int(context) if "context" in sent else 0,
                    keep=keep, tail_bytes=tail_bytes)
                if found.get("ok") is False:
                    return _j(found)
                cut_off = found["extras"]["match_total"] > len(found["rows"])
                if capped and cut_off:
                    found["warnings"].append(
                        f"max_matches is capped at {global_cap} here: narrow "
                        "the pattern to see older matches")
                env = _list_envelope(
                    found["rows"], tool="file_manage", action="search",
                    limit=limit or len(found["rows"]), offset=offset,
                    cursor=cursor, fields=fields or (), filter=filter,
                    summary=summary, global_cap=global_cap,
                    extras=found["extras"], warnings=found["warnings"])
                if cut_off:
                    env["summary"]["truncated"] = True
                env["coverage"] = found["coverage"]
                return _j(env)
            if action == "follow_start":
                return _j(await _follow_start(
                    ctx, c, remote_path or path,
                    from_offset=from_offset,
                    initial_tail_bytes=initial_tail_bytes,
                    poll_interval_ms=poll_interval_ms,
                    max_chunk_bytes=max_chunk_bytes,
                    line_align=line_align,
                    follow_rotation=follow_rotation,
                    duration_s=duration_s,
                    max_bytes=max_bytes,
                    ring_cap=ring_cap))
            if action == "follow_poll":
                return _j(_follow_poll(ctx, follow_id, from_seq=from_seq))
            if action == "follow_stop":
                return _j(await _follow_stop(ctx, follow_id))
            if action == "follow_list":
                return _j(_follow_list(ctx))
            if action == "list_dir":
                # NOTE: this walks the REMOTE target VM's filesystem via the
                # agent's file_list_dir RPC — NOT the orchestrator-side
                # artifacts directory. For orchestrator-side artifacts
                # (auto-spilled tool responses) use
                # file_manage(action='list_artifacts') instead.
                target, bad = _one_remote_path("list_dir", remote_path, path)
                if bad:
                    return _j(bad)
                page_len = resolve_limit(
                    "file_manage", "list_dir", limit,
                    default_limit=_LIST_DIR_PAGE,
                    global_cap=ctx.cfg.mcp_max_items())
                start = max(0, int(offset)) or decode_cursor(cursor)
                # Paging past the usual cap asks the agent for more.
                cap = max(_LIST_DIR_CAP, start + page_len + 1)
                entries = await c.file_list_dir(target, recursive,
                                                max_entries=cap)
                cut = len(entries) >= cap
                env = _list_envelope(
                    entries, tool="file_manage", action="list_dir",
                    items_key="entries", limit=page_len, offset=start,
                    fields=fields or (), filter=filter, summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    extras={"truncated_agent": True} if cut else None,
                    warnings=[
                        f"listing stopped at the agent's {cap}-entry cap: "
                        "more entries exist, and item_total / filter= cover "
                        f"only the first {cap}. To read past it, follow "
                        "next_cursor or raise offset= (without filter=), or "
                        "list a subdirectory"
                    ] if cut else (),
                )
                if cut:
                    env["summary"]["truncated"] = True
                env["coverage"] = (
                    _coverage("enumeration", "partial", "agent_entry_cap")
                    if cut else _coverage("enumeration", "complete"))
                return _j(env)
            if action == "delete":
                # remote_path is the documented key (key_args above, and what
                # upload/write/read take); path is kept as an alias. Reading
                # only `path` sent an EMPTY path to the agent for a
                # remote_path= call, which failed as a baffling
                # "MoveFile(trash) (3)".
                target = (remote_path or path or "").strip()
                if not target:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "delete: remote_path=<target file> "
                                        "is required",
                               "hint": "file_manage(action='delete', "
                                       "remote_path='C:\\\\Temp\\\\x.exe')"})
                return _j(await c.file_delete(target, no_trash))
            if action == "grep_artifact":
                import re as _re
                from pathlib import Path as _P
                target = local_path or path or remote_path or sha256
                if not target or not pattern:
                    return _j({"ok": False,
                                "error": "grep_artifact: path + pattern required",
                                "hint": "path is an ORCHESTRATOR-SIDE artifact path "
                                        "(under artifacts/) OR a bare 64-char sha256 "
                                        "for a spilled artifact; pattern is a Python regex"})
                # accept a bare 64-hex sha256 and resolve it to the
                # spilled artifact path via the same helper `read_artifact`
                # uses. Falls through to the existing path-resolution logic
                # for actual filesystem paths.
                p = None
                if isinstance(target, str) and _re.fullmatch(r"[0-9a-fA-F]{64}", target):
                    try:
                        from .._spill import _resolve_by_sha
                        p = _resolve_by_sha(target.lower(), ctx.cfg.spill_dir())
                    except FileNotFoundError:
                        # whole-store lookup — a dumps/ingested
                        # artifact is greppable by content sha too.
                        hit = await _art_index.find_artifact_by_sha_async(
                            ctx.cfg, target, ledger=ctx.ledger)
                        if hit is None:
                            return _j({"ok": False, "kind": "artifact_missing",
                                        "error": f"grep_artifact: no artifact for "
                                                 f"sha256 {target[:12]}...",
                                        "hint": "file_manage(action='list_artifacts') to "
                                                "see what's on disk"})
                        p = _P(hit[0])
                    except ValueError as exc:
                        return _j({"ok": False, "kind": "bad_arg",
                                    "error": f"grep_artifact: {exc}"})
                if p is None:
                    from .._artifacts import resolve_artifact_path
                    p = resolve_artifact_path(ctx.cfg, target)
                    if p is None:
                        return _j({"ok": False,
                                    "error": f"grep_artifact: {target!r} is outside artifacts_dir",
                                    "hint": "server-side grep is limited to files under "
                                            "artifacts/ (or the configured spill dir); "
                                            "use a bare 64-char sha256 to reach a "
                                            "spilled response artifact"})
                if not p.exists():
                    return _j({"ok": False, "error": f"file not found: {target}"})
                try:
                    _re.compile(pattern)
                except _re.error as exc:
                    return _j({"ok": False, "error": f"bad regex: {exc}"})
                try:
                    hits = await asyncio.to_thread(_grep_file, p, pattern,
                                                   int(context))
                except OSError as exc:
                    return _j({"ok": False, "error": f"read failed: {exc}"})
                # Layer 3: unified list envelope. `max_matches` aliases
                # to `limit`; slicing/filter/summary flow through apply_page_opts.
                eff_limit = limit or max_matches
                return _j(_list_envelope(
                    hits, tool="file_manage", action="grep_artifact",
                    kind="grep",
                    limit=eff_limit, offset=offset,
                    fields=fields or (),
                    filter=filter,
                    summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    extras={"path": str(p), "pattern": pattern},
                ))
            if action == "read_artifact":
                # auto-spill: fetch a spilled response payload back.
                # read_page dispatches on the on-disk extension (bytes /
                # rows / listing lines) and cuts the answer to the budget:
                # it is never spilled a second time.
                from .._spill import read_page as _read_page
                if not sha256:
                    from .._envelope.build import sanitize_received_args
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "read_artifact: sha256 arrived empty — "
                                        "if you sent one, the param was "
                                        "stripped in transit",
                               "received_args": sanitize_received_args({
                                   "sha256": sha256, "offset": offset,
                                   "length": length, "action": action}),
                               "hint": "the sha256 lives in env.artifact.sha256 "
                                       "of the response that spilled"})
                spill_dir = ctx.cfg.spill_dir()
                ask = dict(
                    offset=offset, length=length, page=page,
                    page_size=page_size, tail_lines=tail_lines,
                    tail_bytes=tail_bytes, budget=ctx.cfg.mcp_max_bytes(),
                    max_bytes=max_bytes, verbosity=verbosity)
                try:
                    return _read_page(sha256, spill_dir, **ask)
                except FileNotFoundError:
                    # the caller may hold a dumps/ingested artifact's
                    # sha — the store index covers those too, not just spill/.
                    hit = await _art_index.find_artifact_by_sha_async(
                        ctx.cfg, sha256, ledger=ctx.ledger)
                    if hit is None:
                        return _j({"ok": False, "kind": "artifact_missing",
                                   "error": f"read_artifact: no artifact for "
                                            f"sha256 {sha256[:12]}...",
                                   "hint": "the artifact expired or was never "
                                           "spilled; re-run the source tool, "
                                           "or file_manage(action="
                                           "'list_artifacts') to browse"})
                    return _read_page(hit[1], spill_dir, path=Path(hit[0]),
                                      **ask)
                except ValueError as exc:
                    return _j({"ok": False, "kind": "bad_arg", "error": str(exc)})
            if action == "yara":
                from ...yara import (
                    ENGINE_FALLBACK,
                    INSTALL_HINT,
                    resolve_engine,
                    yara_scan_remote_file,
                )

                # Rule text first: "which engine can run this?" is a
                # question about the rule, so a missing rule is a bad_arg
                # and not an availability verdict.
                rule_src = rule
                if not rule_src and rule_path:
                    # Containment, same rule as grep_artifact /
                    # read_artifact: a rule file is read from the
                    # artifacts store, never from an arbitrary path on
                    # the orchestrator host. The MCP caller does not get
                    # to turn "scan with my rule" into "read me any
                    # local file" (compile errors echo the rule text
                    # back, which makes it a read primitive).
                    from .._artifacts import resolve_artifact_path as _rap
                    rp = _rap(ctx.cfg, rule_path)
                    if rp is None or not rp.is_file():
                        return _j({
                            "ok": False, "kind": "bad_arg",
                            "error": (f"yara: rule_path {rule_path!r} is "
                                      "not a readable file under "
                                      "artifacts/"),
                            "hint": ("put the .yar under artifacts/ (or "
                                     "file_manage(action='ingest', "
                                     "local_path=…) it there) and pass "
                                     "the artifacts-relative path, or "
                                     "pass the rule text in rule=")})
                    try:
                        rule_src = rp.read_text(encoding="utf-8")
                    except OSError as exc:
                        return _j({"ok": False, "kind": "read_failed",
                                   "error": f"yara: rule_path: {exc}"})
                if not rule_src:
                    return _j({"ok": False, "kind": "bad_arg",
                               "error": "yara requires 'rule' or 'rule_path'"})
                # A missing optional dependency is `unavailable`, never
                # `internal`/`unknown` — same shape as driver_absent. The
                # hex-pattern fallback keeps the capability reachable on a
                # stock install; when it cannot evaluate the rule the
                # refusal says exactly why and how to fix it. A rule that
                # is simply WRONG is `bad_rule` (-> bad_arg), not an
                # availability verdict, and is caught before the file is
                # pulled across the wire.
                engine, why, kind = await asyncio.to_thread(resolve_engine,
                                                            rule_src)
                if not engine and kind == "bad_rule":
                    return _j({"ok": False, "kind": "bad_rule",
                               "error": f"yara: {why}",
                               "hint": "fix the rule text; no install "
                                       "changes this"})
                if not engine:
                    return _j({"ok": False, "kind": "yara_absent",
                               "error": f"no YARA engine can run this rule: "
                                        f"{why}",
                               "hint": INSTALL_HINT})
                matches, scan_error = await yara_scan_remote_file(c, remote_path or path,
                                                                  rule_src,
                                                                  ctx.cfg.artifacts_dir())
                if scan_error:
                    return _j({"ok": False, "kind": "read_failed",
                               "error": scan_error})
                engine_note = {"engine": engine}
                if engine == ENGINE_FALLBACK:
                    engine_note["note"] = (
                        "served by pry's hex-byte-pattern fallback, not "
                        "yara-python — byte patterns and the "
                        "any/all/N-of-them conditions only")
                if not matches:
                    # A clean scan is an answer, not a finding — filing
                    # "0 rule match(es)" rows buried the real hits.
                    return _j({"ok": True, "matches": [], "count": 0,
                               **engine_note})
                cid = current_client_id()
                sid = ctx.get_current_session_id(cid) or ctx.ledger.start_session(
                    ctx.session.cfg.target_endpoint)
                if not ctx.get_current_session_id(cid):
                    ctx.set_current_session_id(cid, sid)
                fid = ctx.ledger.record(sid, "warning",
                                        f"yara: {remote_path or path}",
                                        f"{len(matches)} rule match(es)",
                                        agent_id=cid)
                ctx.ledger.add_evidence(fid, "yara_matches", _j(matches))
                return _j({"ok": True, "matches": matches,
                           "count": len(matches), "finding_id": fid,
                           **engine_note})
            return _unknown_action("file_manage", action, FILE_ACTIONS, _FILE_ACTION_HELP)

        return await _guard(ctx, "file_manage", action, args, run)
