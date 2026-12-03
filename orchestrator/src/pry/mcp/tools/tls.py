"""TLS plaintext-capture tool registration for the pry MCP server.

``tls_manage`` — observe-only TLS plaintext capture. ``install`` plants a
detour in a target process's TLS library (schannel / openssl / nss, or an
explicit ``module!export`` / VA) that copies plaintext on read and write.
The agent queues the copies; ``stream`` and ``http`` drain them. Hooks
never alter traffic: only ``TLS_HOOK_OBSERVE`` is honored.

Umagent-only: hook installation is a user-mode operation against TLS
libraries loaded into user processes. The ``.kernel`` suffix on ``name=``
is rejected with ``kind='bad_arg'`` before any gRPC fires.

``install`` and ``remove`` are ACTUATORS: double-gated by
``security.allow_tls_capture`` (default false) + the standard
``_check_actuator_trust`` path via the capability registry. Writing a
detour into another process is lab-only.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import re

from .common import *  # noqa: F401,F403 — closures rely on module-scope helpers
from .context import Context
from .._coverage import coverage as _coverage


TLS_ACTIONS = ["install", "remove", "list", "stream", "http", "actions"]

_TLS_PACKS = ("schannel", "openssl", "nss")
_TLS_PREVIEW_CHARS = 256
_CRLFCRLF = b"\r\n\r\n"
_REQ_LINE = re.compile(r"^[A-Z]{3,10} \S+ HTTP/\d(?:\.\d)?$")
_RESP_LINE = re.compile(r"^HTTP/\d(?:\.\d)? \d{3}(?: |$)")
_VA_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")


_TLS_ACTION_HELP = {
    "actions": {"one_liner": "this list — per-verb help",
                "key_args": "none",
                "example": "tls_manage(action='actions')"},
    "install": {
        "one_liner": ("install an observe-only plaintext hook in a process's "
                      "TLS library (pack is schannel, openssl or nss; or '' "
                      "with an explicit target) — ACTUATOR, gated by "
                      "security.allow_tls_capture"),
        "key_args": "pid, pack, target, max_capture_bytes",
        "example": ("tls_manage(action='install', pid=4312, "
                    "pack='openssl', max_capture_bytes=4096)"),
    },
    "remove": {
        "one_liner": ("remove one hook — ACTUATOR, gated by "
                      "security.allow_tls_capture"),
        "key_args": "hook_id",
        "example": "tls_manage(action='remove', hook_id=3)",
    },
    "list": {
        "one_liner": ("installed hooks with capture counters "
                      "(pid=0 for every process)"),
        "key_args": "pid, limit, offset, fields, filter, summary, verbosity",
        "example": "tls_manage(action='list')",
    },
    "stream": {
        "one_liner": ("drain captured plaintext records newer than since_seq "
                      "(printable preview + captured_b64)"),
        "key_args": "hook_id (0 = all), since_seq, limit, verbosity",
        "example": "tls_manage(action='stream', hook_id=3, since_seq=0, limit=64)",
    },
    "http": {
        "one_liner": ("reassemble drained plaintext into HTTP request/response "
                      "pairs; as_har=True returns a HAR 1.2 skeleton"),
        "key_args": "hook_id (0 = all), since_seq, limit, as_har",
        "example": "tls_manage(action='http', hook_id=3, as_har=True)",
    },
}


def _tls_gate_refused() -> dict:
    """Envelope for the ``security.allow_tls_capture`` refusal."""
    return {
        "ok": False, "kind": "not_allowed",
        "error": "tls install/remove disabled by security.allow_tls_capture",
        "hint": ("enable only on a lab target you may instrument; this "
                 "writes into another process"),
    }


def _is_kernel_name(name: str) -> bool:
    """``.kernel`` suffix on ``name=`` means "pin to the driver view".
    tls_manage is umagent-only — reject explicit kernel pins with a
    clear hint (see ``_kernel_pin_can_route`` for the fix-05 escape)."""
    n = (name or "").strip().lower()
    return n.endswith(".kernel") or n == "kernel"


def _kernel_pin_can_route(ctx, name: str) -> bool:
    """Fix-05 follow-up: an explicit ``.kernel`` pin is let through when
    the targeted view's linked sibling (its ``AgentClient.fallback`` —
    the same-machine ``.user`` view) is connected and routing.auto_fallback
    is on. The call then reaches the client-level UNIMPLEMENTED fallback
    and the envelope reports ``routed_via``; when either condition fails
    the umagent-only refusal stands."""
    try:
        c = ctx.session.clients.get(ctx.session.resolve_view_name(name))
        if c is None or getattr(c, "fallback", None) is None:
            return False
        if not bool(getattr(c, "auto_fallback", True)):
            return False
        return bool(getattr(getattr(ctx.cfg, "routing", None),
                            "auto_fallback", True))
    except Exception:  # noqa: BLE001 — a guard must never crash the call
        return False


def _tls_int(v: object) -> int:
    """Coerce to int, 0 on anything that is not an integer."""
    try:
        return int(v or 0)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return 0


def _tls_parse_va(target: str) -> int | None:
    """``'0x7ff6…'`` / plain decimal -> absolute VA; anything else (a
    ``module!export`` name) -> ``None`` so the caller sends it as a symbol."""
    t = (target or "").strip()
    if not _VA_RE.match(t):
        return None
    return int(t, 16) if t[:2].lower() == "0x" else int(t, 10)


def _tls_b64_bytes(s: object) -> bytes:
    """Best-effort base64 decode. Empty bytes on anything malformed."""
    try:
        return base64.b64decode(s or "", validate=True)  # type: ignore[arg-type]
    except (binascii.Error, TypeError, ValueError):
        return b""


def _tls_preview(raw: bytes) -> str:
    """Short printable view of captured plaintext (latin-1, non-printables
    replaced by '.'). Never raises."""
    text = raw[:_TLS_PREVIEW_CHARS].decode("latin-1", "replace")
    return "".join(ch if (ch.isprintable() or ch in "\r\n\t") else "."
                   for ch in text)


def _tls_record_row(r: dict, *, verbosity: str) -> dict:
    """Project one drained capture record. ``compact`` drops the raw
    ``captured_b64``; the printable ``preview`` is always kept."""
    raw = _tls_b64_bytes(r.get("captured_b64"))
    row = {
        "seq": _tls_int(r.get("seq")),
        "hook_id": _tls_int(r.get("hook_id")),
        "pid": _tls_int(r.get("pid")),
        "tid": _tls_int(r.get("tid")),
        "direction": str(r.get("direction") or ""),
        "byte_len": _tls_int(r.get("byte_len")),
        "truncated": bool(r.get("truncated", False)),
        "preview": _tls_preview(raw),
    }
    if verbosity != "compact":
        row["captured_b64"] = str(r.get("captured_b64") or "")
    return row


def _tls_list_row(h: dict, *, verbosity: str) -> dict:
    """Project one installed-hook row. ``compact`` drops VA and mode."""
    row = {
        "hook_id": _tls_int(h.get("hook_id")),
        "pid": _tls_int(h.get("pid")),
        "symbol": str(h.get("symbol") or ""),
        "pack": str(h.get("pack") or ""),
        "captures": _tls_int(h.get("captures")),
        "active": bool(h.get("active", False)),
    }
    if verbosity != "compact":
        row["va"] = _tls_int(h.get("va"))
        row["mode"] = str(h.get("mode") or "")
    return row


def _tls_parse_segment(buf: bytes, spans: list[tuple[int, int]],
                       direction: str, hook_id: int, tid: int,
                       cut: bool, out: list[dict]) -> None:
    """Split one contiguous plaintext run into HTTP messages.

    ``spans`` maps byte offsets to the capture ``seq`` that supplied them
    (sorted ``(start_offset, seq)``). ``cut`` is True when the run ends at
    a capture truncation: the tail is then incomplete by definition.
    Parsing stops at the first thing that is not HTTP framing.
    """
    starts = [s for s, _ in spans]

    def seq_at(off: int) -> int:
        i = bisect.bisect_right(starts, off) - 1
        return spans[i][1] if i >= 0 else 0

    n = len(buf)
    pos = 0
    while pos < n:
        idx = buf.find(_CRLFCRLF, pos)
        if idx < 0:
            break  # head not complete yet (or cut); keep no fragment
        lines = buf[pos:idx].decode("latin-1").split("\r\n")
        start = lines[0]
        if not (_REQ_LINE.match(start) or _RESP_LINE.match(start)):
            break  # not HTTP framing — stop trusting this run
        headers: dict[str, str] = {}
        for ln in lines[1:]:
            k, sep, v = ln.partition(":")
            if sep:
                headers[k.strip()] = v.strip()
        lower = {k.lower(): v for k, v in headers.items()}
        is_resp = start.startswith("HTTP/")
        status = start.split(" ")[1] if is_resp and " " in start else ""
        body_start = idx + len(_CRLFCRLF)
        cl = lower.get("content-length", "")
        if status[:1] == "1" or status in ("204", "304"):
            want: int | None = 0          # no body by definition
        elif cl.isdigit():
            want = int(cl)
        elif "chunked" in lower.get("transfer-encoding", "").lower():
            want = None                   # chunked: best effort, rest of run
        elif is_resp:
            want = None                   # close-delimited: rest of run
        else:
            want = 0                      # request without a body
        if want is None:
            end = n
            body_bytes = buf[body_start:end]
            incomplete = cut
        else:
            end = min(n, body_start + want)
            body_bytes = buf[body_start:end]
            incomplete = len(body_bytes) < want
        out.append({
            "direction": direction,
            "hook_id": hook_id,
            "tid": tid,
            "seq": seq_at(pos),
            "start_line": start,
            "headers": headers,
            "body": body_bytes.decode("latin-1"),
            "bytes_len": end - pos,
            "truncated": bool(incomplete),
        })
        pos = end
        if want is None:
            break


def _tls_http_reassemble(records: list[dict]) -> list[dict]:
    """Rebuild HTTP messages from drained capture records.

    Records are grouped by ``(hook_id, tid, direction)`` and ordered by
    ``seq``; their decoded bytes are concatenated and framed by CRLFCRLF
    plus ``Content-Length``. A record flagged ``truncated`` leaves a hole
    in the byte stream, so the run is cut there and the message that
    straddles the cut is marked ``truncated``.

    Limitations: chunked bodies are not de-chunked (kept raw, to the end
    of the run); close-delimited responses take the rest of the run.
    Never raises: malformed records are skipped and a broken run is
    dropped at the first non-HTTP start line.
    """
    out: list[dict] = []
    try:
        groups: dict[tuple[int, int, str], list[dict]] = {}
        for r in records or []:
            if not isinstance(r, dict):
                continue
            key = (_tls_int(r.get("hook_id")), _tls_int(r.get("tid")),
                   str(r.get("direction") or ""))
            groups.setdefault(key, []).append(r)
        for (hook_id, tid, direction), grp in groups.items():
            grp.sort(key=lambda r: _tls_int(r.get("seq")))
            buf = bytearray()
            spans: list[tuple[int, int]] = []
            for r in grp:
                try:
                    raw = _tls_b64_bytes(r.get("captured_b64"))
                    if not raw and not r.get("truncated"):
                        continue
                    spans.append((len(buf), _tls_int(r.get("seq"))))
                    buf.extend(raw)
                    if r.get("truncated"):
                        # the stream has a hole after this record: parse
                        # what we have, then start a fresh run
                        _tls_parse_segment(bytes(buf), spans, direction,
                                           hook_id, tid, True, out)
                        buf = bytearray()
                        spans = []
                except Exception:  # one bad record must not sink the rest
                    continue
            if buf:
                _tls_parse_segment(bytes(buf), spans, direction,
                                   hook_id, tid, False, out)
    except Exception:
        pass
    out.sort(key=lambda m: m.get("seq", 0))
    return out


def _tls_pair_http(messages: list[dict]) -> list[dict]:
    """Pair requests with responses per ``(hook_id, tid)``, FIFO, in seq
    order. A response with no pending request becomes an orphan pair; a
    request with no response keeps ``response=None``. Direction is not
    used: a message is a response when its start line is ``HTTP/…``."""
    pairs: list[dict] = []
    pending: dict[tuple[int, int], list[dict]] = {}
    for m in sorted(messages or [], key=lambda m: _tls_int(m.get("seq"))):
        if not isinstance(m, dict):
            continue
        key = (_tls_int(m.get("hook_id")), _tls_int(m.get("tid")))
        if str(m.get("start_line") or "").startswith("HTTP/"):
            q = pending.get(key) or []
            if q:
                q.pop(0)["response"] = m
            else:
                pairs.append({"hook_id": key[0], "tid": key[1],
                              "request": None, "response": m})
        else:
            pair = {"hook_id": key[0], "tid": key[1],
                    "request": m, "response": None}
            pairs.append(pair)
            pending.setdefault(key, []).append(pair)
    return pairs


def _tls_har_entry(pair: dict) -> dict:
    """One HAR 1.2 entry from a request/response pair. Missing halves are
    emitted with empty / zero fields so the entry stays well-formed."""
    req = pair.get("request") or {}
    resp = pair.get("response") or {}

    line = str(req.get("start_line") or "")
    parts = line.split(" ")
    req_ok = bool(line) and bool(_REQ_LINE.match(line))
    method = parts[0] if req_ok else ""
    target = parts[1] if req_ok else ""
    http_ver = parts[2] if req_ok else ""
    req_headers = dict(req.get("headers") or {})
    host = ""
    for k, v in req_headers.items():
        if k.lower() == "host":
            host = v
            break
    if target.startswith("/") and host:
        url = f"https://{host}{target}"      # TLS-wrapped: scheme is https
    else:
        url = target                         # absolute-form or unknown
    req_body = str(req.get("body") or "")
    request = {
        "method": method,
        "url": url,
        "httpVersion": http_ver,
        "headers": [{"name": k, "value": v} for k, v in req_headers.items()],
        "queryString": [],
        "cookies": [],
        "headersSize": -1,
        "bodySize": len(req_body),
    }
    if req_body:
        ctype = next((v for k, v in req_headers.items()
                      if k.lower() == "content-type"), "")
        request["postData"] = {"mimeType": ctype, "text": req_body}

    rline = str(resp.get("start_line") or "")
    rparts = rline.split(" ", 2)
    status = _tls_int(rparts[1]) if len(rparts) > 1 and _RESP_LINE.match(rline) else 0
    status_text = rparts[2] if len(rparts) > 2 else ""
    resp_headers = dict(resp.get("headers") or {})
    resp_body = str(resp.get("body") or "")
    ctype_resp = next((v for k, v in resp_headers.items()
                       if k.lower() == "content-type"), "")
    response = {
        "status": status,
        "statusText": status_text,
        "httpVersion": rparts[0] if rparts and _RESP_LINE.match(rline) else "",
        "headers": [{"name": k, "value": v} for k, v in resp_headers.items()],
        "cookies": [],
        "content": {"size": len(resp_body), "mimeType": ctype_resp,
                    "text": resp_body},
        "redirectURL": "",
        "headersSize": -1,
        "bodySize": len(resp_body),
    }
    return {
        # Captures carry no wall-clock timestamp; HAR wants a string here.
        "startedDateTime": "",
        "time": 0,
        "request": request,
        "response": response,
        "cache": {},
        "timings": {"send": 0, "wait": 0, "receive": 0},
        "_hook_id": _tls_int(pair.get("hook_id")),
        "_tid": _tls_int(pair.get("tid")),
        "_truncated": bool((req.get("truncated") or resp.get("truncated"))),
    }


def _tls_to_har(pairs: list[dict]) -> dict:
    """Minimal HAR 1.2 document built from :func:`_tls_pair_http` output."""
    entries = []
    for p in pairs or []:
        if isinstance(p, dict):
            try:
                entries.append(_tls_har_entry(p))
            except Exception:
                continue
    return {"log": {
        "version": "1.2",
        "creator": {"name": "pry", "version": "tls-observe"},
        "entries": entries,
    }}


def register(mcp, ctx: Context) -> None:
    """Register the ``tls_manage`` tool on *mcp*, using *ctx* for state."""

    @mcp.tool(annotations=READONLY_FALSE, output_schema=None)
    async def tls_manage(action: Annotated[str, Field(
                              json_schema_extra={"enum": TLS_ACTIONS})],
                         pid: int = 0,
                         pack: str = "",
                         target: str = "",
                         max_capture_bytes: int = 0,
                         hook_id: int = 0,
                         since_seq: int = 0,
                         as_har: bool = False,
                         limit: int = 64,
                         offset: int = 0,
                         cursor: str = "",
                         fields: list[str] | None = None,
                         filter: str = "",
                         summary: bool = False,
                         verbosity: str = "normal",
                         name: str = "") -> str:
        """Observe-only TLS plaintext capture (umagent only). ``install``
        hooks a process's TLS library (pack=schannel|openssl|nss, or
        target='module!export' / '0x…' VA); ``remove`` drops one hook.
        Both are ACTUATORS gated by security.allow_tls_capture. ``list``
        shows hooks, ``stream`` drains captured plaintext records and
        ``http`` reassembles them into request/response pairs (as_har for
        HAR 1.2). Per-verb help: ``tls_manage(action='actions')``."""
        args = {"action": action, "name": name, "pid": pid,
                "hook_id": hook_id, "pack": pack, "target": target}

        async def run() -> Any:
            if action not in TLS_ACTIONS:
                return _unknown_action("tls_manage", action,
                                        TLS_ACTIONS, _TLS_ACTION_HELP)
            if action == "actions":
                return _actions_help("tls_manage", _TLS_ACTION_HELP)
            # umagent-only enforcement, same shape as net_manage —
            # including the fix-05 escape: a routable explicit .kernel
            # pin is dispatched so the client-level UNIMPLEMENTED
            # fallback can reroute it (the envelope reports routed_via).
            route_pin = _is_kernel_name(name) and \
                _kernel_pin_can_route(ctx, name)
            if _is_kernel_name(name) and not route_pin:
                return _j({
                    "ok": False, "kind": "bad_arg",
                    "error": ("tls_manage is umagent-only — TLS hooks are "
                              "installed by the user-mode agent"),
                    "hint": ("drop the '.kernel' suffix on name= (or "
                             "pass name='<machine>.user'); "
                             "target_manage(action='connect', "
                             "name='<machine>.user') if the view is not "
                             "yet connected"),
                })
            try:
                resolved = ctx.session.resolve_view_name(name)
            except Exception:
                resolved = name
            # fix-05: a routable explicit .kernel pin (route_pin) passes
            # through — bare / .user names keep this refusal.
            if _is_kernel_name(resolved) and not route_pin:
                return _j({
                    "ok": False, "kind": "no_target",
                    "error": ("tls_manage: no .user view connected on "
                              f"machine {resolved!r} — this surface is "
                              "umagent-only"),
                    "hint": ("connect umagent via "
                             "target_manage(action='connect', "
                             f"name='{resolved.rsplit('.', 1)[0]}.user')"),
                })
            c = ctx.session.require_client(name)
            verb = verbosity if verbosity in ("compact", "normal", "full") \
                   else "normal"

            if action == "install":
                # Actuator gate: writes a detour into another process.
                # _check_actuator_trust (via _guard) covers the machine
                # trust leg; this flag is the "do you even want this
                # surface" switch.
                if not getattr(ctx.cfg.security, "allow_tls_capture", False):
                    return _j(_tls_gate_refused())
                pack_l = str(pack or "").strip().lower()
                if pack_l not in ("",) + _TLS_PACKS:
                    return _j({
                        "ok": False, "kind": "bad_arg",
                        "error": ("install: pack must be schannel | openssl "
                                  "| nss, or '' with an explicit target"),
                    })
                if not int(pid or 0):
                    return _j({
                        "ok": False, "kind": "bad_arg",
                        "error": "install: pid= is required",
                    })
                tgt = str(target or "").strip()
                if not pack_l and not tgt:
                    return _j({
                        "ok": False, "kind": "bad_arg",
                        "error": ("install: pass pack= or an explicit "
                                  "target= ('module!export' or '0x…' VA)"),
                    })
                va = _tls_parse_va(tgt)
                res = await c.tls_install(
                    pid=int(pid or 0),
                    pack=pack_l,
                    target_symbol="" if va is not None else tgt,
                    target_va=int(va or 0),
                    max_capture_bytes=int(max_capture_bytes or 0),
                )
                return _j(res)

            if action == "remove":
                if not getattr(ctx.cfg.security, "allow_tls_capture", False):
                    return _j(_tls_gate_refused())
                if not int(hook_id or 0):
                    return _j({
                        "ok": False, "kind": "bad_arg",
                        "error": "remove: hook_id= is required (> 0)",
                    })
                res = await c.tls_remove(hook_id=int(hook_id))
                return _j({
                    "ok": bool(res.get("ok")),
                    "kind": ("tls_remove_failed" if not res.get("ok") else None),
                    "error": res.get("error", "") or "",
                    "hook_id": int(hook_id),
                })

            if action == "list":
                res = await c.tls_list(pid=int(pid or 0))
                if not res.get("ok"):
                    return _j(res)
                rows = [_tls_list_row(h, verbosity=verb)
                        for h in res.get("hooks", [])]
                env = _list_envelope(
                    rows, tool="tls_manage", action="list",
                    limit=limit, offset=offset, cursor=cursor,
                    fields=fields or (), filter=filter, summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                )
                env["coverage"] = _coverage("enumeration", "complete")
                return env

            if action == "stream":
                res = await c.tls_poll(hook_id=int(hook_id or 0),
                                       since_seq=int(since_seq or 0),
                                       limit=int(limit or 64))
                if not res.get("ok"):
                    return _j(res)
                rows = [_tls_record_row(r, verbosity=verb)
                        for r in res.get("records", [])]
                dropped = _tls_int(res.get("dropped"))
                env = _list_envelope(
                    rows, tool="tls_manage", action="stream",
                    limit=limit, offset=offset, cursor=cursor,
                    fields=fields or (), filter=filter, summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    extras={"last_seq": _tls_int(res.get("last_seq")),
                            "dropped": dropped},
                )
                env["coverage"] = (
                    _coverage("event-window", "partial", "records_dropped")
                    if dropped else _coverage("event-window", "complete"))
                return env

            if action == "http":
                res = await c.tls_poll(hook_id=int(hook_id or 0),
                                       since_seq=int(since_seq or 0),
                                       limit=int(limit or 64))
                if not res.get("ok"):
                    return _j(res)
                records = res.get("records", [])
                pairs = _tls_pair_http(_tls_http_reassemble(records))
                if as_har:
                    return _j(_tls_to_har(pairs))
                dropped = _tls_int(res.get("dropped"))
                env = _list_envelope(
                    pairs, tool="tls_manage", action="http",
                    limit=limit, offset=offset, cursor=cursor,
                    fields=fields or (), filter=filter, summary=summary,
                    global_cap=ctx.cfg.mcp_max_items(),
                    extras={"last_seq": _tls_int(res.get("last_seq")),
                            "dropped": dropped,
                            "records": len(records)},
                )
                env["coverage"] = (
                    _coverage("event-window", "partial", "records_dropped")
                    if dropped else _coverage("event-window", "complete"))
                return env

            return _unknown_action("tls_manage", action,
                                    TLS_ACTIONS, _TLS_ACTION_HELP)

        return await _guard(ctx, "tls_manage", action, args, run)
