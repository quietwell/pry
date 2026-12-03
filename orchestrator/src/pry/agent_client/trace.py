"""Trace client methods (proc_trace): one thin async wrapper per Trace RPC.

The agent serves ``pry.Trace`` (proto/pry.proto, section 3 of the proc_trace
contracts). Every wrapper returns plain dicts: ``OpStatus`` is flattened to
top-level ``ok`` / ``error`` / ``agent_kind``, int64/uint64 stay Python ints
(not the decimal strings MessageToDict would produce), bytes stay bytes.
Stream RPCs (Payload, Export) are async iterators of chunk dicts.

Two proto3 ``optional bool`` fields carry an explicit default: the contract says
``follow_children`` and ``match_existing`` are true when unset, so this client
always sets them (presence is what the server reads).
"""

from __future__ import annotations

from typing import Any, AsyncIterator

from ..generated import pry_pb2 as pb


def _is_repeated(field: Any) -> bool:
    rep = getattr(field, "is_repeated", None)        # protobuf >= 5.x
    if rep is None:
        rep = getattr(field, "label", 1) == 3        # LABEL_REPEATED
    return bool(rep)


def trace_msg_dict(msg: Any) -> dict[str, Any]:
    """Recursively convert a Trace proto message to plain Python values.

    Scalars keep their Python type (so int64/uint64 stay ``int`` and bytes stay
    ``bytes``); map fields become dicts; nested messages recurse. ``status``
    fields are left as nested dicts here and flattened by :func:`_flat_status`."""
    out: dict[str, Any] = {}
    for f in msg.DESCRIPTOR.fields:
        value = getattr(msg, f.name)
        if f.message_type is not None and f.message_type.GetOptions().map_entry:
            out[f.name] = {str(k): v for k, v in value.items()}
        elif _is_repeated(f):
            if f.message_type is not None:
                out[f.name] = [trace_msg_dict(item) for item in value]
            else:
                out[f.name] = list(value)
        elif f.message_type is not None:
            out[f.name] = trace_msg_dict(value)
        else:
            out[f.name] = value
    return out


def _flat_status(d: dict[str, Any]) -> dict[str, Any]:
    """Pop the nested OpStatus into top-level ``ok`` / ``error`` / ``agent_kind``.

    ``agent_kind`` (not ``kind``) keeps the agent's slug apart from the
    orchestrator's own error ``kind`` vocabulary."""
    st = d.pop("status", None) or {}
    d["ok"] = bool(st.get("ok"))
    d["error"] = str(st.get("error") or "")
    d["agent_kind"] = str(st.get("kind") or "")
    d["errno_code"] = int(st.get("errno_code") or 0)
    return d


def _op_status(msg: Any) -> dict[str, Any]:
    """A bare OpStatus reply (ProfileSet, ProfileDelete) as the same flat shape."""
    return {"ok": bool(msg.ok), "error": str(msg.error), "agent_kind": str(msg.kind),
            "errno_code": int(msg.errno_code)}


def _filter_msg(spec: dict[str, Any] | None) -> Any:
    f = pb.TraceFilter()
    if not spec:
        return f
    for key in ("classes", "ops", "path_globs", "path_excludes", "results"):
        getattr(f, key).extend([str(x) for x in (spec.get(key) or [])])
    for key in ("pids", "tids"):
        getattr(f, key).extend([int(x) for x in (spec.get(key) or [])])
    for key in ("from_seq", "to_seq", "from_time", "to_time"):
        if spec.get(key):
            setattr(f, key, int(spec[key]))
    if spec.get("text"):
        f.text = str(spec["text"])
    return f


def profile_msg(p: dict[str, Any]) -> Any:
    """A profile dict (name, rules, collapse_window_ms, dedupe_keys) as TraceProfile."""
    msg = pb.TraceProfile(name=str(p.get("name") or ""),
                          builtin=bool(p.get("builtin")),
                          collapse_window_ms=int(p.get("collapse_window_ms") or 0))
    msg.dedupe_keys.extend([str(k) for k in (p.get("dedupe_keys") or [])])
    for r in p.get("rules") or []:
        rule = msg.rules.add(action=str(r.get("action") or ""),
                             cls=str(r.get("cls") or ""),
                             path_glob=str(r.get("path_glob") or ""),
                             result=str(r.get("result") or ""),
                             reason=str(r.get("reason") or ""))
        rule.ops.extend([str(o) for o in (r.get("ops") or [])])
    return msg


def _chunk_dict(chunk: Any) -> dict[str, Any]:
    """One stream chunk. ``ok`` is None unless the chunk carries a status (the
    contract sends status on the first chunk and on error chunks only)."""
    out: dict[str, Any] = {"data": bytes(chunk.data), "offset": int(chunk.offset),
                           "eof": bool(chunk.eof), "name": str(chunk.name),
                           "ok": None, "error": "", "agent_kind": ""}
    if chunk.HasField("status"):
        out["ok"] = bool(chunk.status.ok)
        out["error"] = str(chunk.status.error)
        out["agent_kind"] = str(chunk.status.kind)
    return out


def _absent() -> dict[str, Any]:
    return {"ok": False, "kind": "agent_version", "error": "trace: older agent (Trace service missing)",
            "hint": "rebuild and redeploy the agent with the proc_trace service"}


class TraceMixin:
    # ----------------------------------------------------------------- Trace ----

    async def trace_start(self, *, image_globs: Any = (), pids: Any = (),
                          classes: Any = (), follow_children: bool = True,
                          match_existing: bool = True, lease_ms: int = 0,
                          ring_mib: int = 0, max_events: int = 0, max_bytes: int = 0,
                          retention_days: int = 0, label: str = "",
                          options: dict[str, str] | None = None) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        req = pb.TraceStartRequest(
            image_globs=[str(g) for g in image_globs],
            pids=[int(p) for p in pids],
            classes=[str(c) for c in classes],
            lease_ms=int(lease_ms), ring_mib=int(ring_mib),
            max_events=int(max_events), max_bytes=int(max_bytes),
            retention_days=int(retention_days), label=str(label),
            options={str(k): str(v) for k, v in (options or {}).items()},
        )
        req.follow_children = bool(follow_children)     # explicit presence (contract)
        req.match_existing = bool(match_existing)
        msg = await self._call(self.trace.Start, req)
        return _flat_status(trace_msg_dict(msg))

    async def trace_stop(self, session_id: str, *, keep_ring: bool = True,
                         reason: str = "") -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.Stop, pb.TraceStopRequest(
            session_id=str(session_id), keep_ring=bool(keep_ring), reason=str(reason)))
        return _flat_status(trace_msg_dict(msg))

    async def trace_heartbeat(self, session_id: str, *, lease_ms: int = 0) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.Heartbeat, pb.TraceHeartbeatRequest(
            session_id=str(session_id), lease_ms=int(lease_ms)))
        return _flat_status(trace_msg_dict(msg))

    async def trace_status(self, session_id: str = "") -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.Status,
                               pb.TraceStatusRequest(session_id=str(session_id)))
        return _flat_status(trace_msg_dict(msg))

    async def trace_query(self, session_id: str, *, filter: dict[str, Any] | None = None,
                          profile: str = "", inline_profile: dict[str, Any] | None = None,
                          fields: Any = (), cursor: str = "", limit: int = 0,
                          summary_only: bool = False) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        req = pb.TraceQueryRequest(
            session_id=str(session_id), filter=_filter_msg(filter),
            profile=str(profile), fields=[str(f) for f in fields],
            cursor=str(cursor), limit=int(limit), summary_only=bool(summary_only))
        if inline_profile:
            req.inline_profile.CopyFrom(profile_msg(inline_profile))
        msg = await self._call(self.trace.Query, req)
        return _flat_status(trace_msg_dict(msg))

    async def trace_event(self, session_id: str, seq: int) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.Event, pb.TraceEventRequest(
            session_id=str(session_id), seq=int(seq)))
        return _flat_status(trace_msg_dict(msg))

    async def trace_summary(self, session_id: str, *, filter: dict[str, Any] | None = None,
                            top_n: int = 0) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.Summary, pb.TraceSummaryRequest(
            session_id=str(session_id), filter=_filter_msg(filter), top_n=int(top_n)))
        return _flat_status(trace_msg_dict(msg))

    async def trace_tree(self, session_id: str, *, root_pid: int = 0,
                         root_create_time: int = 0, max_depth: int = 0,
                         max_nodes: int = 0) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.Tree, pb.TraceTreeRequest(
            session_id=str(session_id), root_pid=int(root_pid),
            root_create_time=int(root_create_time), max_depth=int(max_depth),
            max_nodes=int(max_nodes)))
        return _flat_status(trace_msg_dict(msg))

    async def trace_timeline(self, session_id: str, *, filter: dict[str, Any] | None = None,
                             bucket_ms: int = 0, max_buckets: int = 0) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.Timeline, pb.TraceTimelineRequest(
            session_id=str(session_id), filter=_filter_msg(filter),
            bucket_ms=int(bucket_ms), max_buckets=int(max_buckets)))
        return _flat_status(trace_msg_dict(msg))

    async def trace_find(self, session_id: str, *, text: str = "", fields: Any = (),
                         filter: dict[str, Any] | None = None, profile: str = "",
                         cursor: str = "", limit: int = 0) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.Find, pb.TraceFindRequest(
            session_id=str(session_id), text=str(text), fields=[str(f) for f in fields],
            filter=_filter_msg(filter), profile=str(profile), cursor=str(cursor),
            limit=int(limit)))
        return _flat_status(trace_msg_dict(msg))

    async def trace_payload(self, session_id: str, seq: int, *, offset: int = 0,
                            length: int = 0) -> AsyncIterator[dict[str, Any]]:
        """Stream one event's payload as chunk dicts (see :func:`_chunk_dict`)."""
        if getattr(self, "trace", None) is None:
            yield {**_absent(), "data": b"", "offset": 0, "eof": True, "name": ""}
            return
        req = pb.TracePayloadRequest(session_id=str(session_id), seq=int(seq),
                                     offset=int(offset), length=int(length))
        async for chunk in self._stream(self.trace.Payload, req, idle_s=self._timeout):
            yield _chunk_dict(chunk)

    async def trace_export(self, session_id: str, *, format: str,
                           filter: dict[str, Any] | None = None,
                           profile: str = "") -> AsyncIterator[dict[str, Any]]:
        """Stream an export bundle as chunk dicts; ``name`` is the bundle file name."""
        if getattr(self, "trace", None) is None:
            yield {**_absent(), "data": b"", "offset": 0, "eof": True, "name": ""}
            return
        req = pb.TraceExportRequest(session_id=str(session_id), format=str(format),
                                    filter=_filter_msg(filter), profile=str(profile))
        async for chunk in self._stream(self.trace.Export, req, idle_s=self._timeout):
            yield _chunk_dict(chunk)

    async def trace_file_reconstruct(self, session_id: str, path: str, *, max_bytes: int = 0,
                                     include_bytes: bool = True,
                                     max_segments: int = 0) -> dict[str, Any]:
        """Stitch the captured writes to one path into an image (agent FileReconstruct).

        ``include_bytes`` is sent with explicit presence (the contract's optional
        bool): False returns segments and holes only."""
        if getattr(self, "trace", None) is None:
            return _absent()
        req = pb.TraceFileReconstructRequest(session_id=str(session_id), path=str(path),
                                             max_bytes=int(max_bytes),
                                             max_segments=int(max_segments))
        req.include_bytes = bool(include_bytes)
        msg = await self._call(self.trace.FileReconstruct, req)
        return _flat_status(trace_msg_dict(msg))

    async def trace_profile_set(self, profile: dict[str, Any]) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.ProfileSet, pb.TraceProfileSetRequest(
            profile=profile_msg(profile)))
        return _op_status(msg)

    async def trace_profile_list(self) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.ProfileList, pb.TraceProfileListRequest())
        return _flat_status(trace_msg_dict(msg))

    async def trace_profile_delete(self, name: str) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.ProfileDelete, pb.TraceProfileDeleteRequest(
            name=str(name)))
        return _op_status(msg)

    async def trace_purge(self, session_id: str = "", *, dry_run: bool = False) -> dict[str, Any]:
        if getattr(self, "trace", None) is None:
            return _absent()
        msg = await self._call(self.trace.Purge, pb.TracePurgeRequest(
            session_id=str(session_id), dry_run=bool(dry_run)))
        return _flat_status(trace_msg_dict(msg))
