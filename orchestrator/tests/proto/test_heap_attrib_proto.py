"""The agent has no heap attribution of its own: the orchestrator parses the
target's heaps (pry.heap). Pins that the old surface stays gone and that its
StatusResponse tag is never reused."""
from __future__ import annotations

from pry.generated import pry_pb2 as pb


def test_the_heap_attrib_rpc_and_messages_are_gone() -> None:
    memory = pb.DESCRIPTOR.services_by_name["Memory"]
    assert "HeapAttribLookup" not in memory.methods_by_name
    assert not [n for n in pb.DESCRIPTOR.message_types_by_name
                if n.startswith("HeapAttrib")]


def test_the_status_field_is_reserved() -> None:
    from google.protobuf import descriptor_pb2
    status = descriptor_pb2.DescriptorProto()
    pb.StatusResponse.DESCRIPTOR.CopyToProto(status)
    assert "memory_heap_attrib_version" not in [f.name for f in status.field]
    assert 18 not in [f.number for f in status.field]
    assert [(r.start, r.end) for r in status.reserved_range] == [(18, 19)]
    assert list(status.reserved_name) == ["memory_heap_attrib_version"]


def test_an_older_agent_that_still_sends_the_field_is_read() -> None:
    """Tag 18, varint 2: what a deployed agent reports."""
    reply = pb.StatusResponse.FromString(b"\x90\x01\x02")
    assert reply.scan_service_version == 0
