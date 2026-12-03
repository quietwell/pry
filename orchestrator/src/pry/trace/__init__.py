"""proc_trace orchestrator package (milestone M3).

``trace_manage`` lives in ``pry.mcp.tools.trace``. This package holds what the
tool and ``sdk.trace`` share: the session manager (lifecycle, lease heartbeats,
adoption after a restart), profile validation and diff counts, redaction of
attacker-controlled trace values, and writing streamed exports and payloads
under ``artifacts/trace/<session>/``. See docs/plans/2026-12-01-proc-trace.md and
the contracts document beside it.
"""

from .models import SessionRecord
from .session import TraceSessionManager

__all__ = ["SessionRecord", "TraceSessionManager"]
