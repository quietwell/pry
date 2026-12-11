"""JSON export mixin for the findings ledger.

Split from ``findings.py`` to keep individual modules under 600 lines.
"""

from __future__ import annotations

import json


class ReportMixin:
    """Mixin providing ``export_json`` on ``FindingsLedger``. Assumes the
    composite class brings :meth:`list_findings` and :meth:`evidence_for`
    from :class:`LedgerCore` / :class:`NotesEventsMixin`."""

    def export_json(self) -> str:
        findings = [f.__dict__ for f in self.list_findings()]
        for f in findings:
            f["evidence"] = [e.__dict__ for e in self.evidence_for(f["id"])]
        return json.dumps(findings, indent=2)
