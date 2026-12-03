"""Trace profiles: client-side validation of custom profiles and diff_profile counts.

Profiles are kept on the target (Trace.ProfileSet / ProfileList / ProfileDelete);
the target applies them to a query. This module checks what a caller submits
before it is sent, and turns two query envelopes into the counts that
diff_profile reports (what a profile hid, against the unfiltered view).
"""

from __future__ import annotations

import re
from typing import Any

from .models import BUILTIN_PROFILES, CLASSES, DEDUPE_COLUMNS

__all__ = ["MAX_RULES", "diff_counts", "validate_profile"]

MAX_RULES = 64
_ACTIONS = frozenset({"include", "exclude", "collapse"})
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$")
_RULE_KEYS = frozenset({"action", "cls", "ops", "path_glob", "result", "reason"})
_PROFILE_KEYS = frozenset({"name", "rules", "collapse_window_ms", "dedupe_keys"})


def validate_profile(obj: Any, *, name: str = "") -> tuple[dict[str, Any] | None, str]:
    """Normalise a caller's profile. Returns (profile, "") or (None, problem).

    ``name`` (the profile_create argument) wins over a ``name`` inside *obj*
    when both are given and differ. Builtin names are refused: the target keeps
    them and they are not the caller's to redefine."""
    if not isinstance(obj, dict):
        return None, "profile must be a JSON object with rules"
    unknown = sorted(set(obj) - _PROFILE_KEYS)
    if unknown:
        return None, f"unknown profile key(s): {', '.join(unknown)}"
    pname = str(name or obj.get("name") or "").strip()
    if name and obj.get("name") and str(obj["name"]) != str(name):
        return None, "profile name given twice with different values"
    if not _NAME_RE.match(pname):
        return None, ("profile name must be 1-48 characters of letters, digits, '.', "
                      "'_' or '-', starting with a letter or digit")
    if pname.lower() in BUILTIN_PROFILES:
        return None, f"{pname!r} is a builtin profile name and cannot be redefined"
    rules_in = obj.get("rules", [])
    if not isinstance(rules_in, list):
        return None, "rules must be a list"
    if len(rules_in) > MAX_RULES:
        return None, f"at most {MAX_RULES} rules per profile"
    rules: list[dict[str, Any]] = []
    for i, rule in enumerate(rules_in):
        if not isinstance(rule, dict):
            return None, f"rule {i} must be an object"
        bad = sorted(set(rule) - _RULE_KEYS)
        if bad:
            return None, f"rule {i}: unknown key(s) {', '.join(bad)}"
        action = str(rule.get("action") or "").lower()
        if action not in _ACTIONS:
            return None, f"rule {i}: action must be include, exclude or collapse"
        cls = str(rule.get("cls") or "").lower()
        if cls and cls not in CLASSES:
            return None, f"rule {i}: cls must be one of {', '.join(CLASSES)} or empty"
        ops = rule.get("ops") or []
        if not isinstance(ops, list) or len(ops) > 16 or not all(
                isinstance(o, str) and len(o) <= 32 for o in ops):
            return None, f"rule {i}: ops must be a list of at most 16 names of 32 characters"
        glob = str(rule.get("path_glob") or "")
        if len(glob) > 260:
            return None, f"rule {i}: path_glob is longer than 260 characters"
        result = str(rule.get("result") or "")
        if len(result) > 32:
            return None, f"rule {i}: result is longer than 32 characters"
        reason = str(rule.get("reason") or "")
        if len(reason) > 64:
            return None, f"rule {i}: reason is longer than 64 characters"
        rules.append({"action": action, "cls": cls, "ops": list(ops),
                      "path_glob": glob, "result": result, "reason": reason})
    window = obj.get("collapse_window_ms", 0)
    if isinstance(window, bool) or not isinstance(window, int) or not 0 <= window <= 600000:
        return None, "collapse_window_ms must be an integer 0..600000"
    keys = obj.get("dedupe_keys", [])
    if not isinstance(keys, list) or not all(k in DEDUPE_COLUMNS for k in keys):
        return None, f"dedupe_keys must be drawn from: {', '.join(DEDUPE_COLUMNS)}"
    return {"name": pname, "builtin": False, "rules": rules,
            "collapse_window_ms": window, "dedupe_keys": list(keys)}, ""


def _reason_counts(envelope: dict[str, Any]) -> dict[str, int]:
    out: dict[str, int] = {}
    for item in envelope.get("suppressed") or []:
        reason = str(item.get("reason") or "")
        out[reason] = out.get(reason, 0) + int(item.get("count") or 0)
    return out


def diff_counts(profile_name: str, profiled: dict[str, Any],
                full: dict[str, Any]) -> dict[str, Any]:
    """What *profile_name* hides relative to the unfiltered view.

    Both inputs are query envelopes (``summary_only`` is fine). Output is counts
    only, so it stays bounded whatever the session size."""
    hidden_by_reason = _reason_counts(profiled)
    full_hidden = _reason_counts(full)
    total_full = int(full.get("total_matching") or 0)
    total_profiled = int(profiled.get("total_matching") or 0)
    return {
        "profile": profile_name,
        "against": "full",
        "matching_full": total_full,
        "matching_profile": total_profiled,
        "hidden_by_profile": max(0, total_full - total_profiled),
        "collapsed_by_profile": int(profiled.get("collapsed") or 0),
        "suppressed_by_profile": [{"reason": r, "count": c}
                                  for r, c in sorted(hidden_by_reason.items())],
        "suppressed_by_full": [{"reason": r, "count": c}
                               for r, c in sorted(full_hidden.items())],
    }
