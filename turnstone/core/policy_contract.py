"""The deployment's tool-policy contract: what must be present, and its digest.

A missing policy row used to be invisible: ``evaluate_loaded_tool_policies``
returns ``None`` for an unmatched label, which degrades to "ask" — so an
accidentally deleted ``deny-bash-typed-tool`` row silently turned a hard refusal
into an approval prompt (the 2026-12-29/30 incident's third false story).

This module computes a canonical digest of the active policy set and checks the
invariants a deployment depends on, so the gap is observable:

- :func:`policy_bundle_sha256` — a stable sha256 over the sorted active rows.
  Two pods (or a pod and the git file) with different digests are out of sync.
- :func:`required_invariants_ok` — every required (label pattern, action) pair
  is present and enabled.  A deployment whose deny row vanished fails this
  instead of failing open.

Pure functions over the policy rows: no storage, no decisions, no side effects.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

# The rows a Floatplane deployment depends on.  Each entry is
# (tool_pattern, action): the pattern must match an enabled policy row whose
# action equals the expected one.  Keeping this list in code (not the DB) means
# a deleted row is detectable by the very system that should have it.
REQUIRED_POLICIES: tuple[tuple[str, str], ...] = (
    # read-only bash auto-approves; everything else bash asks
    ("bash:read_only", "allow"),
    ("bash*", "ask"),
    # a bash command with a typed MCP tool is refused, not asked
    ("bash:typed_tool", "deny"),
    # the narrow git add/commit/push form auto-approves (2026-12-30)
    ("bash:git_write", "allow"),
    # an absolute path outside the pod's storage is refused, not asked
    ("bash:outside_workspace", "deny"),
    # read-only kubectl (jsonpath/variable-chain forms the strict lexer
    # refuses) auto-approves; the mounted kubeconfigs are ai-agent-readonly
    ("bash:kubectl_read", "allow"),
    # a local helm template/lint render auto-approves (no cluster call)
    ("bash:helm_read", "allow"),
    # sensitive writes ask
    ("write_file:sensitive", "ask"),
)


def _canonical(rows: list[dict[str, Any]]) -> str:
    """Stable JSON of the fields that define a policy's behaviour."""
    picked = [
        {
            "name": r.get("name", ""),
            "tool_pattern": r.get("tool_pattern", ""),
            "action": r.get("action", ""),
            "priority": r.get("priority"),
            "enabled": bool(r.get("enabled", True)),
        }
        for r in rows
    ]
    picked.sort(key=lambda r: (r["name"], r["tool_pattern"], str(r["priority"])))
    return json.dumps(picked, sort_keys=True, separators=(",", ":"))


def policy_bundle_sha256(rows: list[dict[str, Any]]) -> str:
    """sha256 of the active policy set — the deployment's policy identity."""
    return "sha256:" + hashlib.sha256(_canonical(rows).encode("utf-8")).hexdigest()


def _wins_for(rows: list[dict[str, Any]], label: str) -> dict[str, Any] | None:
    """The row that actually decides ``label`` under priority order.

    Presence is not enough: a higher-priority row can shadow a required one
    (e.g. an ``ask-bash*`` at priority 60 would shadow ``bash:typed_tool`` at
    120 only if it were higher, but a typo'd priority could do the reverse).
    The contract must check the row that WINS, not merely one that exists.
    """
    import fnmatch

    best: dict[str, Any] | None = None
    best_priority: int | None = None
    for r in rows:
        if not r.get("enabled", True):
            continue
        if not fnmatch.fnmatch(label, r.get("tool_pattern", "")):
            continue
        priority = r.get("priority")
        if best is None or (
            isinstance(priority, int) and (best_priority is None or priority > best_priority)
        ):
            best = r
            best_priority = priority if isinstance(priority, int) else best_priority
    return best


def required_invariants_ok(rows: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    """Check every required (pattern, action) pair WINS for its label.

    Returns ``(ok, missing)`` where ``missing`` names the unmet pairs as
    ``"pattern:action"``.  A row that merely exists but is shadowed by a
    higher-priority match does NOT satisfy the contract.  An empty ``rows``
    (policies unreadable) fails: the contract is about what IS deployed, and
    nothing deployed is not ok.
    """
    missing: list[str] = []
    for pattern, action in REQUIRED_POLICIES:
        winner = _wins_for(rows, pattern)
        if winner is None or winner.get("action") != action:
            missing.append(f"{pattern}:{action}")
    return (not missing), missing


def contract_status(rows: list[dict[str, Any]] | None) -> dict[str, Any]:
    """The /health- and /metrics-facing summary of the policy contract."""
    if rows is None:
        return {
            "policy_count": 0,
            "policy_bundle_sha256": None,
            "required_policies_ok": False,
            "required_policies_missing": ["policies_unreadable"],
        }
    ok, missing = required_invariants_ok(rows)
    return {
        "policy_count": len(rows),
        "policy_bundle_sha256": policy_bundle_sha256(rows),
        "required_policies_ok": ok,
        "required_policies_missing": missing,
    }
