"""Per-call approval decision records — the evidence plane for the gate.

``approve_tools`` decides allow/deny/ask for every tool call, but before this
module the decision left no trace of its own: the server logged nothing, the
audit trail recorded auto-approvals only, and the console pills were rendered
client-side from transient events.  The 2026-12-29/30 smoke-test incident
(three false failure stories in one day) was caused entirely by that gap.

This module emits ONE structured log line per evaluated call BEFORE execution
(``tool.decision``) and one when a human answers a card
(``tool.decision.resolved``), so a read-only operator can verify the exact
label, matched policy and verdict with ``kubectl logs`` — no admin token, no DB
access, no guessing from timestamp gaps.

The record is deliberately secret-free: commands are hashed (sha256) and a
credential-redacted preview is kept for triage.  It never contains raw
arguments.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from turnstone.core.log import get_logger

log = get_logger("turnstone.core.decision_audit")

SCHEMA_VERSION = "td/1"

# Reason codes: a closed vocabulary so a reader can tell WHY without reading
# the policy table.  Mirrors AutoApproveReason plus the policy/gate outcomes
# that path has no name for today.
REASON_POLICY = "policy"
REASON_POLICY_DENIED = "policy_denied"
REASON_POLICIES_UNREADABLE = "policies_unreadable"
REASON_HUMAN_APPROVED = "human_approved"
REASON_HUMAN_REJECTED = "human_rejected"
REASON_HUMAN_TIMEOUT = "human_timeout"
REASON_AUTO = "auto"  # an auto-approve path; auto_approve_reason names it


def _args_sha256(item: dict[str, Any]) -> str:
    """Stable hash of the call's raw arguments (pre-redaction, canonical JSON).

    Proves WHICH call the record is about without logging it: two records with
    the same hash are the same payload.  Falls back to the redacted preview's
    hash when the raw arguments are unavailable.
    """
    raw = item.get("_raw_arguments")
    if raw is None:
        raw = item.get("preview", "")
    if isinstance(raw, dict):
        raw = json.dumps(raw, sort_keys=True, default=str)
    return "sha256:" + hashlib.sha256(str(raw).encode("utf-8", "surrogatepass")).hexdigest()


def _preview(item: dict[str, Any]) -> str:
    """Credential-redacted, truncated preview for human triage."""
    from turnstone.core.output_guard import redact_credentials

    text = str(item.get("preview") or item.get("header") or "")
    redacted = redact_credentials(text)
    return redacted[:512]


def _base(item: dict[str, Any], ws_id: str) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "ws_id": ws_id,
        "call_id": item.get("call_id", ""),
        "cycle_id": item.get("_cycle_id", ""),
        "tool_name": item.get("func_name", ""),
        "approval_label": item.get("approval_label", "") or item.get("func_name", ""),
        "arguments_sha256": _args_sha256(item),
        "command_preview_redacted": _preview(item),
    }


def record_policy_decision(
    item: dict[str, Any],
    *,
    ws_id: str,
    verdict: str | None,
    matched: dict[str, Any] | None,
    initial_decision: str,
) -> None:
    """Log the pre-execution decision for one call (allow / deny / ask).

    ``verdict`` is the raw policy outcome for this label (``allow``/``deny``/
    ``ask``/None-when-unmatched); ``matched`` names the winning policy row
    (``{"name": ..., "pattern": ..., "priority": ...}``) or None;
    ``initial_decision`` is what the gate will do with it.  Called BEFORE any
    execution, per the pre-execution recording invariant.
    """
    try:
        rec = _base(item, ws_id)
        rec.update(
            {
                "event": "tool.decision",
                "record_phase": "pre_execution",
                "policy_action": verdict if verdict is not None else "unmatched",
                "matched_policy_name": (matched or {}).get("name"),
                "matched_policy_pattern": (matched or {}).get("pattern"),
                "matched_policy_priority": (matched or {}).get("priority"),
                "initial_decision": initial_decision,
                "final_decision": (
                    "deny"
                    if initial_decision == "deny"
                    else ("allow" if initial_decision == "allow" else "pending")
                ),
                "actor_type": "policy" if matched else ("none" if verdict is None else "policy"),
                "reason_code": REASON_POLICY_DENIED
                if initial_decision == "deny"
                else (REASON_POLICY if matched or verdict is not None else "unmatched"),
            }
        )
        log.info("tool.decision", **rec)
    except Exception:  # never let observability break the gate
        log.warning("decision_audit.record_failed", exc_info=True)


def record_human_resolution(
    item: dict[str, Any],
    *,
    ws_id: str,
    decision: str,
    resolver_principal_id: str = "",
    always: bool = False,
    wait_ms: int | None = None,
) -> None:
    """Log when a person answers a card (approved / denied / timeout).

    ``decision`` is the persisted verdict string; ``resolver_principal_id`` is
    the server-verified identity of the caller (never client-typed).
    """
    try:
        rec = _base(item, ws_id)
        reason = {
            "approved": REASON_HUMAN_APPROVED,
            "denied": REASON_HUMAN_REJECTED,
            "timeout": REASON_HUMAN_TIMEOUT,
        }.get(decision, decision)
        rec.update(
            {
                "event": "tool.decision.resolved",
                "record_phase": "human_resolved",
                "final_decision": "allow" if decision == "approved" else "deny",
                "actor_type": "human",
                "reason_code": reason,
                "approver_principal_id": resolver_principal_id,
                "always_grant_created": bool(always),
                "wait_ms": wait_ms,
            }
        )
        log.info("tool.decision.resolved", **rec)
    except Exception:
        log.warning("decision_audit.record_failed", exc_info=True)


def record_auto_approved(item: dict[str, Any], *, ws_id: str, reason: str) -> None:
    """Log a call an automatic path approved (policy allow, grant, skill...).

    Complements the existing ``tool.auto_approved`` audit row: this is the
    stdout mirror so ``kubectl logs`` shows the whole decision, not just the
    bypasses that already had a DB row.
    """
    try:
        rec = _base(item, ws_id)
        rec.update(
            {
                "event": "tool.decision",
                "record_phase": "pre_execution",
                "initial_decision": "allow",
                "final_decision": "allow",
                "actor_type": "auto",
                "reason_code": reason,
            }
        )
        log.info("tool.decision", **rec)
    except Exception:
        log.warning("decision_audit.record_failed", exc_info=True)
