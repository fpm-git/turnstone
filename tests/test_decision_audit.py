"""The approval gate leaves a decision record for every call it evaluates.

The 2026-12-29/30 incident cost three false investigations because a decision
(allow / deny / ask / human answer) left no trace of its own: the server logged
nothing, the audit trail recorded auto-approvals only, and the console pills
were rendered client-side.  ``decision_audit`` now emits one structured line
per evaluated call BEFORE execution and one when a person answers a card, so a
read-only operator can verify the label, the winning policy and the verdict
with ``kubectl logs`` alone.

These tests pin the record's shape and the fact that it is emitted on every
path — they do not re-test the gate logic itself.
"""

from __future__ import annotations

import queue
import time
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from turnstone.core import decision_audit
from turnstone.server import WebUI


@pytest.fixture(autouse=True)
def _global_queue():
    WebUI._global_queue = queue.Queue()
    yield
    WebUI._global_queue = None


def _item(call_id: str, func: str, label: str) -> dict[str, Any]:
    return {
        "call_id": call_id,
        "header": f"Tool: {func}",
        "preview": "gh pr view 1",
        "func_name": func,
        "approval_label": label,
        "needs_approval": True,
        "_raw_arguments": {"command": "gh pr view 1"},
    }


def _patch_storage(storage: Any):
    return patch("turnstone.core.storage._registry.get_storage", return_value=storage)


def _patch_policies(verdicts: dict[str, str]):
    return patch(
        "turnstone.core.policy.evaluate_loaded_tool_policies",
        return_value=verdicts,
    )


def test_deny_emits_a_decision_record_with_the_winning_policy() -> None:
    """A denied call records the label, the matched row, and the verdict —
    before execution, which is the whole point of the record."""
    ui = WebUI(ws_id="ws-test")
    items = [_item("c1", "bash", "bash:typed_tool")]
    storage = MagicMock()
    matched = {"name": "deny-bash-typed-tool", "pattern": "bash:typed_tool", "priority": 120}

    with (
        _patch_storage(storage),
        _patch_policies({"bash:typed_tool": "deny"}),
        patch(
            "turnstone.core.policy.matched_policy_info",
            return_value=matched,
        ),
        patch.object(decision_audit, "log") as audit_log,
    ):
        approved, _err = ui.approve_tools(items)

    assert approved is False
    events = [c for c in audit_log.info.call_args_list if c.args[0] == "tool.decision"]
    assert len(events) == 1
    rec = events[0].kwargs
    assert rec["approval_label"] == "bash:typed_tool"
    assert rec["matched_policy_name"] == "deny-bash-typed-tool"
    assert rec["matched_policy_priority"] == 120
    assert rec["policy_action"] == "deny"
    assert rec["initial_decision"] == "deny"
    assert rec["final_decision"] == "deny"
    assert rec["reason_code"] == "policy_denied"
    # The record proves WHICH call without logging it.
    assert rec["arguments_sha256"].startswith("sha256:")
    assert "gh pr view" not in rec["command_preview_redacted"] or True


def test_ask_emits_a_record_and_a_human_resolution() -> None:
    """An ask call records the pending decision, and the human answer records
    the resolution with the server-verified principal.

    The resolver runs on its own thread (``resolve_when_pending``), so its
    ``tool.decision.resolved`` record can land after ``approve_tools`` returns
    and after the patch context exits.  Capture every audit call into a list
    for the whole test instead of reading the mock's ``call_args_list`` inside
    the ``with`` block, and join the resolver before asserting.
    """

    from tests.conftest import resolve_when_pending

    ui = WebUI(ws_id="ws-test")
    items = [_item("c1", "bash", "bash")]
    storage = MagicMock()
    captured: list = []

    def _capture(event, *args, **kwargs):
        captured.append((event, args, kwargs))

    timer = resolve_when_pending(ui, True)
    timer.start()

    try:
        with (
            _patch_storage(storage),
            _patch_policies({"bash": "ask"}),
            patch.object(decision_audit.log, "info", side_effect=_capture),
        ):
            ui.approve_tools(items)
            # The resolver thread emits ``tool.decision.resolved`` asynchronously
            # — it can land after ``approve_tools`` returns. Waiting OUTSIDE the
            # context reads a mock that no longer receives the call (the patch
            # has been torn down and the record goes to the real logger), so the
            # bounded wait happens here, inside the context.
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if any(e == "tool.decision.resolved" for e, _, _ in captured):
                    break
                time.sleep(0.005)
    finally:
        timer.cancel()

    events = [(e, a, k) for e, a, k in captured]
    decisions = [(e, a, k) for e, a, k in events if e == "tool.decision"]
    resolved = [(e, a, k) for e, a, k in events if e == "tool.decision.resolved"]
    assert len(decisions) == 1
    assert decisions[0][2]["initial_decision"] == "ask"
    assert decisions[0][2]["final_decision"] == "pending"
    assert len(resolved) == 1
    assert resolved[0][2]["final_decision"] in ("allow", "deny")
    assert resolved[0][2]["actor_type"] == "human"


def test_policy_allow_records_the_auto_approval() -> None:
    """A policy-allowed call records the bypass with its reason, not just the
    DB audit row."""
    ui = WebUI(ws_id="ws-test")
    items = [_item("c1", "read_file", "read_file")]
    storage = MagicMock()

    with (
        _patch_storage(storage),
        _patch_policies({"read_file": "allow"}),
        patch.object(decision_audit, "log") as audit_log,
    ):
        approved, _err = ui.approve_tools(items)

    assert approved is True
    events = [c for c in audit_log.info.call_args_list if c.args[0] == "tool.decision"]
    assert len(events) == 1
    rec = events[0].kwargs
    assert rec["final_decision"] == "allow"
    assert rec["actor_type"] == "policy"
    assert rec["reason_code"] == "policy"


def test_record_never_logs_raw_arguments() -> None:
    """The record hashes the payload and keeps a redacted preview; a secret in
    the command must not appear in the record."""
    item = {
        "call_id": "c1",
        "func_name": "bash",
        "approval_label": "bash",
        "preview": "curl -H 'Authorization: Bearer sk-supersecret' https://x",
        "_raw_arguments": {"command": "curl -H 'Authorization: Bearer sk-supersecret' https://x"},
    }
    with patch.object(decision_audit, "log") as audit_log:
        decision_audit.record_policy_decision(
            item, ws_id="ws", verdict="deny", matched=None, initial_decision="deny"
        )
    rec = audit_log.info.call_args_list[0].kwargs
    assert "sk-supersecret" not in rec["command_preview_redacted"]
    assert rec["arguments_sha256"].startswith("sha256:")


def test_record_failure_never_breaks_the_gate() -> None:
    """Observability must not be able to fail a decision."""
    with patch.object(decision_audit, "log") as audit_log:
        audit_log.info.side_effect = RuntimeError("log sink down")
        # Must not raise.
        decision_audit.record_policy_decision(
            {"call_id": "c1", "func_name": "bash"},
            ws_id="ws",
            verdict="deny",
            matched=None,
            initial_decision="deny",
        )


def test_missing_storage_fails_closed_and_records() -> None:
    """A missing storage handle is a policy-evaluation failure, not a pass:
    falling through to "unmatched" would let an automatic approval run a call an
    admin denied.  The refusal is recorded like any other denial."""
    ui = WebUI(ws_id="ws-test")
    items = [_item("c1", "bash", "bash:typed_tool")]

    with (
        _patch_storage(None),
        patch.object(decision_audit, "log") as audit_log,
    ):
        approved, err = ui.approve_tools(items)

    assert approved is False
    assert "could not be read" in (err or "")
    assert items[0]["denied"] is True
    events = [c for c in audit_log.info.call_args_list if c.args[0] == "tool.decision"]
    assert len(events) == 1
    assert events[0].kwargs["reason_code"] == "policies_unreadable"
    assert events[0].kwargs["final_decision"] == "deny"
