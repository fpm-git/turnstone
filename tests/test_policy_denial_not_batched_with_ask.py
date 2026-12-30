"""A policy-denied call never rides into an approval card.

The console batches parallel tool calls into ONE approval card.  When a batch
mixed a ``deny``-policy call with ``ask`` calls, the denial stayed in the
batch, so the operator saw a card whose "Approve all" sat beside a call an
admin had refused - and the model asked permission for work that policy says
must never run.

The denial is now settled where it is detected: the denied items are recorded,
published as tool errors (each carries its own ``denial_msg``), and only the
surviving ``ask`` calls continue to the card.
"""

from __future__ import annotations

import queue
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from tests.conftest import resolve_when_pending
from turnstone.server import WebUI


@pytest.fixture(autouse=True)
def _global_queue():
    WebUI._global_queue = queue.Queue()
    yield
    WebUI._global_queue = None


def _make_items(*specs: tuple[str, str]) -> list[dict[str, Any]]:
    return [
        {
            "call_id": call_id,
            "header": f"Tool: {func}",
            "preview": "",
            "func_name": func,
            "approval_label": func,
            "needs_approval": True,
        }
        for call_id, func in specs
    ]


def _patch_storage(storage: Any):
    return patch("turnstone.core.storage._registry.get_storage", return_value=storage)


def _patch_policies(verdicts: dict[str, str]):
    return patch(
        "turnstone.core.policy.evaluate_loaded_tool_policies",
        return_value=verdicts,
    )


def test_denied_call_is_refused_and_not_asked_about() -> None:
    """A batch of deny + ask: the deny is settled without a card, and the ask
    call still reaches the operator on its own."""
    ui = WebUI(ws_id="ws-test")
    items = _make_items(("c1", "bash:typed_tool"), ("c2", "bash"))

    timer = resolve_when_pending(ui, True)
    timer.start()

    storage = MagicMock()
    try:
        with _patch_storage(storage), _patch_policies(
            {"bash:typed_tool": "deny", "bash": "ask"}
        ):
            approved, _err = ui.approve_tools(items)
    finally:
        timer.cancel()

    # The denied call carries its refusal and is marked as policy-refused, so
    # it is reported as a tool error rather than a question.
    assert items[0]["denied"] is True
    assert "Blocked by tool policy" in items[0]["denial_msg"]
    assert items[0]["_refused_by"] == "policy"
    # The ask call was NOT denied and was NOT silently approved: it went to a
    # person, which is what resolve_when_pending(True) answered.
    assert items[1].get("denied") is not True
    assert approved is True
    # No policy bypass happened, so nothing is tagged as auto-approved.
    assert ui.serialize_recent_auto_approvals() == []


def test_all_denied_batch_returns_without_a_card() -> None:
    """Every call denied: refuse the batch, name the patterns, raise no card."""
    ui = WebUI(ws_id="ws-test")
    items = _make_items(("c1", "bash:typed_tool"), ("c2", "bash:typed_tool"))

    storage = MagicMock()
    with _patch_storage(storage), _patch_policies({"bash:typed_tool": "deny"}):
        approved, err = ui.approve_tools(items)

    assert approved is False
    assert err == "Blocked by tool policy"
    assert all(it["denied"] for it in items)


def test_mixed_denial_names_each_pattern() -> None:
    """Several distinct denied patterns are named in the refusal, so the model
    can tell which call was refused instead of retrying it."""
    ui = WebUI(ws_id="ws-test")
    items = _make_items(("c1", "a_tool"), ("c2", "b_tool"))

    storage = MagicMock()
    with _patch_storage(storage), _patch_policies({"a_tool": "deny", "b_tool": "deny"}):
        approved, err = ui.approve_tools(items)

    assert approved is False
    assert err == "Blocked by tool policy (a_tool, b_tool)"


def test_allowed_sibling_is_still_recorded_on_a_denial() -> None:
    """The policy-allowed sibling in a denied batch keeps its dashboard/audit
    trail - the fix must not drop the existing visibility guarantee."""
    ui = WebUI(ws_id="ws-test")
    items = _make_items(("c1", "bash"), ("c2", "read_file"))

    storage = MagicMock()
    with _patch_storage(storage), _patch_policies({"bash": "deny", "read_file": "allow"}):
        approved, _err = ui.approve_tools(items)

    assert approved is False
    snapshot = ui.serialize_recent_auto_approvals()
    assert len(snapshot) == 1
    assert snapshot[0]["func_name"] == "read_file"
    assert snapshot[0]["auto_approve_reason"] == "policy"
