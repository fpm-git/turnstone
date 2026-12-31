"""The policy contract: digest stability and the required-row invariant.

A deleted deny row used to degrade silently to "ask" (an unmatched label falls
through to the human prompt), so an accidental removal of
``deny-bash-typed-tool`` turned a hard refusal into an approval prompt.  The
contract makes the gap observable: a stable digest of the active set, and an
explicit check that the rows a deployment depends on are present.
"""

from __future__ import annotations

import copy

from turnstone.core.policy_contract import (
    contract_status,
    policy_bundle_sha256,
    required_invariants_ok,
)

_BASE = [
    {
        "name": "allow-bash-read-only",
        "tool_pattern": "bash:read_only",
        "action": "allow",
        "priority": 100,
        "enabled": True,
    },
    {"name": "ask-bash", "tool_pattern": "bash*", "action": "ask", "priority": 50, "enabled": True},
    {
        "name": "deny-bash-typed-tool",
        "tool_pattern": "bash:typed_tool",
        "action": "deny",
        "priority": 120,
        "enabled": True,
    },
    {
        "name": "allow-bash-git-write",
        "tool_pattern": "bash:git_write",
        "action": "allow",
        "priority": 110,
        "enabled": True,
    },
    {
        "name": "deny-bash-outside-workspace",
        "tool_pattern": "bash:outside_workspace",
        "action": "deny",
        "priority": 115,
        "enabled": True,
    },
    {
        "name": "allow-bash-kubectl-read",
        "tool_pattern": "bash:kubectl_read",
        "action": "allow",
        "priority": 105,
        "enabled": True,
    },
    {
        "name": "allow-bash-helm-read",
        "tool_pattern": "bash:helm_read",
        "action": "allow",
        "priority": 105,
        "enabled": True,
    },
    {
        "name": "ask-write-sensitive",
        "tool_pattern": "write_file:sensitive",
        "action": "ask",
        "priority": 150,
        "enabled": True,
    },
]


def test_complete_set_passes() -> None:
    ok, missing = required_invariants_ok(_BASE)
    assert ok is True
    assert missing == []


def test_missing_deny_row_is_reported() -> None:
    """The incident's shape: the deny row is gone.  The contract must say so."""
    rows = [r for r in _BASE if r["name"] != "deny-bash-typed-tool"]
    ok, missing = required_invariants_ok(rows)
    assert ok is False
    assert "bash:typed_tool:deny" in missing


def test_disabled_row_does_not_count() -> None:
    rows = copy.deepcopy(_BASE)
    for r in rows:
        if r["name"] == "deny-bash-typed-tool":
            r["enabled"] = False
    ok, missing = required_invariants_ok(rows)
    assert ok is False
    assert "bash:typed_tool:deny" in missing


def test_wrong_action_does_not_count() -> None:
    """A row present but downgraded from deny to ask is still a violation."""
    rows = copy.deepcopy(_BASE)
    for r in rows:
        if r["name"] == "deny-bash-typed-tool":
            r["action"] = "ask"
    ok, missing = required_invariants_ok(rows)
    assert ok is False


def test_unreadable_policies_fail_closed() -> None:
    status = contract_status(None)
    assert status["required_policies_ok"] is False
    assert status["required_policies_missing"] == ["policies_unreadable"]
    assert status["policy_bundle_sha256"] is None


def test_digest_is_stable_and_order_independent() -> None:
    a = policy_bundle_sha256(_BASE)
    b = policy_bundle_sha256(list(reversed(_BASE)))
    assert a == b
    assert a.startswith("sha256:")


def test_digest_changes_when_a_row_changes() -> None:
    rows = copy.deepcopy(_BASE)
    for r in rows:
        if r["name"] == "deny-bash-typed-tool":
            r["priority"] = 110
    assert policy_bundle_sha256(rows) != policy_bundle_sha256(_BASE)


def test_every_required_policy_is_a_real_pattern() -> None:
    """Guard against a typo in REQUIRED_POLICIES matching nothing."""
    ok, missing = required_invariants_ok(_BASE)
    assert ok, f"REQUIRED_POLICIES do not match the base set: {missing}"


def test_shadowed_required_row_fails_the_contract() -> None:
    """Presence is not enough: a higher-priority row that also matches the
    label decides the call, so a required row that is shadowed does not
    satisfy the contract."""
    import copy

    rows = copy.deepcopy(_BASE)
    rows.append(
        {
            "name": "shadow",
            "tool_pattern": "bash:typed_tool",
            "action": "ask",
            "priority": 200,  # higher than deny-bash-typed-tool's 120
            "enabled": True,
        }
    )
    ok, missing = required_invariants_ok(rows)
    assert ok is False
    assert "bash:typed_tool:deny" in missing


def test_lower_priority_shadow_does_not_break_the_contract() -> None:
    import copy

    rows = copy.deepcopy(_BASE)
    rows.append(
        {
            "name": "weak-shadow",
            "tool_pattern": "bash:typed_tool",
            "action": "ask",
            "priority": 10,  # lower than the deny row's 120
            "enabled": True,
        }
    )
    ok, missing = required_invariants_ok(rows)
    assert ok is True
