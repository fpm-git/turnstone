"""Tests for typed-tool precedence in bash approval labelling.

``bash_typed_tool_command`` names the MCP tool a bash command should have used;
``_prepare_bash`` turns that into the ``bash:typed_tool`` label so an admin tool
policy can answer "use the typed tool" instead of showing an unexplained
approval card.  Detection is lexical on purpose, so a command the strict lexer
refuses still gets labelled when it plainly names the program.
"""

from __future__ import annotations

import pytest

from tests._session_helpers import make_session
from turnstone.core.bash_readonly import bash_typed_tool_command, is_safe_read_only_bash
from turnstone.core.storage import get_storage


@pytest.mark.parametrize(
    ("cmd", "tool"),
    [
        ("gh pr view 12", "mcp__github__*"),
        ("gh pr create --title x --body y", "mcp__github__*"),
        ("gh", "mcp__github__*"),
        # an inline assignment prefix does not hide the program
        ("GH_TOKEN=x gh pr create", "mcp__github__*"),
        ("A=1 B=2 gh pr list", "mcp__github__*"),
        # decoration around the name
        ("'gh' pr view", "mcp__github__*"),
        ("$(gh pr list)", "mcp__github__*"),
        # any segment of a compound command counts
        ("git status && gh pr view 1", "mcp__github__*"),
        ("cd /workspace && gh repo view", "mcp__github__*"),
        # the image's query wrappers, superseded by the audited MCP tools
        ('loki-query {app="x"}', "mcp__loki__loki_query_range"),
        ("prom-query up --since 1h", "mcp__prometheus-*__query_range"),
    ],
)
def test_detects_typed_tool_command(cmd: str, tool: str) -> None:
    assert bash_typed_tool_command(cmd) == tool


@pytest.mark.parametrize(
    "cmd",
    [
        "git status",
        "ls /workspace",
        # lmg-labs01 has no authenticated API endpoint: read-only kubectl stays
        "kubectl get pods -A",
        "kubectl --kubeconfig /run/turnstone-kubeconfigs/preprod.yaml get nodes",
        # near-miss names are not the typed tool
        "mygh foo",
        "github foo",
        "ghx pr view",
        # a quoted argument is data, not a program being invoked
        'git commit -m "gh pr view"',
        'echo "use gh next time"',
        "cat /workspace/README.md",
    ],
)
def test_does_not_detect_other_commands(cmd: str) -> None:
    assert bash_typed_tool_command(cmd) is None


def test_typed_tool_command_is_never_read_only() -> None:
    for cmd in ("gh pr view 12", "prom-query up", "loki-query {}"):
        assert is_safe_read_only_bash(cmd) is False


def _session():
    s = make_session()
    get_storage().register_workstream(
        s.ws_id,
        user_id=s._user_id,
        kind=s._kind,
        parent_ws_id=s._parent_ws_id,
    )
    return s


def test_prepare_bash_emits_typed_tool_label():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "gh pr view 12"})
        assert p["needs_approval"] is True
        assert p["approval_label"] == "bash:typed_tool"
    finally:
        s.close()


def test_prepare_bash_read_only_still_wins():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "ls /workspace && git status"})
        assert p["approval_label"] == "bash:read_only"
    finally:
        s.close()


def test_prepare_bash_plain_command_keeps_bash_label():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "python3 /workspace/x.py"})
        assert p["approval_label"] == "bash"
    finally:
        s.close()


def test_prepare_bash_background_typed_tool_is_not_labelled():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "gh pr view 12", "run_in_background": True})
        assert p["approval_label"] == "bash"
    finally:
        s.close()
