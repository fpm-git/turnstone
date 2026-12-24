"""Wiring tests for the deterministic read-only bash label and the companion
sensitive-write label.

``_prepare_bash`` emits the synthetic approval label ``bash:read_only`` for a
strictly-verified read-only command (so the admin tool policy
``allow-bash-read-only`` auto-approves it without the judge), and keeps the
literal ``bash`` label for everything else.  ``_prepare_write_file`` /
``_prepare_edit_file`` emit ``write_file:sensitive`` for a sensitive path so
``ask-write-sensitive`` keeps it behind the normal approval flow.
"""

from __future__ import annotations

import os

from tests._session_helpers import make_session
from turnstone.core.storage import get_storage


def _session():
    s = make_session()
    get_storage().register_workstream(
        s.ws_id,
        user_id=s._user_id,
        kind=s._kind,
        parent_ws_id=s._parent_ws_id,
    )
    return s


def test_prepare_bash_read_only_label():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "cd /workspace/x && git diff --stat"})
        assert p["needs_approval"] is True
        assert p["approval_label"] == "bash:read_only"
    finally:
        s.close()


def test_prepare_bash_mutating_keeps_bash_label():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "python3 /workspace/x.py"})
        assert p["needs_approval"] is True
        assert p["approval_label"] == "bash"
    finally:
        s.close()


def test_prepare_bash_read_only_background_is_not_labelled_read_only():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "ls -la /workspace", "run_in_background": True})
        assert p["approval_label"] == "bash"
    finally:
        s.close()


def test_prepare_write_file_sensitive_label(tmp_path, monkeypatch):
    s = _session()
    try:
        repo = tmp_path / "repo"
        (repo / ".git").mkdir(parents=True)
        target = repo / ".git" / "config"
        target.write_text("[core]\n")
        # read first so the overwrite is not the "unread overwrite" branch
        s._current_read_files.add(os.path.realpath(target))
        p = s._prepare_write_file("c1", {"path": str(target), "content": "x"})
        assert p["approval_label"] == "write_file:sensitive"
    finally:
        s.close()


def test_prepare_write_file_normal_label(tmp_path):
    s = _session()
    try:
        target = tmp_path / "normal.yaml"
        p = s._prepare_write_file("c1", {"path": str(target), "content": "x"})
        assert p["approval_label"] == "write_file"
    finally:
        s.close()


def test_prepare_edit_file_sensitive_label(tmp_path):
    s = _session()
    try:
        target = tmp_path / ".env"
        target.write_text("A=1\n")
        s._current_read_files.add(os.path.realpath(target))
        p = s._prepare_edit_file(
            "c1", {"path": str(target), "old_string": "A=1", "new_string": "A=2"}
        )
        assert p["approval_label"] == "write_file:sensitive"
    finally:
        s.close()
