"""Tests for the deterministic git-write and outside-workspace bash labels.

``bash_git_write_command`` verifies the narrow ``git add|commit|push`` form
that gets the ``bash:git_write`` label (admin policy auto-approves exactly
that subset).  ``bash_references_outside_workspace`` lexically detects an
absolute path outside the pod's own storage; such commands get
``bash:outside_workspace`` so the admin policy denies them deterministically
instead of holding an unattended run on a human card.
"""

from __future__ import annotations

import pytest

from tests._session_helpers import make_session
from turnstone.core.bash_readonly import (
    bash_git_write_command,
    bash_kubectl_read_command,
    bash_references_outside_workspace,
    is_safe_read_only_bash,
)
from turnstone.core.storage import get_storage


@pytest.mark.parametrize(
    "cmd",
    [
        "git add -A",
        "git add file.txt",
        "git add /workspace/repo/x.py",
        'git commit -m "msg"',
        "git commit -m msg",
        "git commit -m msg -a",
        "git push origin turnstone/x",
        "git push turnstone/x",
        "git -C /workspace/Floatplane-helm commit -m x",
        "git add -A && git commit -m x && git push origin turnstone/x",
        'git commit -m "turnstone: x"',
    ],
)
def test_detects_narrow_git_write(cmd: str) -> None:
    assert bash_git_write_command(cmd) is True


@pytest.mark.parametrize(
    "cmd",
    [
        "git push --force origin main",
        "git push -f origin main",
        "git push --delete origin turnstone/x",
        "git push origin main:main",  # refspec
        "git push -u origin turnstone/x",  # upstream reconfigure
        "git push --tags",
        "git commit --amend -m x",
        "git commit --allow-empty -m x",
        "git checkout main",
        "git rebase -i HEAD~2",
        "git reset --hard HEAD",
        "git clean -fd",
        "git stash",
        "git config user.name x",
        "git add -i",
        "git add /etc/passwd",  # path outside the workspace
        "git -c core.fsmonitor=x commit -m y",  # CVE-2026-85735 shape
        "git --git-dir=/x commit -m y",
        "git status --short",  # read-only, not a write
        "git",
        "git add -A; rm -rf /",  # a non-git segment disqualifies the whole command
        "python3 /workspace/x.py",
    ],
)
def test_rejects_everything_else(cmd: str) -> None:
    assert bash_git_write_command(cmd) is False


def test_git_write_is_never_read_only() -> None:
    for cmd in ("git add -A", "git commit -m x", "git push origin turnstone/x"):
        assert is_safe_read_only_bash(cmd) is False


@pytest.mark.parametrize(
    ("cmd", "expected"),
    [
        ("ls /home/jonathon/git/", True),
        ("ls /home", True),
        ("cat /opt/foo/x", True),
        ("ls /var/log", True),
        ("ls /etc/hosts", True),
        # pod storage and runtime paths are not "outside"
        ("ls /workspace", False),
        ("cat /workspace/Floatplane-helm/README.md", False),
        ("ls /data", False),
        ("ls /tmp", False),
        ("python3 /tmp/x.py", False),
        ("ls /run/turnstone-kubeconfigs/prod.yaml", False),
        ("ls /run/turnstone-secrets", False),
        ("cat /etc/passwd", False),
        ("ls /usr/bin", False),
        # relative paths and bare words never match
        ("ls relative/dir", False),
        ("kubectl get nodes", False),
        ("git status --short", False),
        ("echo hi", False),
    ],
)
def test_outside_workspace_detection(cmd: str, expected: bool) -> None:
    assert bash_references_outside_workspace(cmd) is expected


def _session():
    s = make_session()
    get_storage().register_workstream(
        s.ws_id,
        user_id=s._user_id,
        kind=s._kind,
        parent_ws_id=s._parent_ws_id,
    )
    return s


def test_prepare_bash_emits_git_write_label():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "git add -A && git commit -m x"})
        assert p["needs_approval"] is True
        assert p["approval_label"] == "bash:git_write"
    finally:
        s.close()


def test_prepare_bash_outside_workspace_label():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "ls /home/jonathon/git/"})
        assert p["approval_label"] == "bash:outside_workspace"
    finally:
        s.close()


def test_prepare_bash_typed_tool_still_wins_over_git_write():
    # gh is a typed tool, not a git write; ordering must not leak the label
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "gh pr view 1"})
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


def test_prepare_bash_background_git_write_is_not_labelled():
    s = _session()
    try:
        p = s._prepare_bash(
            "c1", {"command": "git push origin turnstone/x", "run_in_background": True}
        )
        assert p["approval_label"] == "bash"
    finally:
        s.close()


# --- bash:kubectl_read -------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "kubectl get pods -A --no-headers",
        "kubectl --kubeconfig /run/turnstone-kubeconfigs/prod.yaml -n prod describe pod web-0",
        "kubectl --kubeconfig /run/turnstone-kubeconfigs/prod-van3.yaml -n sftpgo logs deploy/sftpgo --tail=50",
        "kubectl config current-context",
        # the strict lexer refuses braces and shell variables; these are the
        # forms that used to raise a card for a plain read
        'K="kubectl --kubeconfig /run/turnstone-kubeconfigs/prod.yaml"; $K -n prod get pods',
        "kubectl -n traefik get ds prod-van3-traefik -o 'jsonpath={.spec.template.spec.containers[0].args}'",
        "kubectl get x -o 'jsonpath={.items[*].metadata.name}'",
        "kubectl get x | tr ',' '\\n' | grep -i log",
        'kubectl get x | "" | grep y',
    ],
)
def test_detects_kubectl_read(cmd: str) -> None:
    assert bash_kubectl_read_command(cmd) is True


@pytest.mark.parametrize(
    "cmd",
    [
        "kubectl delete pod web-0",
        "kubectl exec -it web-0 -- sh",
        "kubectl apply -f x.yaml",
        "kubectl rollout restart deploy/x",
        "kubectl scale deploy/x --replicas=2",
        "kubectl port-forward svc/x 8080:80",
        "kubectl get --raw /api/v1/nodes",
        "kubectl get --token=abc nodes",
        "kubectl patch deploy/x -p '{}'",
        'K="kubectl --kubeconfig /run/turnstone-kubeconfigs/prod.yaml"; $K delete pod web-0',
        # not kubectl at all
        "ls /workspace",
        "python3 -c print(1)",
        "gh pr view 1",
        "git status --short",
    ],
)
def test_rejects_kubectl_writes_and_non_kubectl(cmd: str) -> None:
    assert bash_kubectl_read_command(cmd) is False


def test_prepare_bash_emits_kubectl_read_label():
    s = _session()
    try:
        # a shell-variable chain: the strict lexer refuses ``$``, so this is
        # the case that used to raise a card for a plain read. (A quoted
        # ``jsonpath={...}`` is already accepted by the strict validator and
        # keeps the stronger ``bash:read_only`` label.)
        p = s._prepare_bash(
            "c1",
            {
                "command": 'K="kubectl --kubeconfig /run/turnstone-kubeconfigs/prod.yaml"; $K -n prod get pods'
            },
        )
        assert p["approval_label"] == "bash:kubectl_read"
    finally:
        s.close()


def test_prepare_bash_strict_read_only_still_wins_over_kubectl_read():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "kubectl get nodes --no-headers"})
        assert p["approval_label"] == "bash:read_only"
    finally:
        s.close()


# --- quote-aware kubectl_read + git_write extensions -------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        # the false negatives that raised cards: quoted args are data, not programs
        'kubectl --kubeconfig /run/turnstone-kubeconfigs/prod-van3.yaml -n ceph-csi-operator get pods -o wide --no-headers 2>/dev/null | grep -E "nodeplugin|NAME"',
        'K="kubectl --kubeconfig /run/turnstone-kubeconfigs/prod-van3.yaml"\n    echo "=== start times ==="\n    $K -n ceph-csi-operator get pods --no-headers',
        "cd /workspace && kubectl --kubeconfig /run/turnstone-kubeconfigs/prod-van3.yaml get pods | grep nodeplugin | head -5",
        # redirections are not programs
        "kubectl get pods 2>/dev/null | tail -5",
    ],
)
def test_detects_kubectl_read_with_quoted_args(cmd: str) -> None:
    assert bash_kubectl_read_command(cmd) is True


@pytest.mark.parametrize(
    "cmd",
    [
        # an unquoted mutating subcommand still disqualifies
        "kubectl delete pod web-0",
        "cd /workspace && kubectl -n monitoring exec alertmanager-0 -- amtool status",
        "kubectl get pods -o json | python3 -c 'print(1)'",
        'kubectl get pods -o "go-template-file=/run/turnstone-secrets/x"',
    ],
)
def test_kubectl_read_still_refuses_writes_and_programs(cmd: str) -> None:
    assert bash_kubectl_read_command(cmd) is False


@pytest.mark.parametrize(
    "cmd",
    [
        "cd /workspace/Floatplane-helm && git add x && git commit -m y",
        "cd /workspace/Floatplane-helm && git push origin turnstone/x",
        "cd /workspace/Floatplane-helm && git -c user.name=u -c user.email=u@e commit -m x",
        "cd /workspace/Floatplane-helm && git commit -F /workspace/msg.txt",
    ],
)
def test_detects_git_write_with_cd_and_identity(cmd: str) -> None:
    assert bash_git_write_command(cmd) is True


@pytest.mark.parametrize(
    "cmd",
    [
        "cd /tmp && git push origin turnstone/x",  # git write must be in /workspace
        "git -C /tmp push origin turnstone/x",
        "cd /workspace/Floatplane-helm && git -c core.fsmonitor=sh commit -m x",
        "git commit -F .git/COMMIT_MSG_TMP",  # .git is sensitive
        "git add /tmp/x",  # staging from a scratch root is not the repo
        "git push -u origin turnstone/x",
    ],
)
def test_rejects_git_write_extensions_outside_the_narrow_form(cmd: str) -> None:
    assert bash_git_write_command(cmd) is False


# --- bash:helm_read ----------------------------------------------------------


@pytest.mark.parametrize(
    "cmd",
    [
        "helm template test ./chart",
        "helm template test ./chart -f /tmp/values.yaml --show-only templates/driver.yaml",
        "cd /tmp/chart && helm template test ./chart -f /tmp/values.yaml | grep -c x",
        "helm lint ./chart",
        "helm version --short",
        "helm dependency list ./chart",
        "helm template x ./chart --set foo={bar}",
    ],
)
def test_detects_helm_read(cmd: str) -> None:
    from turnstone.core.bash_readonly import bash_helm_read_command

    assert bash_helm_read_command(cmd) is True


@pytest.mark.parametrize(
    "cmd",
    [
        "helm install x ./chart",
        "helm upgrade x ./chart",
        "helm uninstall x",
        "helm template x ./chart --post-renderer=sh",
        "helm template x ./chart --output-dir /tmp/out",
        "helm template x ./chart --dry-run=server",
        "helm pull csi-op/ceph-csi-drivers --untar",
        "helm repo add csi-op https://example.com",
        "helm template x ./chart --values /run/turnstone-secrets/k",
        "helm dependency build ./chart",
        "kubectl get pods",
    ],
)
def test_rejects_helm_writes_and_cluster_calls(cmd: str) -> None:
    from turnstone.core.bash_readonly import bash_helm_read_command

    assert bash_helm_read_command(cmd) is False


def test_prepare_bash_emits_helm_read_label():
    s = _session()
    try:
        p = s._prepare_bash("c1", {"command": "helm template test ./chart -f /tmp/v.yaml"})
        assert p["approval_label"] == "bash:helm_read"
    finally:
        s.close()


@pytest.mark.parametrize(
    "cmd",
    [
        # a redirection that can write/read through the shell is not auto-approved
        "kubectl get pods && echo hi > /etc/x",
        "kubectl get pods > /tmp/out.txt",
        "kubectl get pods | head -3 < /tmp/in",
    ],
)
def test_kubectl_read_refuses_unsafe_redirections(cmd: str) -> None:
    assert bash_kubectl_read_command(cmd) is False


@pytest.mark.parametrize(
    "cmd",
    [
        "kubectl get pods 2>&1 | head -3",
        "kubectl get pods 2>/dev/null | grep -E 'nodeplugin|NAME'",
    ],
)
def test_kubectl_read_allows_safe_stderr_redirections(cmd: str) -> None:
    assert bash_kubectl_read_command(cmd) is True


def test_helm_read_refuses_unsafe_redirections() -> None:
    from turnstone.core.bash_readonly import bash_helm_read_command

    assert bash_helm_read_command("helm template x ./chart > /tmp/out") is False
    assert bash_helm_read_command("helm template x ./chart 2>&1 | grep -c y") is True


@pytest.mark.parametrize(
    "cmd",
    [
        # a sed address range in single quotes: the quoted text is a program
        # expression, not a filesystem path (a real 2026-12-31 false positive)
        "sed -n '/^  storage:/,/^  [a-z]/p' values.yaml",
        "grep -n '/^networkPolicy:/,/^[a-z]/p' /workspace/x",
        # a single-quoted path is a literal argument, not a path the shell expands
        "cat '/home/jonathon/git/x'",
    ],
)
def test_outside_workspace_ignores_single_quoted_text(cmd: str) -> None:
    assert bash_references_outside_workspace(cmd) is False


@pytest.mark.parametrize(
    "cmd",
    [
        'cat "/home/jonathon/git/x"',  # double-quoted still scanned (shell expands)
        "echo $(cat /opt/x)",  # substitution still scanned
        "ls /etc/hosts",
    ],
)
def test_outside_workspace_still_matches_unquoted_and_double_quoted(cmd: str) -> None:
    assert bash_references_outside_workspace(cmd) is True


@pytest.mark.parametrize(
    "cmd",
    [
        # a multi-line helm render with line continuations and --set chart data
        "helm template t . \\\n  --set deploymentMode=Distributed \\\n  --set 'loki.rulerConfig.storage.local.directory=/etc/loki/rules/fake'",
        "helm template t . --set 'loki.storage.bucketNames.chunks=chunks'",
        "helm template t . --set foo=/etc/passwd",  # chart DATA, not a read
    ],
)
def test_detects_helm_read_with_set_data_and_continuations(cmd: str) -> None:
    from turnstone.core.bash_readonly import bash_helm_read_command

    assert bash_helm_read_command(cmd) is True


@pytest.mark.parametrize(
    "cmd",
    [
        "helm template t ./chart -f /run/turnstone-secrets/x",
        "helm template t ./chart --values /etc/passwd",
        "helm template t ./chart --set-file foo=/etc/passwd",
        "helm template t ./chart --set",  # a value flag with no value
    ],
)
def test_rejects_helm_read_that_reads_a_sensitive_file(cmd: str) -> None:
    from turnstone.core.bash_readonly import bash_helm_read_command

    assert bash_helm_read_command(cmd) is False
