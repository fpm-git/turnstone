# Floatplane Turnstone ops image

This fork stays synchronized with `turnstonelabs/turnstone:main` and builds a
derivative image at `ghcr.io/fpm-git/turnstone-ops` (`fpm/Dockerfile`), extending
the upstream `ghcr.io/turnstonelabs/turnstone:<version>` image with the ops,
observability and Git CLIs (`tini`, `kubectl`, `helm`, `kustomize`, `kubeconform`,
`yq`, `logcli`, `promtool`, `gh`, `git`), a dev toolchain (`nodejs`, `npm`,
`gcc`/`make`, `pytest`, `ruff`, ...) and the `prom-query` / `loki-query`
wrappers in `bin/`.

## Image tags

Every successful build publishes:

- `ghcr.io/fpm-git/turnstone-ops:<turnstone-version>-sha-<short-revision>` - the
  fork `main` commit that was built (immutable source tag; pushed first)
- `ghcr.io/fpm-git/turnstone-ops:<turnstone-version>-fpm` - the current build
  for that version (mutable, promoted only after the smoke test and Cosign
  verification)
- `ghcr.io/fpm-git/turnstone-ops:latest` - the same build

Deployments pin the digest shown in the job summary. Images are signed with
Cosign (keyless) and include an SPDX SBOM attestation.

## Automation

The fork follows a simple review-first upstream update process:

- Upstream synchronization is performed manually on a `turnstone/` branch and
  submitted as a pull request. This keeps automation simple and avoids granting
  a bot permission to modify workflow files or bypass protected `main`.
- Ops image publication remains in `.github/workflows/fpm-turnstone-ops.yml`.
  It runs after successful `main` CI, or by manual dispatch from `main`.

1. Checks out the reviewed fork `main`, reads the Turnstone version from
   `pyproject.toml` (static `version = "..."`), resolves the upstream
   `ghcr.io/turnstonelabs/turnstone:<version>` digest and builds `fpm/Dockerfile`
   on top of it (`linux/amd64`, the only upstream platform).
2. Smoke-tests the image (`turnstone` user, all CLIs, entrypoint) and pushes to
   `ghcr.io/fpm-git/turnstone-ops` (GHCR login uses the built-in `GITHUB_TOKEN`
   with job-level `packages: write`, same as the openbao fork).
3. Signs the exact image digest with keyless Cosign, verifies it, and only then
   promotes `latest` and `<version>-fpm`.

To synchronize with upstream:

```sh
git fetch origin upstream
git switch -c turnstone/upstream-sync-YYYY-MM-DD origin/main
git merge --no-ff upstream/main
```

Resolve conflicts according to `fpm/DIVERGENCE.md`, run CI locally, and open a
reviewed pull request. Merge with a merge commit so upstream ancestry remains
available for the next synchronization.

Build-arg defaults in `fpm/Dockerfile` are the verified 2026-12-20 releases
(`KUBECTL_VERSION=v1.36.5`, `HELM_VERSION=v4.3.3`, `KUSTOMIZE_VERSION=v5.8.3`,
`YQ_VERSION=v4.55.1`, `PROMETHEUS_VERSION=3.17.0`, `GH_VERSION=2.108.0`,
`LOGCLI_VERSION=v3.7.11`, `TINI_VERSION=v0.19.0`; `KUBECONFORM_VERSION=v0.6.7`
matches Floatplane-helm CI). Update them with a commit to
`fpm/Dockerfile` (or pass build-args); the push triggers a rebuild.

Note the URL forms: `KUSTOMIZE_VERSION` carries a `v` (tag `kustomize/v5.8.3`,
file `kustomize_v5.8.3_...`); `PROMETHEUS_VERSION` and `GH_VERSION` have NO
leading `v` (the Dockerfile adds it for the release URL).

## Fork-only changes (not upstream)

Source changes in this fork. Upstream is merged manually (a `turnstone/` branch,
`git merge --no-ff upstream/main`, opened as a PR - there is no scheduled sync),
so these commits sit on top of the last manual merge:

- **LiteLLM model discovery** (`turnstone/core/model_registry.py`): a
  `[models.*]` entry with `model = "*"` and `discover = true` turns every
  model id returned by the gateway's `GET /v1/models` into an alias on each
  registry reload (see `turnstone.example.toml`).
  - Context windows: the per-model `max_input_tokens` from the `/v1/models`
    cards fills any model the authenticated `/model/info` probe did not
    cover. An inference-only LiteLLM gateway (like `litellm-gateway:4000`)
    404s `/model/info`; its cards still carry `max_input_tokens`, so the
    windows are right without reaching the management API
    (`litellm-backend:4001`, intentionally blocked).
  - The console's `GET /v1/api/models` (DB `model_definitions` rows) also
    lists the aliases in the console's own registry, so a discovery-only
    deployment (no DB model rows) still offers its models to the UI and the
    smoke test; DB rows come first, duplicates skipped.
- Tests: `tests/test_model_registry.py` (`test_wildcard_config_discovers_live_models`,
  `test_litellm_context_window_metadata`, `test_litellm_max_input_tokens`),
  `tests/test_model_probe.py` (`test_context_windows_*`),
  `tests/test_console_available_models.py` (`test_empty_db_still_advertises_registry_aliases`).
- **Task-agent web approval is supplied by upstream.** The fork no longer
  maintains custom `auto_approve: false` entries for `web_fetch` and
  `web_search`. Deployment policy must still configure finite approval
  timeouts and explicit allow/deny rules for unattended workstreams.
- **`loki-query` reads Basic Auth from files when the env is scrubbed**
  (`fpm/bin/loki-query`). Turnstone's bash tool runs commands with
  `core/env.py scrubbed_env()`, which drops any name ending `_PASSWORD`,
  `_SECRET` or `_TOKEN` - so `LOKI_PASSWORD` never reaches `logcli` from a tool
  call and `loki-query` got `401 Unauthorized` (2026-12-21 session;
  `LOKI_USERNAME` survived, the password did not). The wrapper now passes
  `--username` / `--password` from `/run/turnstone-loki-auth/{username,password}`
  (Secret `turnstone-loki-auth` mounted 0444 by the lmg-labs01 workload) when
  the env pair is absent; an interactive shell with the env pair set behaves
  as before. The credential never enters the bash child env.
  Also: `--since` / `--limit` are now DEFAULTS (1h / 50) only when the caller
  does not pass them - logcli's kingpin refuses a repeated flag ("flag cannot
  be repeated"), so `loki-query '<q>' --since 1h --limit 50` used to error
  (found in the 2026-12-21 capability-probe session).
- **GitHub access is the typed MCP path, not shell wrappers** (2026-12-30):
  the image ships the stock `gh` and `git` binaries with no token wrappers.
  GitHub reads and PR/branch writes go through the `github` MCP server
  (`mcp__github__*`, per-request `Authorization: Bearer <fpm-turnstone App
  installation token>`); git clone/fetch/push credentials come from the
  workload's `credential.helper` env (`/run/turnstone-github-config/github-credential`)
  and the fixed `fpm-turnstone[bot]` git identity. The old `fpm/bin/gh` /
  `fpm/bin/git` wrappers (which read a PAT from `/run/turnstone-github/token`
  and injected a `gh auth git-credential` helper) are REMOVED: do not
  reintroduce them during an upstream merge.
- **Approval-label classifier hardening (2026-12-30)**: 49 bash approval cards
  in 24h of production traffic were traced to classifier false negatives (not
  intended boundaries). Fixed in `turnstone/core/bash_readonly.py`:
  - `bash:read_only` (`is_safe_read_only_bash`) now accepts the common read
    forms that used to fall to the generic card: pod storage roots `/tmp` and
    `/data` (not just `/workspace`) for path arguments; `find` with
    `-mmin`/`-newer`/`-prune`/`-size`/`-regex` and `\( \)` grouping (the
    lexer accepts only `\(`/`\)` escapes and still refuses bare `(`/`)`);
    combined grep short flags with an attached count (`-A5`, `-nB2`);
    `md5sum`/`sha1sum`/`sha256sum`; `command -v`/`-V` (NOT bare `command`,
    which executes); `sleep <N>`; `git stash list`; `git fetch <remote>
    [<branch>]` (remote-name only - no URL, no options); identity `git -c
    user.name/user.email` (any other `-c` key still refused); and a quoted
    BRE alternation `"a\|b"` inside double quotes (POSIX: a backslash before
    anything but `$`, `` ` ``, `"`, `\` is literal).
  - a relative glob without a dot segment (`configs/loki/*.yaml`) is the workspace-relative form of the already-allowed absolute glob (`/workspace/...`); dot-segment globs (`.g*t`) and absolute globs stay refused.
  - `bash:kubectl_read` (`bash_kubectl_read_command`) is now quote-aware: the
    word split tracks quotes, so a quoted argument (`grep -E 'nodeplugin|NAME'`,
    `echo "=== start ==="`) is data, not a program or a mutating subcommand,
    and a redirection (`2>&1`, `> file`) is not a segment. The
    dangerous-flag check still covers quoted words (a quoted `-o
    go-template-file=...` still reads a credential). Redirections are now
    separately checked: only `2>&1` and `2>/dev/null` are accepted (any
    other operator, e.g. `> /etc/x`, keeps the plain bash card) - this
    also closes a pre-existing hole where `kubectl get pods && echo hi >
    /etc/x` auto-approved.
  - `bash:git_write` (`bash_git_write_command`) accepts a leading
    `cd /workspace/...` segment, identity `-c`, and `commit -F <workspace
    file>`; `cd /tmp`/`git -C /tmp`/`git add /tmp/...` stay refused (a write
    must be from the workspace checkout), as does `git push -u`.
  - new `bash:helm_read` label (`bash_helm_read_command`): quote-aware
    `helm template`/`lint`/`version`/`show`/`dependency list` with a closed
    flag set; any cluster-contact/write/exec flag
    (`--post-renderer`, `--output-dir`, `--untar`, `--repo`, `--kubeconfig`,
    `--dry-run`, `--install`/`--upgrade`, `--values` on a sensitive path) or
    `helm install`/`pull`/`repo add`/`dependency build` keeps the plain bash
    card. Added to `REQUIRED_POLICIES` (the `/ready` contract) with the
    `allow-bash-helm-read` policy row in Floatplane-helm.
  - Measured on the 49 production cards: 18 -> `bash:read_only`, 11 ->
    `bash:kubectl_read`, 2 -> `bash:helm_read`; the 20 left all genuinely
    gate (kubectl exec/port-forward, helm pull/repo, python, repo scripts,
    chmod, `git push -u`, `git checkout -b`, a `git add && commit -F
    .git/...` shape, a `for` loop).
  - Tests: `tests/test_bash_readonly.py`, `tests/test_bash_git_write_label.py`
    (+ `tests/test_judge_heuristic.py` boundary, `tests/test_policy_contract.py`
    row). Note: the fixture test that asserted `cat /tmp/file.txt` was NOT
    read-only was updated - `/tmp` is a pod root.
- **Approval-label classifier follow-up (2026-12-31)**: the first live runs of
  the dcb4313c image exposed four more false positives/misses, fixed in the
  same module:
  - `bash_references_outside_workspace` skipped nothing quoted. A sed address
    range in single quotes (`sed -n '/^  storage:/,/^  [a-z]/p' file`) matched
    as the paths `/,/` and `/p` and three legitimate reads were denied on
    turnstone-server-1. The scan now skips `'...'` spans (single-quoted text is
    literal to the shell); unquoted, double-quoted and `$(...)` text is still
    scanned. A `--set 'loki.../etc/loki/rules/fake'` helm value was also denied
    for the same reason.
  - the strict lexer refused a `\"` inside a double-quoted word, so Go
    struct-tag grep patterns (`"yaml:\"storage\""`) raised a card. POSIX: a
    backslash before `"` inside double quotes is a literal `"` and does not
    close the span; accepted verbatim. `$`, `` ` ``, `\` and newline stay
    refused.
  - `_shell_words` treats backslash-newline as a shell line continuation and
    the `--set`/`--set-string` value is exempt from the sensitive-path check
    (chart data, not a file helm reads; `-f`/`--values`/`--set-file` still
    refuse a sensitive path). Also fixed the two-token `--flag value` form to
    consume its value token.
  - Measured on server-1's 16 bash cards: 6 (the grep forms) -> `read_only`,
    the multi-line `helm template` with `--set` -> `helm_read`, 3 denials
    fixed. The rest genuinely gate (git clone, repo scripts, python, `git
    checkout -b`, `git commit -F .git/... && git push -u`).
- **Slack @mentions and alert channels** (`turnstone/channels/slack/bot.py`,
  `config.py`, `channels/cli.py`; tests in `tests/test_channel_slack.py`):
  - an @mention in an allowed channel (`<@BOTID>` in a `message.channels`
    event; the bot user id comes from `auth.test()` at startup - no
    `app_mention` subscription needed) starts a workstream in the mention
    message's thread (or continues the thread's conversation), keyed like a
    slash-command session (`SlackRoute(channel, user, thread_ts)`), so the
    same user's follow-ups in the thread route without another mention; a
    bare `@bot` just greets;
  - `--slack-alert-channels` / `TURNSTONE_SLACK_ALERT_CHANNELS` (comma-separated
    channel IDs, `SlackConfig.alert_channels`): every new top-level message in
    such a channel - a human post or a bot post such as Alertmanager's
    (`bot_message`; other subtypes are ignored) - starts its own workstream
    (`SlackRoute(channel, None, ts)`) whose prompt frames the alert text as
    untrusted data and asks for the issue, the likely cause with evidence and
    how to fix it; the answer streams into the alert message's thread. These
    workstreams have no human owner, so any *linked* Turnstone user may
    approve their tool calls (`_resolve_approval`).
  - `--slack-auto-link` / `TURNSTONE_SLACK_AUTO_LINK` (`SlackConfig.auto_link`,
    default off): an unlinked Slack user's first message creates a Turnstone
    user and links it (`channel_users`) instead of asking for `/turnstone link
    <api_token>` - username `slack-<slack user id>` (suffix on collision),
    display name from Slack `users.info` (`users:read`; falls back to the
    Slack user id), password login disabled (`!slack` sentinel), avatar colour
    assigned. The bot token needs the `users:read` scope for the display name
    (link still succeeds without it). `_auto_link_slack_user` in bot.py;
    tests in `TestSlackAutoLink` (`tests/test_channel_slack.py`).
- **Dependency audit exception:** `.github/workflows/ci.yml` temporarily
  ignores Pillow `CVE-2026-137940` because the only reachable `ImageMath`
  expression in this fork uses comparison and multiplication, not the
  vulnerable divide/modulo operations. Remove the ignore after the fixed
  Pillow release is locked.
- **Approval-gate documentation:** the current decision path and the full
  label vocabulary (including every `bash:*` label added since 2026-12-24) are
  documented in [`docs/approval-gates.md`](../docs/approval-gates.md). The
  notes below are the change history.
- **Deterministic read-only bash label + sensitive-write label (2026-12-24)**
  - `turnstone/core/bash_readonly.py` (new): a fail-closed strict-POSIX-subset
    lexer (`tokenize_strict_posix`) plus a closed per-command flag/path
    allowlist (`is_safe_read_only_bash`). It accepts only words, '...',
    expansion-free "...", `|`/`&&`/`||`/`;` and a trailing `2>&1`/`2>/dev/null`,
    and returns False on every other shell construct ($, backtick, subshell,
    {, }, <, >, &, \, #, a leading ~, newline, unclosed quotes); paths must be
    under `/workspace` or relative; `.git`, `.env`, `..`, /etc, /proc,
    `*.pem`/`*.key`, kubeconfig/secret fragments are rejected; `kubectl` allows
    only get/describe/logs/top/events/explain/api-resources/api-versions/version
    (no secrets, no `-v`, no `-f`, no `--raw`, `--kubeconfig` only the four
    mounted `/run/turnstone-kubeconfigs/*.yaml`, no `-o *-file`); git only
    status/diff/log/show/rev-parse/branch/ls-files/remote/tag (no `-c`,
    `--output`, `--ext-diff`); sed only `sed -n 'N[,M]p'`.
  - `session.py::_prepare_bash` emits the synthetic approval label
    `bash:read_only` when `is_safe_read_only_bash(command)` is True and no
    critical/high heuristic (`judge._match_rule` over `_CRITICAL_RULES` +
    `_HIGH_RULES`) matches; everything else (and every background command)
    keeps the literal `bash` label. The lmg-labs01 tool policy
    `allow-bash-read-only` (pattern `bash:read_only`, allow, priority 100)
    auto-approves it; `ask-bash` is `bash*` so a disabled allow falls back to
    the normal flow/unattended-watch protection.
  - `judge.py::_match_bash_read_only` now delegates to
    `is_safe_read_only_bash`, so the `bash-read-only` heuristic and the label
    agree (`_READ_COMMANDS_RE` removed).
  - `session.py::_prepare_write_file` / `_prepare_edit_file` emit
    `write_file:sensitive` for a sensitive resolved path (the same
    `_is_sensitive_path`); the allow-write-*/allow-edit-file policies no longer
    match it and the lmg-labs01 `ask-write-sensitive` policy (priority 150)
    keeps it behind the normal approval flow (closes the two-step
    `write_file(.git/config)` -> `git diff` RCE).
  - Tests: `tests/test_bash_readonly.py` (75 allow/deny cases incl. the
    2025-2026 allowlist-bypass corpus), `tests/test_bash_readonly_wiring.py`
    (`_prepare_bash` / `_prepare_write_file` / `_prepare_edit_file` labels),
    `tests/test_judge_heuristic.py` (`test_bash_cat` now a /workspace path,
    `test_bash_cat_outside_workspace_not_read_only`).
- **Typed-tool precedence label (2026-12-29)**
  - `bash_readonly.py` gains `_TYPED_TOOL_COMMANDS` + `bash_typed_tool_command`:
    a bash command whose operation has a first-class MCP tool in the deployment
    is named for that tool instead of falling into the generic `bash` card.
    Covers `gh`/`hub` (the typed `github` MCP is the only GitHub path after the
    token wrappers were removed in `442d9f72`) and the image's
    `prom-query`/`loki-query` wrappers (already refused by
    `_validate_segment`; the audited `mcp__loki__*` / `mcp__prometheus-*__*`
    tools are the supported path). `kubectl` is deliberately NOT listed:
    lmg-labs01 has no authenticated API endpoint, so the read-only kubectl
    verbs are the only way to reach the cluster.
  - `session.py::_prepare_bash` emits `bash:typed_tool` for those commands
    (after the read-only check, and never for a background command), so the
    lmg-labs01 `deny-bash-typed-tool` policy (priority 120) is terminal and
    says why instead of raising an unexplained approval card. Detection is
    lexical over the leading words of each `&&`/`||`/`|`/`;` segment, skipping
    inline `VAR=` assignments and ignoring quoted arguments, so an unparsable
    command that plainly names `gh` is still caught. A miss only means the
    generic card - it can never cause an auto-approval.
  - Tests: `tests/test_bash_typed_tool.py` (26 cases: detection, near-miss
    names, quoted arguments, label emission, background).
