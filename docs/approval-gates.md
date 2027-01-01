# Approval Gates

How Turnstone decides whether a tool call **runs automatically**, **is denied**,
or **waits for a person**. This is the authoritative description of the
decision path; the policy tables in a deployment (`tool-policies.json` in the
Floatplane-helm turnstone config) are the data that path reads.

Code: `turnstone/core/session.py` (`_prepare_*` methods, approval labels),
`turnstone/core/session_ui_base.py` (`approve_tools`, the gate),
`turnstone/core/policy.py` (policy evaluation),
`turnstone/core/policy_contract.py` (required rows + digest),
`turnstone/core/bash_readonly.py` (the deterministic label classifiers),
`turnstone/core/decision_audit.py` (`tool.decision` records).

## The decision, in order

Every tool call is prepared first: the `_prepare_<tool>` method on `ChatSession`
sets `needs_approval` and, when approval is needed, an `approval_label`.
`approve_tools()` then settles a batch against policies and grants **in this
order**:

1. **Tool policy rows** (highest `priority` first, first `fnmatch` on the
   `approval_label` wins — `evaluate_loaded_tool_policies`):
   - `deny` — the call does not run: it is refused with a tool error, and the
     denial never reaches a person as an approval question
     (`Blocked by tool policy (pattern match for '<label>')`).
   - `allow` — the call runs now, tagged `auto_approve_reason=policy`.
   - `ask` — the call goes to the normal approval flow below.
   - no match (`None`) — same as `ask`, with no policy attribution.
2. **`auto_approve_tools`** — a configured per-tool allow list, plus
   execution-principal-scoped "Approve + Always" grants (`AutoApproveReason`:
   `skill`, `always`, `auto_approve_tools`). A batch is approved only when
   every still-pending label is in the set.
3. **Blanket approval** — `auto_approve` (skip-permissions), or an unattended
   watch grant (`unattended_watch`). An `ask`-matched batch is exempt from the
   unattended grant: the grant then covers only the calls no `ask` policy
   matched, and the asked calls still need the normal flow.
4. **Smart Approvals** (`judge.smart_approvals`) — the LLM intent judge's
   `approve` verdict at or above `judge.confidence_threshold` clears the batch
   (`smart_approval`). Off unless enabled.
5. **A person** — otherwise the batch raises an `approve_request` card and
   blocks until a human answers (the batch's wait deadline applies).

If the policy table **cannot be read** the gate fails closed: every call that
needs approval is refused (`Tool policies could not be read`, reason
`policies_unreadable`) — no automatic approval, and no person, may run a call
a deny rule might cover. A call that needs no approval still runs.

`ask` is only a *flow* decision: steps 2–4 can still clear it, because they are
operator-configured gates and run after the policy row. Only `deny` is terminal.

## Two things decide the outcome

### 1. `needs_approval` — set per tool by its `_prepare_*` method

The tools whose `_prepare_*` always returns `needs_approval=False` (so they
never reach the gate and never raise a card or a policy denial): `read_file`,
`search`, `diff`, `memory`, `recall`, `notify`, `tool_search`, `bash_output`,
`kill_shell`, `inspect_workstream`, `list_workstreams`, `list_nodes`,
`wait_for_workstream`, and `skills` `find`/`get`. All other tools need approval
and go through the gate below — for a session's own calls and its task agents'
alike.

A call that does not need approval never reaches the gate. `_prepare_memory`,
for example, sets `needs_approval=False` for every action, so memory calls are
simply ungated and emit no `tool.decision` record (the gate loop only sees
gated calls).

### 2. `approval_label` — what the policy rules match on

The label is the tool name unless the tool computes something finer:

| tool | labels it emits |
|---|---|
| `bash` | `bash` (the literal label, always the fallback), or one of the synthetic labels below |
| `write_file` | `write_file`, `overwrite_file`, `append_file` (mode-dependent), or `write_file:sensitive` |
| `edit_file` | `edit_file` or `write_file:sensitive` |
| `web_fetch` | `web_fetch` |
| `web_search` | `web_search` |
| `open_preview` | `open_preview` (URL targets only — file and `attachment:` targets are local reads) |
| `task_agent` | `task_agent` |
| `watch` | `watch` (create only; the list/cancel/read actions are ungated) |
| coordinator tools | `spawn_workstream`, `spawn_batch`, `send_to_workstream`, `close_workstream`, `close_all_children`, `cancel_workstream`, `delete_workstream` |
| `skills` | `skills__load__<name>__<args-digest>`, `skills__create__<name>`, `skills__update__<name>`, `skills__enable__<name>` … |
| `read_resource` | `mcp_resource__<normalized uri>` |
| `use_prompt` | `mcp__<server>__<prompt>` |
| MCP tools | `mcp__<server>__<tool>` |
| everything else | the tool's `func_name` |

`write_file:sensitive` is a path check (`_is_sensitive_path`): a `.git` dir,
`.env`, `credentials`/`secret`, `*.pem`/`*.key`, `/etc`, `/proc`, `..` and
similar. It exists so an `allow-write-*` rule cannot auto-approve a write to a
sensitive path; a deployment keeps it behind the approval flow with a higher
priority `ask` row.

## The bash labels (fork-only)

`_prepare_bash` classifies a command **before** the gate, emitting one
synthetic label instead of the literal `bash`. The classifiers are pure
functions in `turnstone/core/bash_readonly.py`: deterministic, no model, no
network, fail-closed (a command they cannot parse keeps the literal `bash`).
The precedence is fixed:

1. **background commands** always get the literal `bash`;
2. `is_safe_read_only_bash` **and** no critical/high judge heuristic matches →
   `bash:read_only`
3. `bash_typed_tool_command` → `bash:typed_tool`
4. `bash_kubectl_read_command` → `bash:kubectl_read`
5. `bash_helm_read_command` → `bash:helm_read`
6. `bash_git_write_command` → `bash:git_write`
7. `bash_references_outside_workspace` → `bash:outside_workspace`
8. otherwise → `bash`

Order matters: the first classifier that matches wins, and a deny rule on an
earlier label (e.g. `bash:typed_tool`) shadows every later one.

| label | what it recognises | why |
|---|---|---|
| `bash:read_only` | a strictly-verified read-only POSIX subset: a fail-closed lexer (words, `'...'`, `"..."`, `\|`, `&&`, `\|\|`, `;`, a trailing `2>&1`/`2>/dev/null`) and a closed per-command flag/path allowlist (`ls`, `cat`, `head`, `tail`, `wc`, `file`, `stat`, `cut`, `tr`, `uniq`, `diff`, `tree`, `du`, `df`, `basename`, `dirname`, `md5sum`, `sha1sum`, `sha256sum`, `sort`, `find`, `rg`, `grep`, `sed -n 'N,Mp'`, `jq`, `echo`, `pwd`, `whoami`, `true`, `date`, `which`, `command -v`, `sleep N`, `cd /workspace/...`, read-only `git` and `kubectl`). Paths only under the pod's storage roots (`/workspace`, `/data`, `/tmp`); sensitive paths and `$`, backtick, subshell, redirection, `-exec`, `-delete` are refused | the deterministic read allow: a mismatch costs a card, never a risk |
| `bash:typed_tool` | the command names `gh`, `hub`, `prom-query` or `loki-query` (leading word of a segment, after any `VAR=` prefix; a quoted argument is data, not a program) | the deployment has a first-class MCP tool for each; the policy answers "use the typed tool" instead of an unexplained card |
| `bash:kubectl_read` | lexically a read-only kubectl: it names `kubectl` (including a `K="kubectl ..."; $K …` variable chain and read-only pipe filters), the word split is quote-aware, and the command contains **no** mutating subcommand or credential-leaking flag anywhere (`apply/delete/patch/edit/replace/scale/run/exec/attach/cp/debug/drain/cordon/uncordon/taint/label/annotate/rollout/create/expose/set/start/stop/restart/port-forward/proxy/certificate/token`, `--force`, `--raw`, `--token`, `--server`, `--username`, `--password`, `-f=`, `--filename`, `-k=`, `--kustomize`, `--prune`, `--overwrite`, any `*-file` output format). The real boundary is RBAC | the strict lexer refuses `{`/`}`/`$`, so a jsonpath read could never be `bash:read_only` |
| `bash:helm_read` | a local helm render: `helm template`/`lint`/`version`/`show`/`dependency list` with a closed flag set, a leading `cd /workspace/...` and read-filter pipes. Any cluster-contact or write/exec flag (`--post-renderer`, `--output-dir`, `--untar`, `--repo`, a kubeconfig flag, `--kube-context`, `--kube-apiserver`, `--dry-run`, `--install`/`--upgrade`, `--wait`, `--atomic`, `--values` on a sensitive path) disqualifies it and it keeps the plain `bash` card | chart render/verify from the filesystem, no cluster call, no write |
| `bash:git_write` | every segment is `git` (optionally `--no-pager`, `-C /workspace/...`, identity `-c user.name=…`/`-c user.email=…` only) with `add` (workspace paths, no `-i`/`-e`), `commit` (`-m`/`--message`/`-a`/`-F <workspace file>`; no `--amend`/`--allow-empty`) or `push` (`git push [<remote>] <branch>`, charset-checked; no flags, no refspecs) | the local delivery steps; the App installation and branch rulesets remain the real write boundary |
| `bash:outside_workspace` | an **absolute** path outside the pod's own storage (`/workspace`, `/data`, `/tmp`, `/run/turnstone*`, plus read-only system paths like `/usr/`, `/bin/`, `/dev/null`, `/etc/passwd`, `/etc/ssl/`, `/proc/self`). Single-quoted text is skipped; relative paths, `~` and env vars are not matched | the pod has no operator workstation filesystem, so such a command can only fail — denying it deterministically stops an unattended run from hanging on a card |

Note what is deliberately *not* here: `kubectl` is not a typed tool (lmg-labs01
has no authenticated API endpoint for the pod, so read-only kubectl is the only
way to reach the cluster), and `bash:outside_workspace` is a *deny*, so a false
positive costs a deterministic deny, never an approval.

## Required rows and the policy digest

`turnstone/core/policy_contract.py` pins the rows a deployment depends on
(`REQUIRED_POLICIES`) and computes a sha256 of the active policy set:

```
bash:read_only    allow     bash:typed_tool          deny
bash*             ask       bash:outside_workspace   deny
bash:git_write    allow     bash:kubectl_read        allow
bash:helm_read    allow     write_file:sensitive     ask
```

The contract checks the row that **wins** for each label, not merely one that
exists — a higher-priority row shadowing a required one fails the check. Note
that `bash*` matches every `bash:*` label too (`fnmatch`), which is why the
specific labels must outrank it: `bash:typed_tool` at 120 and
`bash:outside_workspace` at 115 win over `bash*` at 50. It is
reported on `/health` under `policy_contract` (`required_policies_ok`,
`required_policies_missing`, `policy_bundle_sha256`, `policy_count`) and
**enforced by `/ready`**, which answers 503 `not_ready` when a required row is
missing — so a pod whose policy set lost a deny row stops receiving new work
instead of silently degrading denials into prompts. (`/health` stays 200 on
purpose: it is also the liveness probe, and a restart would take the running
workstreams with it.)

## Decision records

`turnstone/core/decision_audit.py` emits one structured stdout log line per
evaluated call, **before execution** (`tool.decision`), and one when a person
answers a card (`tool.decision.resolved`). The record is secret-free: the
command is hashed (`arguments_sha256`), the preview is credential-redacted, and
raw arguments are never logged.

Fields that matter when reading it:

- `schema_version` (`td/1`), `decision_id` (server-minted per call), `ws_id`,
  `call_id`, `cycle_id`
- `approval_label`, `func_name`, `arguments_sha256`
- `policy_action` / `matched_policy_name` / `matched_policy_pattern` /
  `matched_policy_priority` — the winning rule
- `initial_decision` (what the gate will do) and `final_decision`
  (`allow` / `deny`, or `pending` while a card waits for a person),
  `reason_code` from a closed vocabulary: `policy`, `policy_denied`,
  `policies_unreadable`, `unmatched` (no policy row matched, so it went to the
  normal flow), `human_approved`, `human_rejected`, `human_timeout`, `auto`
- `policy_bundle_sha256` — which policy set decided it (two pods with different
  digests are out of sync)
- `record_phase` (`pre_execution` or the resolution phase)

Read them with `kubectl logs`; no admin token or DB access is needed.

## Checking the gate without running a tool

`POST /v1/api/admin/policies/simulate` (admin permission `admin.policies`) is
the deterministic oracle: it runs the real label computation (`_prepare_bash`)
and the real policy evaluation over the live policy set, in memory, and
returns per call the `approval_label`, `policy_action` (`allow`/`deny`/`ask`/
`unmatched`), the winning `matched_policy` + priority, and the `decision`, plus
the `policy_bundle_sha256` the decisions were made against. No subprocess, no
model call, no tool execution.

```json
{"calls": [{"command": "kubectl get pods -o jsonpath={.items}", "background": false}]}
```

Use it to prove a deployment's {image + policy set + settings} produce the
intended verdict; an agent-graded smoke test cannot prove that.

## A worked example

The lmg-labs01 deployment (Floatplane-helm `configs/turnstone/lmg-labs01/`)
with the judge off:

| command | label | winning policy | outcome |
|---|---|---|---|
| `ls -l /workspace` | `bash:read_only` | `allow-bash-read-only` (allow) | runs, `auto_approve_reason=policy` |
| `kubectl get pods -o jsonpath={.items}` | `bash:kubectl_read` | `allow-bash-kubectl-read` (allow) | runs (the quoted `'jsonpath={...}'` form is `bash:read_only`) |
| `helm template configs/x` | `bash:helm_read` | `allow-bash-helm-read` (allow) | runs |
| `git add -A && git commit -m x` | `bash:git_write` | `allow-bash-git-write` (allow) | runs |
| `gh pr view 1` | `bash:typed_tool` | `deny-bash-typed-tool` (deny) | refused — use the `github` MCP |
| `ls /home/someone/git` | `bash:outside_workspace` | `deny-bash-outside-workspace` (deny) | refused |
| `python3 -c '...'` | `bash` | `ask-bash` (`bash*`, ask) | approval card |
| `write_file(.git/config)` | `write_file:sensitive` | `ask-write-sensitive` (ask) | approval card |

With the judge off there is no Smart Approvals wait, so an `ask` is always a
human card.

## Changing the classification

A tool's label is computed in its `_prepare_*` method
(`turnstone/core/session.py`); a bash label is computed in
`turnstone/core/bash_readonly.py` by one of the `bash_*_command` predicates.
To add or change one:

1. Write the predicate in `bash_readonly.py` (pure, fail-closed: anything it
   cannot parse returns False, so the command keeps the literal `bash` card).
2. Add the branch to `_prepare_bash` in its fixed precedence position.
3. If a deployment depends on the label, add the `(pattern, action)` pair to
   `REQUIRED_POLICIES` in `turnstone/core/policy_contract.py`.
4. Add the matching policy row to the deployment's `tool-policies.json` and
   apply it (`apply-admin-settings.sh --tool-policies-only`).
5. Add the allow/deny cases to `tests/test_bash_readonly.py`; the wiring tests
   live in `tests/test_bash_readonly_wiring.py`.
6. The fork's image must be rebuilt and its digest re-pinned before the new
   label exists in the cluster — a policy row for a label the image does not
   emit is inert.

The simulate endpoint (`POST /v1/api/admin/policies/simulate`) is the fastest
check that a change produced the intended verdict: it runs the real
classification and the live policy set with no tool execution.