"""Fail-closed deterministic validator for read-only bash commands."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Token:
    text: str
    quoted: str  # "", "'", '"'
    is_op: bool = False


# Configurable via env (comma-separated) so fork code stays cluster-portable.
_DEFAULT_KUBECONFIGS = (
    "/run/turnstone-kubeconfigs/prod.yaml",
    "/run/turnstone-kubeconfigs/prod-van3.yaml",
    "/run/turnstone-kubeconfigs/preprod.yaml",
    "/run/turnstone-kubeconfigs/preprod-van3.yaml",
)


def _allowed_kubeconfigs() -> frozenset[str]:
    raw = os.environ.get("TURNSTONE_RO_ALLOWED_KUBECONFIGS", "").strip()
    if raw:
        return frozenset(p.strip() for p in raw.split(",") if p.strip())
    return frozenset(_DEFAULT_KUBECONFIGS)


_SENSITIVE_PATH_FRAGMENTS = (
    "turnstone-secrets",
    "turnstone-kubeconfigs",
    "turnstone-loki-auth",
    "serviceaccount",
    "/run/secrets",
    "/var/run/secrets",
    "/proc/",
    "/sys/",
    "/etc/",
    "/root/",
    "/dev/",
    "/.ssh",
    "/.gnupg",
    "/.aws",
    "/.kube",
    "/.git",
    ".env",
)
_SENSITIVE_PREFIXES = ("proc/", "sys/", "etc/", "root/", "dev/", "run/", "var/run/")
_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kubeconfig")
_SAFE_STDERR_REDIRECTS = frozenset({"2>&1", "2>/dev/null"})
_MAX_CMD_LEN = 4096
_MAX_SEGMENTS = 12


def tokenize_strict_posix(cmd: str) -> list[Token] | None:
    """Fail-closed lexer for a metacharacter-free POSIX subset.

    Accepts only bare words, single quotes, expansion-free double quotes,
    operators |, &&, ||, ; and standalone 2>&1 / 2>/dev/null.
    Returns None on ANY unsupported or ambiguous shell syntax.
    """
    if not cmd or len(cmd) > _MAX_CMD_LEN:
        return None
    if any(ch in cmd for ch in ("\n", "\r", "\x00")):
        return None

    tokens: list[Token] = []
    i, n = 0, len(cmd)

    while i < n:
        if cmd[i] in (" ", "\t"):
            i += 1
            continue
        if cmd.startswith("&&", i) or cmd.startswith("||", i):
            tokens.append(Token(cmd[i : i + 2], "", is_op=True))
            i += 2
            continue
        if cmd[i] in ("|", ";"):
            tokens.append(Token(cmd[i], "", is_op=True))
            i += 1
            continue

        matched_redir = False
        for redir in _SAFE_STDERR_REDIRECTS:
            if cmd.startswith(redir, i):
                end = i + len(redir)
                if end == n or cmd[end] in (" ", "\t", "|", "&", ";"):
                    tokens.append(Token(redir, "", is_op=False))
                    i = end
                    matched_redir = True
                    break
        if matched_redir:
            continue

        buf: list[str] = []
        seen_single = seen_double = seen_unquoted = False
        while i < n and cmd[i] not in (" ", "\t", "|", ";"):
            if cmd.startswith("&&", i) or cmd.startswith("||", i):
                break
            ch = cmd[i]
            if ch == "'":
                seen_single = True
                j = cmd.find("'", i + 1)
                if j == -1:
                    return None
                buf.append(cmd[i + 1 : j])
                i = j + 1
            elif ch == '"':
                seen_double = True
                j = i + 1
                while j < n and cmd[j] != '"':
                    if cmd[j] in ("$", "`", "!"):
                        return None
                    if cmd[j] == "\\":
                        # POSIX: inside double quotes a backslash is only special
                        # before $, `, ", \ and newline. Any other sequence (e.g.
                        # the grep BRE alternation ``\|``) is two literal chars,
                        # so it is passed through verbatim.
                        nxt = cmd[j + 1] if j + 1 < n else ""
                        if nxt == '"':
                            # a literal double quote inside the quoted span
                            # (grep patterns for Go struct tags, e.g.
                            # "yaml:\"storage\""). The quote does NOT close the
                            # span - it is data. Consume both chars verbatim.
                            j += 2
                            continue
                        # $ ` \ and newline stay refused rather than interpreted
                        # (fail closed).
                        if nxt in ("", "$", "`", "\\", "\n", "\r"):
                            return None
                        j += 2
                        continue
                    j += 1
                if j >= n:
                    return None
                buf.append(cmd[i + 1 : j])
                i = j + 1
            else:
                # ``\(`` / ``\)`` are the only escapes accepted: find's grouping
                # parens, which the shell passes through as literal arguments
                # (not a subshell). Bare ``(``/``)`` stay refused.
                if ch == "\\" and i + 1 < n and cmd[i + 1] in ("(", ")"):
                    buf.append(cmd[i + 1])
                    seen_unquoted = True
                    i += 2
                    continue
                if ch in ("$", "`", "(", ")", "{", "}", "<", ">", "&", "\\", "#"):
                    return None
                # Block tilde expansion (~ at start or after =/:) while allowing git HEAD~3
                if ch == "~" and (not buf or buf[-1] in ("=", ":")):
                    return None
                seen_unquoted = True
                buf.append(ch)
                i += 1

        if not buf and not seen_single and not seen_double:
            return None
        q = (
            "'"
            if (seen_single and not seen_double and not seen_unquoted)
            else ('"' if (seen_double and not seen_single and not seen_unquoted) else "")
        )
        tokens.append(Token("".join(buf), q, is_op=False))

    return tokens


def _is_sensitive_path(arg: str) -> bool:
    parts = arg.split("/")
    if ".." in parts or ".git" in parts or arg == "..":
        return True
    low = arg.lower()
    if low in ("/proc", "/sys", "/etc", "/root", "/run", "/var/run", "/dev", ".env", ".git"):
        return True
    if low.startswith(_SENSITIVE_PREFIXES):
        return True
    if any(frag in low for frag in _SENSITIVE_PATH_FRAGMENTS):
        return True
    if low.endswith(_SENSITIVE_SUFFIXES):
        return True
    return low.startswith(".env.") or "/.env" in low


def _is_safe_workspace_dir(path: str) -> bool:
    if not path or _is_sensitive_path(path):
        return False
    if any(c in path for c in ("*", "?", "[")):
        return False
    return _is_read_root(path)


def _is_inside_workspace(path: str) -> bool:
    """Strict /workspace containment, for the git-write label.

    ``cd`` in a read-only command may enter any pod storage root, but a git
    write must not be auto-approved from /tmp or /data: those are scratch, and
    a repo placed there is not the workspace checkout the operator reviews.
    """
    return path == "/workspace" or path.startswith("/workspace/")


# The directories the pod actually mounts and can read without a credential:
# its own workspace volume, the shared data volume, and the pod's /tmp
# scratch (an emptyDir, NOT a host path).  A strict ``read_only`` command may
# name any of them; every other absolute path is still refused.
_READ_ROOTS = ("/workspace", "/data", "/tmp")


def _is_read_root(path: str) -> bool:
    return any(path == root or path.startswith(root + "/") for root in _READ_ROOTS)


def _is_allowed_read_path(tok: Token) -> bool:
    """Restrict filesystem path arguments to the pod's own storage roots.

    Blocks absolute paths outside /workspace, /data and /tmp (preventing glob
    smuggling such as /r*n/turnstone-s*/*), dot-segment globs (.g*t, .e*), ..,
    .git, and secrets.
    """
    arg = tok.text
    if not arg or _is_sensitive_path(arg):
        return False
    if arg.startswith("/") and not _is_read_root(arg):
        return False
    if tok.quoted == "" and any(c in arg for c in ("*", "?", "[")):
        # A relative glob (``configs/loki/*.yaml``) is the workspace-relative
        # form of an allowed absolute glob (``/workspace/configs/.../*.yaml``),
        # so accept it as long as no segment can match a dotfile (``.g*t``,
        # ``.git``) - the same rule the absolute form already enforces.
        return not any(seg.startswith(".") for seg in arg.split("/"))
    return True


def _is_safe_kubectl_output(val: str) -> bool:
    if val in ("json", "yaml", "wide", "name", "kyaml"):
        return True
    # Explicitly excludes *-file formats (go-template-file, custom-columns-file, jsonpath-file)
    if val.startswith(("custom-columns=", "jsonpath=", "go-template=")):
        return not _is_sensitive_path(val)
    return False


def _validate_kubectl(args: list[Token]) -> bool:
    if not args:
        return False
    allowed_subcmds = {
        "get",
        "describe",
        "logs",
        "top",
        "events",
        "explain",
        "api-resources",
        "api-versions",
        "version",
    }
    allowed_val_flags = {
        "--kubeconfig",
        "-n",
        "--namespace",
        "-l",
        "--selector",
        "-o",
        "--output",
        "--field-selector",
        "--sort-by",
        "--tail",
        "--since",
        "--since-time",
        "--limit-bytes",
        "-c",
        "--container",
        "--request-timeout",
        "--chunk-size",
        "--for",
        "--types",
    }
    allowed_bool_flags = {
        "-A",
        "--all-namespaces",
        "--no-headers",
        "--show-labels",
        "--show-kind",
        "--previous",
        "-p",
        "--timestamps",
        "--prefix",
        "--all-containers",
        "--ignore-not-found",
        "--short",
        "--client",
        "--namespaced",
        "--containers",
        "--use-protocol-buffers",
    }
    allowed_kcs = _allowed_kubeconfigs()
    subcmd: str | None = None
    positionals: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i].text
        if tok == "--":
            return False
        if tok.startswith("-"):
            if "=" in tok:
                flag, val = tok.split("=", 1)
                if flag not in allowed_val_flags:
                    return False
                if flag == "--kubeconfig":
                    if val not in allowed_kcs:
                        return False
                elif flag in ("-o", "--output"):
                    if not _is_safe_kubectl_output(val):
                        return False
                elif _is_sensitive_path(val):
                    return False
                i += 1
                continue
            if tok in allowed_bool_flags:
                i += 1
                continue
            if tok in allowed_val_flags:
                if i + 1 >= len(args):
                    return False
                val = args[i + 1].text
                if tok == "--kubeconfig":
                    if val not in allowed_kcs:
                        return False
                elif tok in ("-o", "--output"):
                    if not _is_safe_kubectl_output(val):
                        return False
                elif _is_sensitive_path(val):
                    return False
                i += 2
                continue
            # Rejects --raw, -v/--v (Bearer token leak), -f/--follow, -w/--watch, --server, --token
            return False
        else:
            if subcmd is None:
                if tok not in allowed_subcmds:
                    return False
                subcmd = tok
            else:
                if _is_sensitive_path(tok):
                    return False
                positionals.append(tok)
            i += 1

    if subcmd is None:
        return False
    if subcmd in ("get", "describe"):
        for pos in positionals:
            base = pos.split("/")[0].lower()
            if any(
                p in ("secret", "secrets", "v1.secret") or p.startswith(("secret.", "secrets."))
                for p in base.split(",")
            ):
                return False
    return True


_GIT_IDENTITY_CONFIG_KEYS = frozenset({"user.name", "user.email"})
_GIT_IDENTITY_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .@_+<>-]*$")


def _is_identity_config(arg: str) -> bool:
    """True iff ``arg`` is ``user.name=<safe value>`` or ``user.email=<safe value>``.

    Only these two keys may be set with ``git -c`` in a read-only command: they
    carry a committer name/address and nothing else, whereas every other key
    (core.fsmonitor, alias.*, diff.external, core.editor, ...) can run a
    program.  The value is restricted to an address/name charset so no shell or
    git syntax can ride along.
    """
    key, sep, value = arg.partition("=")
    return (
        sep == "="
        and key in _GIT_IDENTITY_CONFIG_KEYS
        and bool(_GIT_IDENTITY_VALUE_RE.fullmatch(value))
        and len(value) <= 128
    )


def _validate_git(args: list[Token]) -> bool:
    if not args:
        return False
    i = 0
    while i < len(args) and args[i].text.startswith("-"):
        flag = args[i].text
        if flag == "--no-pager":
            i += 1
        elif flag == "-C":
            if i + 1 >= len(args) or not _is_safe_workspace_dir(args[i + 1].text):
                return False
            i += 2
        elif flag == "-c" and i + 1 < len(args) and _is_identity_config(args[i + 1].text):
            # identity config only: a commit needs user.name/user.email when the
            # pod has no global git config.  Every other -c key (core.fsmonitor,
            # alias.*, diff.external, ...) stays refused - those execute code.
            i += 2
        else:
            # Blocks -c (except identity), --config-env, --git-dir, --work-tree, --exec-path
            return False
    if i >= len(args):
        return False

    subcmd = args[i].text
    rest = args[i + 1 :]

    if subcmd == "status":
        ok_flags = {
            "-s",
            "--short",
            "-b",
            "--branch",
            "--porcelain",
            "-u",
            "--untracked-files",
            "--ignored",
        }
        for tok in rest:
            a = tok.text
            if a.startswith("-"):
                if a not in ok_flags and not a.startswith(
                    ("--porcelain=", "-u", "--untracked-files=")
                ):
                    return False
            elif not _is_allowed_read_path(tok):
                return False
        return True

    if subcmd in ("diff", "log", "show"):
        ok_bool = {
            "--stat",
            "--numstat",
            "--shortstat",
            "--name-only",
            "--name-status",
            "--cached",
            "--staged",
            "--oneline",
            "--graph",
            "--decorate",
            "--all",
            "--no-patch",
            "-s",
            "-p",
            "--patch",
            "--no-ext-diff",
            "--no-textconv",
            "--summary",
            "--compact-summary",
            "--color=never",
            "--reverse",
            "--first-parent",
            "--merges",
            "--no-merges",
        }
        ok_val = {
            "-n",
            "--max-count",
            "--since",
            "--until",
            "--author",
            "--grep",
            "-U",
            "--unified",
            "--format",
            "--pretty",
            "-S",
            "-G",
        }
        j = 0
        after_dd = False
        while j < len(rest):
            tok = rest[j]
            a = tok.text
            if a == "--":
                after_dd = True
                j += 1
                continue
            if not after_dd and a.startswith("-"):
                if a in ok_bool or re.fullmatch(r"-\d+", a):
                    j += 1
                    continue
                if "=" in a:
                    fl, val = a.split("=", 1)
                    if fl not in ok_val or _is_sensitive_path(val):
                        return False
                    j += 1
                    continue
                if a in ok_val:
                    if j + 1 >= len(rest) or _is_sensitive_path(rest[j + 1].text):
                        return False
                    j += 2
                    continue
                # Blocks --output, --out*, --no-index, --ext-diff, --textconv
                return False
            else:
                if after_dd:
                    if not _is_allowed_read_path(tok):
                        return False
                elif _is_sensitive_path(a):
                    return False
                j += 1
        return True

    if subcmd == "branch":
        ok_flags = {
            "-a",
            "--all",
            "-r",
            "--remotes",
            "-v",
            "-vv",
            "--list",
            "--show-current",
            "--merged",
            "--no-merged",
        }
        return all(t.text in ok_flags for t in rest)
    if subcmd == "rev-parse":
        ok_flags = {
            "--abbrev-ref",
            "--short",
            "--show-toplevel",
            "--is-inside-work-tree",
            "--verify",
            "HEAD",
        }
        # `git rev-parse <arg>` is a pure lookup for ANY ref/rev expression:
        # it writes nothing and reads nothing outside the repo.  Keep the
        # flag allowlist, but accept non-flag arguments so probes like
        # `git rev-parse --is-inside-work-tree` outside a repo answer
        # deterministically instead of falling through to the ask card.
        return all(
            (t.text in ok_flags) or (not t.text.startswith("-") and not _is_sensitive_path(t.text))
            for t in rest
        )
    if subcmd == "ls-files":
        ok_flags = {"-m", "--modified", "-o", "--others", "--exclude-standard", "-c", "--cached"}
        return all(
            (t.text in ok_flags) or (not t.text.startswith("-") and _is_allowed_read_path(t))
            for t in rest
        )
    if subcmd == "remote":
        return [t.text for t in rest] in ([], ["-v"], ["--verbose"])
    if subcmd == "tag":
        return [t.text for t in rest] in ([], ["-l"], ["--list"])
    if subcmd == "stash":
        # ``git stash list`` only reads; push/pop/apply/drop are writes
        return [t.text for t in rest] in (["list"], ["list", "--oneline"])
    if subcmd == "fetch":
        # a remote-name fetch: writes refs locally, reads only from the remote
        # the repo is already configured with (no URL argument, no refspec
        # beyond a plain branch name, no options that exec a program)
        if not rest or len(rest) > 2:
            return False
        for tok in rest:
            if tok.text.startswith("-"):
                return False  # --upload-pack, --depth, --all, --prune, ...
        if not _GIT_WRITE_REMOTE_RE.fullmatch(rest[0].text):
            return False
        return len(rest) == 1 or bool(_GIT_WRITE_BRANCH_RE.fullmatch(rest[1].text))
    return False


def _validate_jq(args: list[Token]) -> bool:
    ok_bool = {
        "-r",
        "--raw-output",
        "-c",
        "--compact-output",
        "-e",
        "--exit-status",
        "-s",
        "--slurp",
        "-S",
        "--sort-keys",
        "-M",
        "--monochrome-output",
        "-n",
        "--null-input",
        "-R",
        "--raw-input",
        "--tab",
        "-j",
        "--join-output",
    }
    ok_val2 = {"--arg", "--argjson"}
    i = 0
    seen_filter = False
    while i < len(args):
        tok = args[i]
        a = tok.text
        if not seen_filter and a.startswith("-"):
            if a in ok_bool:
                i += 1
            elif a in ok_val2:
                if i + 2 >= len(args):
                    return False
                i += 3
            else:
                # Blocks -f, --from-file, --rawfile, --slurpfile, --argfile, -L
                return False
        else:
            if not seen_filter:
                seen_filter = True
            elif not _is_allowed_read_path(tok):
                return False
            i += 1
    return seen_filter


def _validate_find(args: list[Token]) -> bool:
    ok_bool = {
        "-print",
        "-print0",
        "-not",
        "!",
        "-a",
        "-and",
        "-o",
        "-or",
        "-prune",  # -prune only skips a path, it never writes
    }
    ok_val = {
        "-name",
        "-iname",
        "-path",
        "-ipath",
        "-type",
        "-maxdepth",
        "-mindepth",
        "-newer",
        "-newermt",
        "-mmin",
        "-mtime",
        "-size",
        "-regex",
    }
    i = 0
    while i < len(args):
        tok = args[i]
        a = tok.text
        if a.startswith("-"):
            if a in ok_bool:
                i += 1
            elif a in ok_val:
                if i + 1 >= len(args) or _is_sensitive_path(args[i + 1].text):
                    return False
                i += 2
            else:
                # Blocks -exec, -execdir, -ok, -okdir, -delete, -fprintf, -fprint, -fls,
                # -fprint0, -fprintf, -execdir, -okdir, -ls
                return False
        else:
            if not _is_allowed_read_path(tok):
                return False
            i += 1
    return True


def _validate_sort(args: list[Token]) -> bool:
    ok_bool = {
        "-r",
        "-n",
        "-u",
        "-h",
        "-V",
        "-f",
        "-b",
        "-i",
        "-s",
        "-g",
        "-M",
        "--reverse",
        "--numeric-sort",
        "--unique",
        "--human-numeric-sort",
        "--version-sort",
    }
    ok_val = {"-k", "-t", "--key", "--field-separator"}
    i = 0
    while i < len(args):
        tok = args[i]
        a = tok.text
        if a.startswith("-"):
            if a in ok_bool or re.fullmatch(r"-[rnuhVfbisgM]+", a):
                i += 1
            elif a in ok_val:
                if i + 1 >= len(args):
                    return False
                i += 2
            else:
                # Blocks -o, --output, --compress-program, --files0-from, -S
                return False
        else:
            if not _is_allowed_read_path(tok):
                return False
            i += 1
    return True


def _validate_rg_or_grep(cmd_name: str, args: list[Token]) -> bool:
    if cmd_name == "rg":
        ok_bool = {
            "-i",
            "--ignore-case",
            "-n",
            "--line-number",
            "-l",
            "--files-with-matches",
            "-c",
            "--count",
            "-v",
            "--invert-match",
            "-F",
            "--fixed-strings",
            "-w",
            "--word-regexp",
            "-S",
            "--smart-case",
            "--files",
            "--hidden",
            "--no-heading",
            "--color=never",
            "-H",
            "--with-filename",
            "-o",
            "--only-matching",
        }
        ok_val = {
            "-g",
            "--glob",
            "-t",
            "--type",
            "-A",
            "-B",
            "-C",
            "-m",
            "--max-count",
            "-e",
            "--regexp",
            "--max-depth",
        }
    else:
        ok_bool = {
            "-i",
            "-n",
            "-l",
            "-c",
            "-v",
            "-F",
            "-E",
            "-w",
            "-r",
            "-R",
            "-q",
            "-s",
            "-h",
            "-H",
            "-o",
            "--ignore-case",
            "--line-number",
            "--extended-regexp",
            "--fixed-strings",
            "--invert-match",
            "--color=never",
        }
        ok_val = {"-A", "-B", "-C", "-m", "-e", "--include", "--exclude", "--exclude-dir"}

    i = 0
    after_dd = False
    explicit_pattern = False
    seen_positional_pattern = False
    while i < len(args):
        tok = args[i]
        a = tok.text
        if a == "--":
            after_dd = True
            i += 1
            continue
        if not after_dd and a.startswith("-"):
            if a in ok_bool or (cmd_name == "grep" and re.fullmatch(r"-[inlcFvEwrRqshHo]+", a)):
                i += 1
            elif cmd_name == "grep" and re.fullmatch(r"-[inlcFvEwrRqshHo]*[ABCm]\d+", a):
                # combined short flag with an attached count: grep -A5 / -nB2 / -C3
                i += 1
            elif "=" in a:
                fl, val = a.split("=", 1)
                if fl not in ok_val or _is_sensitive_path(val):
                    return False
                if fl in ("-e", "--regexp"):
                    explicit_pattern = True
                i += 1
            elif a in ok_val:
                if i + 1 >= len(args) or _is_sensitive_path(args[i + 1].text):
                    return False
                if a in ("-e", "--regexp"):
                    explicit_pattern = True
                i += 2
            else:
                # Blocks rg --pre, --hostname-bin, grep -f
                return False
        else:
            if not explicit_pattern and not seen_positional_pattern:
                if _is_sensitive_path(a):
                    return False
                seen_positional_pattern = True
            elif not _is_allowed_read_path(tok):
                return False
            i += 1
    return True


def _validate_sed(args: list[Token]) -> bool:
    """Allow ONLY `sed -n '<N>[,<M>]p' [file]` (strict line-range print; no e/w/i/f)."""
    if len(args) not in (2, 3) or args[0].text != "-n":
        return False
    if not re.fullmatch(r"\d+(,\d+)?p", args[1].text):
        return False
    return not (len(args) == 3 and not _is_allowed_read_path(args[2]))


_SIMPLE_READ_CMDS: dict[str, tuple[set[str], set[str]]] = {
    "ls": (
        {
            "-l",
            "-a",
            "-la",
            "-al",
            "-lah",
            "-lh",
            "-1",
            "-R",
            "-t",
            "-r",
            "-d",
            "-h",
            "--all",
            "--color=never",
        },
        set(),
    ),
    "cat": ({"-n", "-b", "-A", "-E", "-T", "-s"}, set()),
    "head": ({"-q", "-v"}, {"-n", "-c"}),
    "tail": ({"-q", "-v"}, {"-n", "-c"}),  # no -f / --follow
    "wc": ({"-l", "-w", "-c", "-m", "-L"}, set()),
    "file": ({"-b", "-i", "--brief", "--mime-type"}, set()),
    "stat": (set(), {"-c", "--format"}),
    "uniq": ({"-c", "-d", "-u", "-i"}, set()),
    "cut": ({"-s"}, {"-d", "-f", "-c", "-b"}),
    "tr": ({"-d", "-s", "-c"}, set()),
    "diff": ({"-u", "-q", "-r", "-w", "-b", "-B", "--brief", "--unified"}, {"-U"}),
    "tree": ({"-a", "-d", "-f", "--noreport"}, {"-L", "-I"}),
    "du": ({"-s", "-h", "-sh", "-k", "-m", "-c"}, {"-d", "--max-depth"}),
    "df": ({"-h", "-T", "-P"}, set()),
    "basename": (set(), set()),
    "dirname": (set(), set()),
    "md5sum": (set(), set()),
    "sha1sum": (set(), set()),
    "sha256sum": (set(), set()),
}


def _validate_simple_read(name: str, args: list[Token]) -> bool:
    ok_bool, ok_val = _SIMPLE_READ_CMDS[name]
    i = 0
    while i < len(args):
        tok = args[i]
        a = tok.text
        if a.startswith("-"):
            if (
                a in ok_bool
                or name in ("head", "tail")
                and re.fullmatch(r"-\d+", a)
                or name == "ls"
                and re.fullmatch(r"-[lahtrRd1S]+", a)
                or name == "wc"
                and re.fullmatch(r"-[lwcmL]+", a)
                or name == "uniq"
                and re.fullmatch(r"-[cdui]+", a)
            ):
                i += 1
            elif a in ok_val:
                if i + 1 >= len(args) or _is_sensitive_path(args[i + 1].text):
                    return False
                i += 2
            elif name in ("cut", "head", "tail") and len(a) > 2 and a[:2] in ok_val:
                i += 1
            else:
                return False
        else:
            if name not in ("tr", "basename", "dirname") and not _is_allowed_read_path(tok):
                return False
            if _is_sensitive_path(a):
                return False
            i += 1
    return True


def _validate_segment(seg: list[Token]) -> bool:
    if not seg:
        return False
    while len(seg) > 1 and seg[-1].text in _SAFE_STDERR_REDIRECTS and seg[-1].quoted == "":
        seg = seg[:-1]
    if any(t.text in _SAFE_STDERR_REDIRECTS and t.quoted == "" for t in seg):
        return False

    cmd_tok = seg[0]
    if cmd_tok.quoted != "" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", cmd_tok.text):
        return False

    name, args = cmd_tok.text, seg[1:]
    if name in _TYPED_TOOL_COMMANDS:
        # Never read-only: the typed MCP tool is the path (see the table above).
        return False
    if name == "cd":
        return len(args) == 1 and _is_safe_workspace_dir(args[0].text)
    if name in ("pwd", "whoami", "true"):
        return len(args) == 0
    if name == "sleep":
        # a literal wait (poll loops): no side effect, no argument injection
        return len(args) == 1 and bool(re.fullmatch(r"\d+(\.\d+)?", args[0].text))
    if name == "date":
        return all(
            (a.text in ("-u", "--utc", "-I", "--iso-8601") or a.text.startswith("+")) for a in args
        )
    if name == "which":
        return len(args) >= 1 and all(re.fullmatch(r"[A-Za-z0-9._-]+", a.text) for a in args)
    if name == "command":
        # ONLY the lookup form (``command -v``/``-V``): ``command ls`` would
        # execute its argument and is never read-only.
        return (
            len(args) >= 2
            and args[0].text in ("-v", "-V")
            and all(re.fullmatch(r"[A-Za-z0-9._-]+", a.text) for a in args[1:])
        )
    if name == "echo":
        return all(not _is_sensitive_path(a.text) for a in args)
    if name == "kubectl":
        return _validate_kubectl(args)
    if name == "git":
        return _validate_git(args)
    if name == "jq":
        return _validate_jq(args)
    if name == "find":
        return _validate_find(args)
    if name == "sort":
        return _validate_sort(args)
    if name in ("rg", "grep"):
        return _validate_rg_or_grep(name, args)
    if name == "sed":
        return _validate_sed(args)
    if name in _SIMPLE_READ_CMDS:
        return _validate_simple_read(name, args)
    # prom-query and loki-query are intentionally omitted until their wrapper
    # scripts in the container image are audited; prefer mcp__prometheus-* and mcp__loki__*.
    return False


def _split_segments(command: str) -> list[list[Token]] | None:
    """Tokenize and split into segments, or None when the command is not parseable."""
    tokens = tokenize_strict_posix(command)
    if not tokens:
        return None
    segments: list[list[Token]] = []
    cur: list[Token] = []
    for tok in tokens:
        if tok.is_op:
            if not cur:
                return None
            segments.append(cur)
            cur = []
        else:
            cur.append(tok)
    if not cur or len(segments) + 1 > _MAX_SEGMENTS:
        return None
    segments.append(cur)
    return segments


def is_safe_read_only_bash(command: str) -> bool:
    """Return True iff `command` stays strictly within the allowlisted read-only POSIX subset."""
    segments = _split_segments(command)
    if segments is None:
        return False
    return all(_validate_segment(seg) for seg in segments)


# ---------------------------------------------------------------------------
# Typed-tool precedence
#
# Some operations have a first-class MCP tool in this deployment, and the bash
# form of the same operation is deliberately NOT allowed (see the
# prom-query/loki-query note in _validate_segment).  Those commands get their
# own label so the admin tool policy can say "use the MCP tool" instead of
# letting them fall into the generic ``ask-bash`` card, where the reason for
# the prompt is invisible.  Only names the deployment actually ships are
# listed: kubectl stays here on purpose because lmg-labs01 has no authenticated
# API endpoint, so the read-only kubectl verbs (allowlisted above) are the only
# way to reach the cluster.
# ---------------------------------------------------------------------------

_TYPED_TOOL_COMMANDS: dict[str, str] = {
    # the typed github MCP (mcp__github__*) is the only GitHub path; the
    # image's gh/git token wrappers were removed in fork 442d9f72
    "gh": "mcp__github__*",
    "hub": "mcp__github__*",
    # the image ships these wrappers, but the audited loki/prometheus MCP
    # tools are the supported path (mcp__loki__loki_*, mcp__prometheus-*__*)
    "prom-query": "mcp__prometheus-*__query_range",
    "loki-query": "mcp__loki__loki_query_range",
}


def _first_words_of_segments(command: str) -> list[str]:
    """Leading words of each segment, skipping inline ``VAR=value`` assignments.

    The deny row must fire even when the lexer refuses the command (an
    unsupported construct, an over-long command): a refused command is not
    read-only either way, so what matters is only which program the agent
    reached for.  Deliberately lexical and permissive — a miss here only means
    the generic ``bash`` card, never an auto-approval.
    """
    words: list[str] = []
    for line in re.split(r"[\n\r]|&&|\|\||[|;]", command):
        stripped = line.strip()
        if not stripped:
            continue
        for index, word in enumerate(stripped.split()):
            if _ENV_ASSIGN_RE.fullmatch(word):
                continue
            # only leading words count: a quoted argument ("gh pr view") is
            # data, not a program the agent is invoking
            if index > 0 and (word.startswith(('"', "'")) or word.endswith(('"', "'"))):
                break
            words.append(word.strip("'\"$((").strip(")'\""))  # noqa: B005 - a set of decoration chars
            if len(words) >= 4:
                break
    return words


_ENV_ASSIGN_RE = re.compile(r"""['"]?[A-Za-z_][A-Za-z0-9_]*=['"]?\S*""")


def bash_typed_tool_command(command: str) -> str | None:
    """Return the MCP tool a bash command should have used, else None.

    Independent of read-only verification: a command can be harmless and still
    be routed to its typed tool.  Lexical on purpose, so an unparsable command
    that plainly names ``gh`` still gets the label (and the deny row).
    """
    for head in _first_words_of_segments(command):
        tool = _TYPED_TOOL_COMMANDS.get(head)
        if tool is not None:
            return tool
    return None


# ---------------------------------------------------------------------------
# Deterministic git-write label
#
# `git add` / `git commit` / `git push` are writes, so they never get
# ``bash:read_only``; without a label of their own they fall into ``ask bash*``
# and every delivery step raised a human card.  This verifier gives the narrow
# write form its own deterministic label (``bash:git_write``) so one admin
# policy row can allow exactly this subset:
#
#   * every segment is ``git`` (optionally ``--no-pager`` / ``-C <workspace>``)
#     with subcommand add | commit | push;
#   * push is branch-scoped: ``git push [<remote>] <branch>`` where branch and
#     remote match ^[A-Za-z0-9._/-]+$ — no refspecs, no ``--force``/``-f``, no
#     ``--delete``, no ``--tags``, no ``-u``/``--set-upstream`` (a missing
#     upstream must fail loudly, not silently reconfigure the branch);
#   * commit carries no amend/allow-empty/etc. beyond -m/-m messages;
#   * no path argument leaves /workspace.
#
# The GitHub App installation, branch rulesets and the credential helper stay
# the real write/merge boundaries; this label only decides that the *local*
# git steps do not need a human card.  Everything else (checkout, rebase,
# reset, merge, clean, stash, config, ...) keeps the plain ``bash`` label.
# ---------------------------------------------------------------------------

_GIT_WRITE_SUBCOMMANDS = frozenset({"add", "commit", "push"})
_GIT_WRITE_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
_GIT_WRITE_REMOTE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_GIT_COMMIT_OK_FLAGS = frozenset({"-m", "--message", "-a", "--all", "--allow-empty"})


def _is_git_write_add(args: list[Token]) -> bool:
    """git add [-A|--all] [-p?] <workspace paths...>; never -i/-e/--edit."""
    if not args:
        return False
    i = 0
    while i < len(args):
        a = args[i].text
        if a in ("-A", "--all", "-u", "--update", "-n", "--dry-run"):
            i += 1
            continue
        if a.startswith("-"):
            return False
        # git add paths stay inside /workspace: the read-only roots /tmp and
        # /data exist for scratch reads, not for staging files into the repo.
        # A relative path is resolved against the (workspace) cwd, as before.
        if _is_sensitive_path(a):
            return False
        if a.startswith("/") and not _is_inside_workspace(a):
            return False
        i += 1
    return True


def _is_git_write_commit(args: list[Token]) -> bool:
    """git commit [-m msg]... [-a]; never --amend/--allow-empty/... beyond the set."""
    if not args:
        return False
    i = 0
    saw_message = False
    while i < len(args):
        a = args[i].text
        if a in ("-m", "--message"):
            # the next token must be a quoted-or-plain message, never a flag
            if i + 1 >= len(args):
                return False
            if args[i + 1].text.startswith("-") and args[i + 1].quoted == "":
                return False
            saw_message = True
            i += 2
            continue
        if a.startswith("--message="):
            saw_message = True
            i += 1
            continue
        if a in ("-F", "--file"):
            # a commit message read from a file: only a workspace file (the
            # git dir is refused by the sensitive-path rule, so ``-F
            # .git/COMMIT_MSG_TMP`` is not part of the narrow form)
            if i + 1 >= len(args) or not _is_allowed_read_path(args[i + 1]):
                return False
            saw_message = True
            i += 2
            continue
        if a in _GIT_COMMIT_OK_FLAGS:
            if a in ("-a", "--all"):
                i += 1
                continue
            return False
        if a.startswith("-"):
            return False
        # a bare path argument to commit is not part of the narrow form
        return False
    return saw_message


def _is_git_write_push(args: list[Token]) -> bool:
    """git push [<remote>] <branch>; no flags, no refspecs, no force/delete."""
    if not args or len(args) > 2:
        return False
    for tok in args:
        if tok.text.startswith("-"):
            return False  # --force, -f, --delete, --tags, -u, ... all rejected
    if len(args) == 1:
        return bool(_GIT_WRITE_BRANCH_RE.fullmatch(args[0].text))
    remote, branch = args[0].text, args[1].text
    if not (_GIT_WRITE_REMOTE_RE.fullmatch(remote) and _GIT_WRITE_BRANCH_RE.fullmatch(branch)):
        return False
    # a refspec (src:dst) is never a plain branch name
    return ":" not in branch and ":" not in remote


def _validate_git_write_segment(seg: list[Token]) -> bool:
    if not seg:
        return False
    while len(seg) > 1 and seg[-1].text in _SAFE_STDERR_REDIRECTS and seg[-1].quoted == "":
        seg = seg[:-1]
    if any(t.text in _SAFE_STDERR_REDIRECTS and t.quoted == "" for t in seg):
        return False
    cmd_tok = seg[0]
    if cmd_tok.quoted == "" and cmd_tok.text == "cd":
        # a leading ``cd /workspace/<repo>`` is a directory change, not a write
        return (
            len(seg) == 2
            and not _is_sensitive_path(seg[1].text)
            and _is_inside_workspace(seg[1].text)
        )
    if cmd_tok.quoted != "" or cmd_tok.text != "git":
        return False
    args = seg[1:]
    i = 0
    while i < len(args) and args[i].text.startswith("-"):
        flag = args[i].text
        if flag == "--no-pager":
            i += 1
        elif flag == "-C":
            if i + 1 >= len(args) or not _is_inside_workspace(args[i + 1].text):
                return False
            i += 2
        elif flag == "-c" and i + 1 < len(args) and _is_identity_config(args[i + 1].text):
            # the agent sets committer identity inline when the pod has no
            # global git config; any other -c key stays refused
            i += 2
        else:
            return False  # -c (non-identity), --git-dir, --work-tree, --exec-path, ...
    if i >= len(args):
        return False
    subcmd, rest = args[i].text, args[i + 1 :]
    if subcmd not in _GIT_WRITE_SUBCOMMANDS:
        return False
    if subcmd == "add":
        return _is_git_write_add(rest)
    if subcmd == "commit":
        return _is_git_write_commit(rest)
    return _is_git_write_push(rest)


def bash_git_write_command(command: str) -> bool:
    """True iff every segment is the narrow, deterministic git-write form.

    Independent of the read-only validator (a write is never read-only) and of
    the typed-tool table.  Used by ``_prepare_bash`` to emit the
    ``bash:git_write`` approval label; an unparseable command returns False and
    keeps the plain ``bash`` label (fail-closed).
    """
    segments = _split_segments(command)
    if segments is None:
        return False
    return all(_validate_git_write_segment(seg) for seg in segments)


_STORAGE_PREFIXES = (
    "/workspace",
    "/data",
    "/tmp",
    "/run/turnstone",
    # read-only system paths the deployment legitimately uses
    "/dev/null",
    "/usr/",
    "/bin/",
    "/etc/ssl/",
    "/etc/passwd",
    "/proc/self",
    "/var/fpdb/",
)


_OUTSIDE_PATH_RE = re.compile(r"(?<![\w./-])/[A-Za-z0-9._~@%+=:,][A-Za-z0-9._~@%+=:/,-]*")


def bash_references_outside_workspace(command: str) -> bool:
    """True iff the command lexically names an absolute path outside the pod's own storage.

    The pod mounts only /workspace, /data, /tmp, /run/turnstone* and the read
    system; an absolute path anywhere else (e.g. an operator workstation path
    like /home/<user>/...) cannot exist there, so a run that reaches for one
    should be denied deterministically instead of waiting on a human card.
    Deliberately lexical and permissive (like ``bash_typed_tool_command``): a
    false positive only costs a deterministic deny, never an approval.
    Relative paths, ``~`` and env vars are NOT matched (they resolve inside
    the workspace or are handled by the read-only validator).

    The scan skips **single-quoted** text: inside '...' the shell expands
    nothing, so a quoted operand like ``sed -n '/^a/,/^b/p'`` is a literal
    program expression, not a path. That was a real false positive (2026-12-31
    production run: three legitimate sed/grep reads denied as
    ``/^...` + ``/p``). A path the shell actually acts on is unquoted, in
    double quotes (which the shell expands), or a ``$()`` substitution --
    all of those are still scanned.
    """
    for match in re.finditer(r"""'[^']*'|"[^"]*"|[^'"]+""", command):
        chunk = match.group(0)
        if chunk.startswith("'"):
            continue
        for sub in _OUTSIDE_PATH_RE.finditer(chunk):
            path = sub.group(0)
            if any(
                path == p or path.startswith(p if p.endswith("/") else p + "/")
                for p in _STORAGE_PREFIXES
            ):
                continue
            # anything under /run or /var/run is pod runtime/config territory
            # (kubeconfigs, secrets) — never "a path that cannot exist", so it is
            # not this label's business; the read-only validator already gates it.
            if path.startswith(("/run/", "/run", "/var/run/")):
                continue
            return True
    return False


# ---------------------------------------------------------------------------
# Read-only kubectl label
#
# The strict lexer refuses any command containing ``{``/``}`` (brace
# expansion), so a ``kubectl ... -o 'jsonpath={...}'`` or a shell-variable
# chain (``K="kubectl ..."; $K get ...``) is never ``bash:read_only`` and
# falls into ``ask bash*`` — a human card for a command that is plainly a
# read.  The kubectl RBAC boundary is the real safety control here (the four
# mounted ``/run/turnstone-kubeconfigs/*.yaml`` are all
# ``ai-agent-readonly``: no writes, no secrets), so a *lexical* kubectl-read
# label lets one admin policy row auto-approve the read shape without
# widening the strict validator.
#
# Deliberately lexical and permissive, like ``bash_typed_tool_command``: a
# false positive costs an auto-approved READ, never a write.  The command must
#   * invoke ``kubectl`` (leading word of a segment, after any ``VAR=`` prefix
#     and ``--kubeconfig <mounted>``), and
#   * contain no mutating subcommand or flag anywhere in the string
#     (apply/delete/patch/edit/replace/scale/run/exec/port-forward/cp/debug/
#     drain/cordon/uncordon/taint/label/annotate/rollout/auth/create/... and
#     ``--force``, ``-f``, ``--raw``, ``--token``, ``--server``, ``-o ...-file``).
# Anything else keeps the existing labels.
# ---------------------------------------------------------------------------

_KUBECTL_READ_SUBCOMMANDS = frozenset(
    {
        "get",
        "describe",
        "logs",
        "top",
        "events",
        "explain",
        "api-resources",
        "api-versions",
        "version",
        "config",
        "cluster-info",
        "auth",
        "diff",
        "wait",
    }
)
# Subcommands and flags that can change cluster state or leak a credential.
_KUBECTL_WRITE_TOKENS = frozenset(
    {
        "apply",
        "delete",
        "patch",
        "edit",
        "replace",
        "scale",
        "run",
        "exec",
        "attach",
        "cp",
        "debug",
        "drain",
        "cordon",
        "uncordon",
        "taint",
        "label",
        "annotate",
        "rollout",
        "create",
        "expose",
        "set",
        "start",
        "stop",
        "restart",
        "port-forward",
        "proxy",
        "certificate",
        "token",
    }
)
_KUBECTL_WRITE_FLAG_TOKENS = (
    "--force",
    "--raw",
    "--token",
    "--server",
    "--username",
    "--password",
    "-f=",
    "--filename",
    "-k=",
    "--kustomize",
    "--prune",
    "--overwrite",
    "jsonpath-file",
    "custom-columns-file",
    "go-template-file",
    "template-file",
)


def _shell_words(command: str) -> tuple[list[list[tuple[str, bool]]], list[str]]:
    """Quote-aware word split of a command, per shell segment.

    Returns ``(segments, redirections)``: each segment is a list of
    ``(word, is_quoted)`` pairs, and ``redirections`` is the list of redirection
    operators the command contains (``>``, ``2>``, ``>>``, ``<``, ...).
    A quoted word is DATA
    (an argument), never a command: a ``grep -E \'nodeplugin|NAME\'`` or an
    ``echo "=== start times ==="`` must not be read as a program or as a
    mutating subcommand. Unquoted words are what the shell actually runs.

    Deliberately simple: it splits on whitespace and the shell separators,
    tracking single and double quotes (with backslash escapes inside double
    quotes) so a separator inside a quoted string does not split. It does NOT
    evaluate variables, substitutions or heredocs — those tokens are simply
    unquoted words, and the caller treats every unquoted word with the same
    suspicion a plain split would.
    """
    segments: list[list[tuple[str, bool]]] = []
    words: list[tuple[str, bool]] = []
    buf: list[str] = []
    quoted = False  # the current word contained a quoted portion
    redirections: list[str] = []
    i, n = 0, len(command)

    def flush_word() -> None:
        nonlocal buf, quoted
        if buf or quoted:
            words.append(("".join(buf), quoted))
        buf = []
        quoted = False

    def flush_segment() -> None:
        nonlocal words
        flush_word()
        if words:
            segments.append(words)
        words = []

    while i < n:
        ch = command[i]
        if ch in (" ", "\t"):
            flush_word()
            i += 1
            continue
        if ch == "\\" and i + 1 < n and command[i + 1] in ("\n", "\r"):
            # a shell line continuation: backslash-newline is removed before
            # tokenizing, so the continued line is part of the same command
            # (multi-line ``helm template ... \`` forms). Skip it and any
            # leading whitespace of the continuation line.
            i += 2
            while i < n and command[i] in (" ", "\t"):
                i += 1
            continue
        if ch in ("\n", "\r", ";", "|", "&"):
            # every separator ends a segment; a doubled one (``&&``, ``||``)
            # is a single operator, so consume both characters
            flush_segment()
            i += 2 if i + 1 < n and command[i + 1] == ch else 1
            continue
        if ch in (">", "<"):
            # a redirection is metadata, not a program: consume the operator
            # (including ``2>``, ``2>&1``, ``>>``, ``&>``) and the target word
            # so neither becomes a bogus segment.  The caller decides whether a
            # command may redirect at all: the operator is recorded in
            # ``redirections`` so a companion can accept only the safe stderr
            # forms (``2>/dev/null``, ``2>&1``), as the strict validator does.
            fd = ""
            if buf and buf[-1].isdigit():
                fd = buf.pop()  # the fd number belongs to the redirection
            flush_word()
            op = fd + ch
            i += 1
            if i < n and command[i] in (">", "<", "&"):
                op += command[i]
                i += 1
            while i < n and command[i] in (" ", "\t"):
                i += 1
            # consume the target word (quoted or bare)
            target_start = i
            if i < n and command[i] in ("'", '"'):
                quote = command[i]
                i += 1
                while i < n and command[i] != quote:
                    i += 1
                i += 1
            else:
                while i < n and command[i] not in (" ", "\t", "\n", "\r", ";", "|"):
                    i += 1
            if i == target_start:
                i += 1
            # record the whole redirection (operator + target) so the caller
            # can match the safe stderr forms ``2>&1`` / ``2>/dev/null``
            redirections.append(op + command[target_start:i])
            continue
        if ch == "'":
            quoted = True
            j = command.find("'", i + 1)
            if j == -1:
                buf.append(command[i + 1 :])
                i = n
                break
            buf.append(command[i + 1 : j])
            i = j + 1
            continue
        if ch == '"':
            quoted = True
            j = i + 1
            while j < n and command[j] != '"':
                if command[j] == "\\" and j + 1 < n:
                    buf.append(command[j + 1])
                    j += 2
                    continue
                buf.append(command[j])
                j += 1
            i = j + 1 if j < n else n
            continue
        buf.append(ch)
        i += 1

    flush_segment()
    return segments, redirections


def _only_safe_stderr_redirections(redirections: list[str]) -> bool:
    """True iff every redirection is one the strict validator also accepts.

    Only ``2>&1`` and ``2>/dev/null`` are allowed in a read-only command: any
    other operator (``>``, ``>>``, ``<``, ``3>``) can write or read through the
    shell, which the lexical companions must not auto-approve.
    """
    return all(op in _SAFE_STDERR_REDIRECTS for op in redirections)


_KUBECTL_FILTER_PROGRAMS = frozenset(
    {
        "grep",
        "egrep",
        "fgrep",
        "rg",
        "tr",
        "cut",
        "head",
        "tail",
        "sort",
        "uniq",
        "wc",
        "awk",
        "sed",
        "jq",
        "column",
        "cat",
        "echo",
        "true",
        "getent",
        "nslookup",
        "dig",
        "host",
        "ping",
        "cd",
        "ls",
        "rev",
        "paste",
        "nl",
        "fold",
        "fmt",
        "tac",
    }
)


def bash_kubectl_read_command(command: str) -> bool:
    """True iff the command is lexically a read-only kubectl invocation.

    Independent of the strict lexer (which refuses ``{``/``}`` and shell
    variables): this is the permissive companion that lets the admin policy
    auto-approve read-only kubectl without weakening ``is_safe_read_only_bash``.
    A command that names no kubectl, or that contains any mutating subcommand
    or credential-leaking flag, returns False and keeps its existing label.

    The check is quote-aware: only the UNQUOTED words are programs or flags.
    A quoted argument (``grep -E \'nodeplugin|NAME\'``, ``echo "=== start ==="``)
    is data and must not be mistaken for a mutating subcommand or a program.
    """
    if "kubectl" not in command:
        return False
    segments, redirections = _shell_words(command)
    if not segments:
        return False
    if not _only_safe_stderr_redirections(redirections):
        return False
    saw_kubectl = False
    for words in segments:
        # The segment's *unquoted* words are what the shell will run. Every
        # unquoted word is also checked against the mutating-subcommand and
        # dangerous-flag sets (a flag is never quoted in practice; a quoted one
        # is data, so it cannot change cluster state).
        unquoted = [w for w, is_quoted in words if not is_quoted]
        lowered = [w.lower() for w in unquoted]
        for word in lowered:
            base = word.lstrip("-")
            if base in _KUBECTL_WRITE_TOKENS:
                return False
        # The dangerous-flag check covers QUOTED words as well: a quoted value
        # is still an argument kubectl acts on, and ``-o
        # "go-template-file=/run/turnstone-secrets/x"`` reads a credential no
        # matter how it is quoted.
        all_words = [w.lower() for w, _ in words]
        for flag in _KUBECTL_WRITE_FLAG_TOKENS:
            if any(flag in w for w in all_words):
                return False
        if not unquoted:
            # a segment of quoted data only (``"..."`` continuation): carry no
            # program, nothing to validate
            continue
        first = unquoted[0]
        if first == "kubectl" or first.startswith("$"):
            saw_kubectl = True
            continue
        # ``K="kubectl ..."`` — the assignment segment itself names kubectl
        if first.startswith("kubectl=") or "=kubectl" in first or first.endswith("kubectl"):
            saw_kubectl = True
            continue
        # a pipe/filter segment (grep, tr, head, ...) is fine; anything else
        # that is not a known read filter disqualifies the command.
        if first not in _KUBECTL_FILTER_PROGRAMS:
            return False
    return saw_kubectl


# ---------------------------------------------------------------------------
# Read-only helm label
#
# ``helm template`` / ``helm lint`` / ``helm version`` render or read charts
# from the local filesystem: no cluster call, no write, no program executed.
# They are not ``bash:read_only`` (the strict lexer refuses ``--set
# key={...}`` and the CLI is not in the closed allowlist), so a plain chart
# render raised a human card on every verification pass.  This companion label
# lets one admin policy row auto-approve exactly the local render/read verbs.
#
# Deliberately narrow: the render subcommands only, and a closed flag set.
# Anything that talks to a cluster (``--dry-run=server``, ``--kubeconfig``,
# ``--kube-context``), writes (``--output-dir``, ``--untar``, ``--repo``) or
# executes a program (``--post-renderer``) disqualifies the command and it
# keeps the plain ``bash`` card.
# ---------------------------------------------------------------------------

_HELM_READ_SUBCOMMANDS = frozenset({"template", "lint", "version", "show", "dependency"})
_HELM_READ_BOOL_FLAGS = frozenset(
    {
        "--skip-tests",
        "--include-crds",
        "--no-hooks",
        "--devel",
        "--short",
        "--namespace-default",
        "--with-subcharts",
        "--skip-schema-validation",
    }
)
_HELM_READ_VAL_FLAGS = frozenset(
    {
        "-f",
        "--values",
        "--set",
        "--set-string",
        "--set-file",
        "--show-only",
        "-n",
        "--namespace",
        "--version",
        "--kube-version",
        "-s",
        "--strict",
    }
)
# Value flags whose argument is chart data (a Go template value), not a file
# helm reads: ``--set foo=/etc/loki/rules/fake`` is a rendered setting, NOT a
# sensitive path, so the sensitive-path check must not apply to its value.
_HELM_DATA_VAL_FLAGS = frozenset({"--set", "--set-string"})
_HELM_WRITE_OR_EXEC_FLAGS = (
    "--post-renderer",
    "--output-dir",
    "untar",
    "--repo",
    "--kubeconfig",
    "--kube-context",
    "--kube-apiserver",
    "--dry-run",
    "--wait",
    "--atomic",
    "--install",
    "--upgrade",
    "--force",
    "--dependency-update",
    "--create-namespace",
    "--ca-file",
    "--key-file",
    "--cert-file",
    "--username",
    "--password",
    "--generate-name",
    "--name-template",
    "--reuse-values",
    "--reset-values",
    "--reset-then-reuse-values",
)


def bash_helm_read_command(command: str) -> bool:
    """True iff every segment is a local read-only ``helm`` render/inspect.

    Independent of the strict lexer (which refuses ``{{ }}`` in chart
    arguments): a chart render is a local read, so it gets its own label
    instead of the generic ``bash`` approval card.  Any cluster contact,
    write or program-executing flag returns False (fail closed).
    """
    if "helm" not in command:
        return False
    raw_segments, redirections = _shell_words(command)
    if not raw_segments:
        return False
    if not _only_safe_stderr_redirections(redirections):
        return False
    saw_helm = False
    for raw in raw_segments:
        words = [w for w, _is_quoted in raw]
        if not words:
            return False
        # a ``cd <workspace>`` prefix is part of the render invocation
        if words[0] == "cd":
            if len(words) != 2 or not _is_safe_workspace_dir(words[1]):
                return False
            continue
        lowered = [w.lower() for w in words]
        for bad in _HELM_WRITE_OR_EXEC_FLAGS:
            if any(bad in w for w in lowered):
                return False
        if words[0] == "helm":
            saw_helm = True
            if len(words) < 2:
                return False
            sub = words[1]
            if sub == "dependency":
                # ``helm dependency list`` reads; build/update write
                if len(words) < 3 or words[2] != "list":
                    return False
            elif sub not in _HELM_READ_SUBCOMMANDS:
                return False
            i = 2
            while i < len(words):
                tok = words[i]
                if tok.startswith("-"):
                    if tok in _HELM_READ_BOOL_FLAGS:
                        i += 1
                        continue
                    flag, sep, val = tok.partition("=")
                    if flag in _HELM_READ_VAL_FLAGS:
                        # ``--flag=value`` carries its value inline; the spaced
                        # ``--flag value`` form takes the next word. A value flag
                        # with no value at all is rejected.
                        if sep:
                            if flag not in _HELM_DATA_VAL_FLAGS and _is_sensitive_path(val):
                                return False
                            i += 1
                            continue
                        if i + 1 >= len(words):
                            return False
                        if flag not in _HELM_DATA_VAL_FLAGS and _is_sensitive_path(words[i + 1]):
                            return False
                        i += 2
                        continue
                    return False
                # positional: a chart path/reference or release name.  A chart
                # path must stay inside the pod's storage roots (a bare name and
                # ``./subdir`` resolve against the workspace cwd).
                if tok.startswith("/") and not _is_read_root(tok):
                    return False
                if _is_sensitive_path(tok):
                    return False
                i += 1
            continue
        # a pipe into a known read filter is fine (``helm template ... | grep``)
        if words[0] in _KUBECTL_FILTER_PROGRAMS:
            continue
        return False
    return saw_helm
