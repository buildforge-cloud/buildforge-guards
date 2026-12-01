#!/usr/bin/env python3
"""Refuse an agent's push to a protected branch, and its merge of a pull request.

A Claude Code `PreToolUse` hook on `Bash`. Stdlib only, with the shell reader
`shellparse.py` beside it: copy both files, wire this one, done (README.md).

## Why

⚠️ **On a repo that deploys on push, an agent's push to main goes live
unreviewed.** "Never push to main" in a prompt is prose, and it holds until
the one turn the agent reads past it. Branch protection would stop it on the
server, but not every plan has it for every repo. This makes the rule code,
in the session itself: the agent pushes a branch of its own and opens a pull
request, and a person merges it.

## What it refuses

- `git push` (git's own options, such as `-C <dir>`, first) to a protected
  branch, as a refspec's destination: `main`, `HEAD:main`, `+x:main`,
  `x:refs/heads/main`, `x:heads/main`, `:main`, `--delete main`.
- A push that names no branch (`git push`, `git push origin`, `git push
  origin HEAD`): it goes to the current branch, which the guard does not read.
  So do `--all`, `--mirror` and `--branches`, which name none. `--tags` with
  no refspec pushes tags only, and passes.
- A ref the shell fills in (`$BRANCH`, `"$(git branch --show-current)"`, a
  backtick): the guard cannot read it before it runs.
- A wildcard refspec (`refs/heads/*`), and a bare `:`: each pushes every
  branch it matches.
- `gh pr merge` (`-R` may come before `merge`).
- `gh api` with any method but GET (a field or `--input` and no method is a
  POST) to `repos/<owner>/<repo>/` `pulls/<n>/merge`, `merges`,
  `merge-upstream`, `contents/<path>` (with no branch it commits to the
  default one) or `git/refs`, also as a full URL; and `gh api graphql`
  naming `mergePullRequest`, `enablePullRequestAutoMerge`,
  `enqueuePullRequest`, `mergeBranch`, `createCommitOnBranch`,
  `updateRef(s)` or `deleteRef`.

Each simple command of the call is read (shellparse.py): after `&&`, `;` or a
new line, over a line continuation, in a heredoc fed to a shell, behind
`VAR=x`, `timeout`, `sudo`, `nohup` and the other wrappers, and after `if`,
`then`, `!` and the like. Text that only names a push, such as a commit
message or a heredoc body, is not a push.

The protected branches are `main` and `master`, and each one the
`push_guard` section of `.claude/guards.json` lists. The list only adds.

## What it does not catch

A push or merge a program runs (a script file, `bash -c '...'`, `env -S
'...'`, a Python subprocess), one inside `"$(...)"` or backticks within
double quotes, a wrapper shellparse does not name (`doas`, `ionice`,
`chrt`, `flock`), a git or gh alias, a push refspec in git's config, a
graphql query read from a file, a `.claude/guards.json` that is a named pipe
(the read waits until the hook's timeout). README.md lists each one. It
reads the agent's Bash calls only.

## What it will never do

⚠️ **It never refuses because of its own trouble.** A payload it cannot read,
a config it cannot use, a missing shellparse.py or an exception of its own
allows the call; the last two say why on stderr.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

__version__ = "0.3.0"

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)  # shellparse.py beside this file, under `python3 -I` too
try:
    import shellparse
except ImportError:  # copied without its reader: main() allows each call and says why
    shellparse = None

# Where a project tunes this guard, relative to its root.
CONFIG = Path(".claude") / "guards.json"
DEFAULT_BRANCHES = frozenset({"main", "master"})

GIT_TAKES = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source"}  # before its verb
PUSH_TAKES = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}  # take the next word
UNNAMED = {"HEAD", "@"}  # the current branch, which the guard does not read
MAYBE = re.compile(r"\bgit\b.*\bpush\b|\bgh\b.*(?:merge|\bapi\b)", re.I | re.S)  # neither: nothing to refuse
# REST routes that merge or write a branch: a contents PUT with no branch commits to the default one
WRITE_API = re.compile(r"/?repos/[^/]+/[^/]+/(?:pulls/\d+/merge|merges|merge-upstream|contents/.*"
                       r"|git/refs(?:/.*)?)/?")
URL_HOST = re.compile(r"^https?://[^/]+/(?:api/v3/)?")  # gh api takes a full URL too
WRITE_GRAPHQL = re.compile(r"\b(?:mergePullRequest|enablePullRequestAutoMerge|enqueuePullRequest|mergeBranch"
                           r"|createCommitOnBranch|updateRefs?|deleteRef)\b")
# gh's options, for parsed(): -R before a verb, and gh api's that take a value
REPO = {"-R", "--repo"}
METHOD = {"-X", "--method"}
FIELDS = {"-f", "--raw-field", "-F", "--field"}
API_TAKES = METHOD | FIELDS | {"--input", "-H", "--header", "-q", "--jq", "-t", "--template", "--hostname",
                               "-p", "--preview", "--cache"}

# Each refusal's text. refusal() returns it with its rule's name, which a
# wrapper can log it under.
UNNAMED_WHY = "a `git push` that names no branch can push the default branch: name the branch"
FILLED_WHY = "the shell fills in `{ref}`, so the branch cannot be read before it runs: name the branch"
CURRENT_WHY = "`git push {remote} {ref}` pushes the current branch: name the branch"
WILDCARD_WHY = "`{ref}` pushes every branch it matches, the default one too"
DEFAULT_WHY = "a push to {branch}, a protected branch"
MERGE_WHY = "`gh pr merge` merges"
API_WHY = "`gh api -X {method} {endpoint}` merges or writes a branch"
GRAPHQL_WHY = "a graphql mutation that merges or writes a branch"

ADVICE = (
    "Push a branch of your own and open a pull request for it: git push -u origin <branch>, "
    "then gh pr create. A person reviews it and merges it.\n"
    "If the person asked you for this push or merge, tell them the guard stopped it, "
    "and let them run it themselves."
)


def load_config(project: str) -> frozenset[str]:
    """DEFAULT_BRANCHES, and each branch the `push_guard` section of
    `<project>/.claude/guards.json` lists under `protected_branches`.

    ⚠️ **The list only ADDS to the default, and a config this cannot use is
    ignored, never fatal**: no file, not JSON, not an object, or a list that
    is not a list of strings all leave the default. A typo in an optional file
    must not switch the guard off, and must never make it block work by
    itself. Bytes, so JSON's UTF-16 and UTF-32 are read too.
    """
    try:
        data = json.loads((Path(project) / CONFIG).read_bytes())
        section = data.get("push_guard") if isinstance(data, dict) else None
        listed = section.get("protected_branches") if isinstance(section, dict) else None
    except Exception:  # noqa: BLE001 -- a config it cannot read is no config
        listed = None
    if isinstance(listed, list) and all(isinstance(name, str) for name in listed):
        return DEFAULT_BRANCHES | frozenset(listed)
    return DEFAULT_BRANCHES


def git_verb(words: list[str]) -> list[str]:
    """The words from git's verb on, past its global options (-C <dir>, -c <k=v>, --no-pager)."""
    at = 0
    while at < len(words) and words[at].startswith("-"):
        at += 2 if words[at] in GIT_TAKES else 1
    return words[at:]


def push_why(words: list[str], protected: frozenset[str]) -> tuple[str, str] | None:
    """(rule, why) a `git push` with these words (after push) is refused; None when it passes."""
    named, flags, rest = [], set(), iter(words)
    for word in rest:
        if word in PUSH_TAKES:
            next(rest, None)
        elif word.startswith("-"):
            flags.add(word)
        else:
            named.append(word)
    if len(named) < 2:  # but --tags with no refspec pushes tags only
        return None if "--tags" in flags else ("unnamed", UNNAMED_WHY)
    for ref in named[1:]:
        if "$" in ref or "`" in ref:
            return "unnamed", FILLED_WHY.format(ref=ref)
        _, colon, destination = ref.lstrip("+").rpartition(":")
        # an empty one: a bare `:` pushes every branch with a match, as a wildcard does
        branch = destination.removeprefix("refs/").removeprefix("heads/")
        if not colon and branch in UNNAMED:
            return "current", CURRENT_WHY.format(remote=named[0], ref=ref)
        if "*" in branch or not branch:
            return "wildcard", WILDCARD_WHY.format(ref=ref)
        if branch in protected:
            return "default", DEFAULT_WHY.format(branch=branch)
    return None


def parsed(words: list[str], takes: set[str]) -> tuple[list[tuple[str, str]], list[str]]:
    """([(option, value)], [the other words]) of gh's words: an option in takes gets the
    next word, or its value after = (--method=PUT) or joined to a short one (-XPUT)."""
    pairs, others, rest = [], [], iter(words)
    for word in rest:
        name, mark, value = word.partition("=")
        if word in takes:
            pairs.append((word, next(rest, "")))
        elif mark and name.startswith("--") and name in takes:
            pairs.append((name, value))
        elif not word.startswith("--") and word[:2] in takes:
            pairs.append((word[:2], word[2:]))
        else:
            others.append(word)
    return pairs, others


def api_why(words: list[str]) -> tuple[str, str] | None:
    """(rule, why) a `gh api` call with these words (after api) is refused; None when it passes."""
    pairs, others = parsed(words, API_TAKES)
    endpoint = next((word for word in others if not word.startswith("-")), "").partition("?")[0]
    endpoint = URL_HOST.sub("", endpoint)
    method = [value.upper() for option, value in pairs if option in METHOD]
    posts = any(option in FIELDS or option == "--input" for option, _ in pairs)
    method = method[-1] if method else "POST" if posts else "GET"
    if WRITE_API.fullmatch(endpoint) and method != "GET":
        return "api", API_WHY.format(method=method, endpoint=endpoint)
    if endpoint == "graphql" and any(WRITE_GRAPHQL.search(word) for word in words):
        return "graphql", GRAPHQL_WHY
    return None


def refusal(command: str, protected: frozenset[str] = DEFAULT_BRANCHES) -> tuple[str, str] | None:
    """(rule, why) the call is refused: the first simple command that pushes to a
    protected branch or merges. None when it does neither, or bash could not read it."""
    try:
        found = shellparse.split(shellparse.plain(command))
    except ValueError:  # a bad quote: bash refuses it too
        return None
    for words, *_ in found:
        run = shellparse.unwrapped(shellparse.after_keywords(words))
        program = os.path.basename(run[0]) if run else ""
        why = None
        if program == "git":
            verb = git_verb(run[1:])
            why = push_why(verb[1:], protected) if verb[:1] == ["push"] else None
        elif program == "gh" and run[1:2] == ["pr"]:
            verb = parsed(run[2:], REPO)[1][:1]
            why = ("merge", MERGE_WHY) if verb == ["merge"] else None
        elif program == "gh" and run[1:2] == ["api"]:
            why = api_why(run[2:])
        if why:
            return why
    return None


def main(stdin=None, stdout=None, stderr=None) -> int:
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        command = json.loads(stdin.read())["tool_input"]["command"]
        if not MAYBE.search(command):  # a command that is no string raises: allowed below
            return 0
    except Exception:  # noqa: BLE001 -- no Bash call to read: nothing to guard
        return 0
    if shellparse is None:
        stderr.write(f"push guard: allowed, no shellparse.py beside {HERE} to read the call with\n")
        return 0
    try:
        protected = load_config(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        found = refusal(command, protected)
    except Exception as error:  # noqa: BLE001 -- fail open, always, and say why
        stderr.write(f"push guard: allowed, an error of its own: {type(error).__name__}: {error}\n")
        return 0
    if found:
        stdout.write(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": f"push guard: {found[1]}\n\n{ADVICE}",
        }}) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
