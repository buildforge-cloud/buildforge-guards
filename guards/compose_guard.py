#!/usr/bin/env python3
"""Deny `docker compose up` and `docker run` where they would recreate live containers.

A Claude Code `PreToolUse` hook on `Bash`. Stdlib only: copy the file, wire
it, done (README.md).

## The incident this exists for

⚠️ **Some machines run a project's dev sessions and its PRODUCTION containers
side by side, with fixed, non-prefixed container names** (`container_name:`
in the compose file), so a one-off job has a predictable name to attach to.
`docker compose up` from the project directory then targets those exact
names. It does not start an isolated test instance; it **recreates the real
live containers**.

That caused a real production outage: the new container's throwaway local
database password could not authenticate against the already-initialised
production volume, and the API crash-looped until a real deploy ran again.
Nothing local could fix it.

⚠️ **The rule had been written down, in bold, for the agent to read, and it
was still one keystroke away in every session.** A rule you have to remember
is a rule that holds until the one turn you are thinking about something else.

## What it allows, on purpose

- **A project-scoped local stack**: `docker compose -p <name>-localtest -f
  docker-compose.local.yml ...`. Both a `-p` and a `-f` means the author has
  thought about the collision, which is the whole ask.
- **Everything read-only**: `ps`, `logs`, `inspect`, `images`, `stats`,
  `config`, `version`. Those are how you find out what is running, which is
  what you should do before anything else.
- **`docker exec`, `docker cp`, `docker build`.** Attaching to a container or
  building an image changes nothing about what is running.

## What it will never do

⚠️ **It never denies on a parse failure -- it allows.** A guard that blocks
work because it could not read its own input is worse than the collision it
prevents, and this one can block work. Every unexpected shape, missing key or
exception exits 0.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path

__version__ = "0.1.1"

# Where a project tunes this guard, relative to its root.
CONFIG = Path(".claude") / "guards.json"
LISTS = ("protected_compose_files", "protected_containers")

# `container_name: x`, `container_name: "x"`, with or without a comment after.
CONTAINER_NAME = re.compile(r"""^\s*container_name\s*:\s*(["']?)([^"'\s#]+)\1""")

# The subcommands that CREATE or DESTROY running containers.
DESTRUCTIVE_COMPOSE = {"up", "down", "start", "restart", "recreate", "create"}

ADVICE = (
    "If this machine also runs live containers from this project's compose file, "
    "and that file uses fixed container names, this recreates the REAL containers, "
    "not a test copy.\n\n"
    "If you genuinely need a local stack, scope it so it cannot collide:\n"
    "  docker compose -p <project>-localtest -f docker-compose.local.yml up -d\n\n"
    "To see what is running instead: docker compose ps, docker ps, docker logs.\n"
    "To deploy for real, use the project's deploy pipeline, not a local command."
)


def load_config(project: str) -> dict[str, tuple[str, ...]]:
    """Each list in the `compose_guard` section of `<project>/.claude/guards.json`.

    ⚠️ **The lists only ADD refusals to the rule, and a config this cannot use
    is ignored, never fatal**: no file, not JSON, not an object, or a key that
    is not a list of strings all leave that list empty, so the rule below
    still holds. A typo in an optional file must not switch the guard off, and
    must never make it block work by itself. Bytes, so JSON's UTF-16 and
    UTF-32 are read too.
    """
    try:
        data = json.loads((Path(project) / CONFIG).read_bytes())
        section = data.get("compose_guard") if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 -- a config it cannot read is no config
        section = None
    if not isinstance(section, dict):
        section = {}
    lists = {}
    for key in LISTS:
        value = section.get(key)
        ok = isinstance(value, list) and all(isinstance(item, str) for item in value)
        lists[key] = tuple(value) if ok else ()
    return lists


def container_names(path: Path) -> set[str]:
    """Each `container_name:` a compose file sets; none if it cannot be read,
    since compose cannot start a stack from that file either.

    ⚠️ A regular file only: opening a named pipe waits for a writer that
    never comes, and a device like /dev/zero never ends.
    """
    try:
        if not path.is_file():
            return set()
        with path.open(encoding="utf-8", errors="replace") as handle:
            return {match.group(2) for line in handle if (match := CONTAINER_NAME.match(line))}
    except OSError:
        return set()


def protected(files: list[str], config: dict[str, tuple[str, ...]], cwd: str | None) -> str | None:
    """Why a scoped stack (`-p` and `-f`) still reaches a live container, or None.

    ⚠️ `-p` renames only what the file leaves unnamed: a file the config calls
    protected starts the live stack, and a fixed `container_name:` keeps its
    name under any project name.
    """
    for name in files:
        if Path(name).name in config.get("protected_compose_files", ()):
            return f"`docker compose -f {name}`: {CONFIG} lists {Path(name).name} as a protected compose file."
    names = set(config.get("protected_containers", ()))
    for name in files if names else ():
        clash = sorted(names & container_names(Path(cwd or ".") / name))
        if clash:
            return (
                f"`docker compose -f {name}` sets container_name: {clash[0]}, which {CONFIG} "
                "lists as protected, and `-p` does not rename a fixed name. Give the local "
                "file's services another container_name, or none."
            )
    return None


def deny(reason: str) -> None:
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": f"{reason}\n\n{ADVICE}",
                }
            }
        )
    )
    sys.exit(0)


# `<<EOF`, `<<-'EOF'`; never the `<<<` of a here-string, which has no body.
HEREDOC = re.compile(r"(?<!<)<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
# A backslash and the character it escapes (a newline too), or a bare newline.
BACKSLASH_OR_NEWLINE = re.compile(r"\\(.)|\n", re.DOTALL)

# Each starts a new command. ⚠️ `if`, `elif`, `while`, `until` and `!` too:
# the command they test runs as surely as one after `then`.
SEPARATORS = {"&&", "||", ";", ";;", "|", "(", ")", "{", "}", "&", "then", "do", "else",
              "if", "elif", "while", "until", "!"}
REDIRECTS = {"<", ">", ">>", "<<", "<<<", "2>", "2>>", "&>", ">&"}
PREFIXES = {"sudo", "time", "nohup", "setsid", "env", "exec", "xargs"}


def tokenise(text: str) -> list[str]:
    """Shell tokens, with the OPERATORS separated out.

    ⚠️ **`shlex.split` is not enough on its own**, and the gap is silent:
    `echo hi; docker compose up -d` comes back as `['echo', 'hi;', 'docker',
    ...]` -- the semicolon glued to `hi`, so `docker` is not at a command
    position and the call is allowed. `punctuation_chars=True` is what makes
    `;`, `&&` and `|` their own tokens, and it is the whole reason this is a
    function rather than one call.
    """
    lexer = shlex.shlex(end_lines(text), posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    return list(lexer)


def end_lines(text: str) -> str:
    """Put a `;` after each newline, and join each backslash-newline.

    ⚠️ **shlex reads a newline as plain whitespace**, so `echo hi`, newline,
    `docker compose up -d` came back as ONE command, and the second line was
    never at a command position. A `;` that lands inside quotes stays inside
    that one token, as data, so quotes need no tracking here. The `;` goes
    AFTER the newline, where shlex's comment reading (which eats the newline)
    cannot swallow it. Backslash pairs are taken left to right, so `\\\\` at a
    line's end is an escaped backslash and the newline still ends the command.

    ⚠️ **A space after the `;`, always.** With `punctuation_chars=True` shlex
    reads a run of operator characters as ONE token, so a line that starts
    with `(`, `|` or a redirect turned `;` and it into `;(`, which is no
    separator, and that line's command was never at a command position.
    """
    return BACKSLASH_OR_NEWLINE.sub(
        lambda match: "\n; " if match.group(0) == "\n" else " " if match.group(1) == "\n" else match.group(0),
        text,
    )


def strip_heredocs(command: str) -> str:
    """Remove every heredoc BODY, keeping the line that opens it.

    A heredoc body is DATA -- a commit message, a config file, a script being
    written -- and the shell never executes it. Leaving it in makes any
    sentence that starts with a command word look like a command.

    Kept simple on purpose: the opening line stays, because it holds the real
    command. An unterminated heredoc drops the rest, which errs toward
    allowing -- which is the direction this file always errs.
    """
    lines = command.split("\n")
    kept: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        kept.append(line)
        match = HEREDOC.search(line)
        index += 1
        if not match:
            continue
        terminator = match.group(1)
        while index < len(lines) and lines[index].strip() != terminator:
            index += 1
        index += 1  # the terminator itself
    return "\n".join(kept)


def verdict(command: str, config: dict[str, tuple[str, ...]] | None = None, cwd: str | None = None) -> str | None:
    """The reason to deny, or None to allow.

    `config` is `load_config`'s answer (none: the rule alone); `cwd` is the
    folder the command runs in, where a relative `-f` file is read from
    (None: this process's own).

    ⚠️ **Tokenise the WHOLE command once, then look for `docker` in a COMMAND
    POSITION -- never split the raw string on newlines or semicolons.** The
    first version split the raw string, and within ten minutes it had denied
    two of its own authoring commands: a `git commit` whose message explained
    this guard, and a `python3 -c` whose script quoted the phrase. Neither
    touches a container. That is precisely the failure the module docstring
    warns about -- a guard that blocks correct work gets switched off.

    `shlex` is what fixes it. A quoted argument comes back as ONE token
    however many newlines and semicolons it contains, so the phrase inside a
    string can never look like a command; shell operators are unquoted, so
    they survive as separate tokens and still separate commands.
    """
    try:
        tokens = tokenise(strip_heredocs(command))
    except ValueError:
        # Unbalanced quotes, usually a partial command. Fail open.
        return None

    starts: list[int] = []
    expecting = True
    skip_next = False
    for index, token in enumerate(tokens):
        if skip_next:
            skip_next = False
            continue
        if token in REDIRECTS:
            # The next token is a FILENAME, not a command.
            skip_next = True
            continue
        if token in SEPARATORS:
            expecting = True
            continue
        if expecting:
            starts.append(index)
            expecting = False

    for start in starts:
        words = tokens[start:]
        # Skip a leading env assignment or a `sudo`/`time`-style prefix.
        while words and "=" in words[0] and not words[0].startswith("-"):
            words = words[1:]
        while words and words[0] in PREFIXES:
            words = words[1:]
        if not words or words[0] != "docker":
            continue

        # Stop at the next separator: a later command's flags are not ours.
        rest: list[str] = []
        for word in words[1:]:
            if word in SEPARATORS:
                break
            rest.append(word)
        if not rest:
            continue

        if rest[0] == "run":
            return "`docker run` starts a container on a machine that may run live ones."

        if rest[0] == "compose":
            flags = rest[1:]
            named_project = any(flag in {"-p", "--project-name"} for flag in flags)
            named_file = any(flag in {"-f", "--file"} for flag in flags)
            subcommands = [
                flag
                for index, flag in enumerate(flags)
                if not flag.startswith("-")
                and (index == 0 or flags[index - 1] not in {"-p", "--project-name", "-f", "--file"})
            ]
            # ⚠️ `continue`, never `return None`: an allowed command answers
            # for itself only. A `return` here let `docker compose ps &&
            # docker compose up -d` through, unread past its first command.
            if not any(word in DESTRUCTIVE_COMPOSE for word in subcommands):
                continue
            # ⚠️ BOTH, not either. A `-p` alone still reads the real
            # `docker-compose.yml`, whose `container_name:` keys are absolute
            # and ignore the project name entirely -- so the rename buys
            # nothing and the collision happens anyway.
            if named_project and named_file:
                files = [flags[i + 1] for i, flag in enumerate(flags[:-1]) if flag in {"-f", "--file"}]
                reason = protected(files, config or {}, cwd)
                if reason:
                    return reason
                continue
            return (
                "`docker compose "
                + " ".join(subcommands[:1])
                + "` without BOTH `-p <name>-localtest` and `-f docker-compose.local.yml`."
            )
    return None


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        command = payload.get("tool_input", {}).get("command", "")
    except Exception:  # noqa: BLE001 -- fail open, always
        return 0
    if not isinstance(command, str) or not command:
        return 0

    try:
        cwd = payload.get("cwd")
        config = load_config(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        reason = verdict(command, config, cwd if isinstance(cwd, str) else None)
    except Exception:  # noqa: BLE001 -- fail open, always
        return 0
    if reason:
        deny(reason)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
