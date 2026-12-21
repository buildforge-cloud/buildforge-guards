#!/usr/bin/env python3
"""Deny the docker commands that would recreate, stop or start live containers.

A Claude Code `PreToolUse` hook on `Bash`. Stdlib only, one file: its page,
docs/compose_guard.md, has the install steps.

⚠️ **A project that pins this file at a release takes each new one with
`shared_checks.py update compose_guard <release>`, never by a copy or an
edit by hand**: the pin refuses a file that is not its release byte for byte.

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
  docker-compose.local.yml ...`. Both a `-p` and a `-f`, before the
  subcommand, means the author has thought about the collision, which is the
  whole ask.
- **Everything read-only**: `ps`, `logs`, `inspect`, `images`, `stats`,
  `config`, `version`. Those are how you find out what is running, which is
  what you should do before anything else.
- **`docker exec`, `docker cp`, `docker build`, `docker compose exec`, and
  `docker compose rm` without `-s`.** Attaching to a container, building an
  image or removing a stopped one changes nothing about what is running.
- **`docker start` and `docker container start`.** They start a container
  that already exists and recreate nothing; a stop, restore, start sequence
  must be able to finish.

## What it reads through

The command behind `sudo`, `doas`, `timeout`, `nice`, `coproc` and the other
WRAPPERS, with their options, and the words of an `env -S` string;
`docker-compose` and a docker named by its full path; docker's own options
before its subcommand; the string a shell's `-c`, `eval`, `su -c` or `watch`
runs, read as a command line of its own; the command after `watch -x` and
find's `-exec`, wherever it stands among find's tests; a heredoc or a
here-string (`<<<`) fed to a shell, or to `su`, `sudo -i` or `doas -s`;
and each command after `|&` or an operator glued to another (`)&&`), in a
`<(...)` or `>(...)`, or behind a redirect that stands before it.

What is quoted, in a comment or in `$((...))` is text, never an operator or a
heredoc: see scan().

## What it will never do

⚠️ **It never denies on a parse failure -- it allows.** A guard that blocks
work because it could not read its own input is worse than the collision it
prevents, and this one can block work. Every unexpected shape, missing key or
exception exits 0. A call with a quote or heredoc that never ends is read line
by line, and denied only for a line that is such a command by itself.
"""

from __future__ import annotations

import codecs
import json
import os
import re
import shlex
import sys
from pathlib import Path

__version__ = "0.4.2"

# Where a project tunes this guard, relative to its root.
CONFIG = Path(".claude") / "guards.json"
LISTS = ("protected_compose_files", "protected_containers")

# One piece of a compose file's line, read left to right: a `container_name`
# key and its name, a quoted string, a comment, or any other character.
# ⚠️ **The key counts where a key can start: at the line's start (block
# style), or just after a `{` or `,` (flow style, `web: {image: y,
# container_name: x}`, and JSON).** A key, quoted or not, and a name, quoted
# or not; a name ends at a space, a quote, `#`, `,` or `}`, none of which a
# container name can hold. A quoted string is taken whole first (a `\"`
# inside it too), so `command: "a, container_name: x"` names nothing, and a
# comment is a `#` at the line's start or after a space.
LINE_PIECE = re.compile(
    r"""(?:^|(?<=[{,]))\s*(["']?)container_name\1\s*:\s*(["']?)([^"'\s#,}]+)\2"""
    r"""|"(?:[^"\\]|\\.)*"|'[^']*'|(?:^|(?<=\s))\#.*|."""
)

# The compose subcommands that create, start, stop, freeze or remove running
# containers. `watch` starts the stack before it watches, and `rm` is here
# only with `-s` (see `stops`): without it, it removes stopped ones only.
DESTRUCTIVE_COMPOSE = {"up", "down", "start", "restart", "recreate", "create",
                       "stop", "kill", "run", "pause", "scale", "watch"}

# ⚠️ **Every compose subcommand, because the FIRST of these after `compose` is
# the one that runs**, and the words after it are its own: `docker compose exec
# web restart` restarts nothing on the host. A word that is none of these (the
# value of an option like `--env-file .env`) is passed over, so an option this
# file does not know cannot hide the `up` after it.
COMPOSE_SUBCOMMANDS = DESTRUCTIVE_COMPOSE | {
    "alpha", "attach", "bridge", "build", "commit", "config", "cp", "events", "exec",
    "export", "help", "images", "logs", "ls", "port", "ps", "publish", "pull", "push",
    "rm", "stats", "top", "unpause", "version", "viz", "volumes", "wait",
}
# compose's own options that take a value, besides `-p` and `-f`: skipped
# with it, so a profile named `build` is not read as the subcommand. From
# `docker compose --help`, and docker-compose 1.x for the hyphenated command.
COMPOSE_OPTIONS = {"--ansi", "--env-file", "--parallel", "--profile", "--progress",
                   "--project-directory", "--workdir", "-c", "--context", "-H", "--host",
                   "--log-level", "--tlscacert", "--tlscert", "--tlskey"}

# `docker <these>` and `docker container <these>` create a container. ⚠️ Not
# `start`: it starts a container that already exists and recreates nothing,
# and a stop, restore, start sequence must be able to finish.
DOCKER_CREATES = {"run", "create"}

# ⚠️ **The options that take a value, for each program that runs the command
# after it.** Unless the value is skipped with its option, `sudo -u root docker
# ...` reads `root` as the command and never reaches docker. From each
# program's manual; `timeout` also takes its duration before the command.
WRAPPERS = {
    "sudo": {"-u", "--user", "-g", "--group", "-U", "--other-user", "-C", "--close-from",
             "-D", "--chdir", "-R", "--chroot", "-r", "--role", "-t", "--type",
             "-T", "--command-timeout", "-p", "--prompt", "-c", "--login-class",
             "-h", "--host", "-a", "--auth-type"},
    "doas": {"-a", "-C", "-u"},
    "env": {"-u", "--unset", "-C", "--chdir", "-a", "--argv0"},
    "timeout": {"-s", "--signal", "-k", "--kill-after"},
    "nice": {"-n", "--adjustment"},
    "stdbuf": {"-i", "--input", "-o", "--output", "-e", "--error"},
    "time": {"-f", "--format", "-o", "--output"},
    "exec": {"-a"},
    "xargs": {"-a", "--arg-file", "-d", "--delimiter", "-E", "-I", "-L", "-n", "--max-args",
              "-P", "--max-procs", "-s", "--max-chars", "--process-slot-var"},
    "command": set(),
    "coproc": set(),
    "nohup": set(),
    "setsid": set(),
}
# docker's own options before its subcommand that take a value (`docker --context prod compose up`).
DOCKER_OPTIONS = {"-c", "--context", "--config", "-H", "--host", "-l", "--log-level",
                  "--tlscacert", "--tlscert", "--tlskey"}

# The shells whose `-c '<string>'` runs a command line, and their options
# that take a value (`bash -euo pipefail -c '...'`). A `+o` reads as `-o`.
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
SHELL_OPTIONS = {"-o", "-O", "--rcfile", "--init-file"}
# And what else can read its input as commands (see reads_commands).
STARTS_SHELL = SHELLS | {"su", "doas"}
# The options whose string su runs in the user's shell. su reads them after
# the user too (`su - deploy -c '...'`).
SU_RUNS = {"-c", "--command", "--session-command"}
# watch's options that take a value. It runs its words joined, with `sh -c`,
# or as they are with `-x`.
WATCH_OPTIONS = {"-n", "--interval", "-q", "--equexit"}
# find runs the command after each of these, up to its `;` or `{} +`.
FIND_RUNS = {"-exec", "-execdir", "-ok", "-okdir"}

# How many `eval` or `-c` strings, heredocs fed to a shell, or commands
# another runs (`watch -x`, `find -exec`), deep the guard reads. A command
# nested deeper is allowed: it is the guard's own limit, and that never
# blocks work.
NESTING = 8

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
    """Each `container_name:` a compose file sets, in block style, flow style
    or JSON (see LINE_PIECE); none if it cannot be read, since compose cannot
    start a stack from that file either.

    ⚠️ A regular file only: opening a named pipe waits for a writer that
    never comes, and a device like /dev/zero never ends. UTF-8, or UTF-16
    when the file starts with its byte order mark, as compose reads it too.
    """
    try:
        if not path.is_file():
            return set()
        with path.open("rb") as raw:
            utf16 = raw.read(2) in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
        with path.open(encoding="utf-16" if utf16 else "utf-8", errors="replace") as handle:
            return {match.group(3) for line in handle for match in LINE_PIECE.finditer(line)
                    if match.group(3)}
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


# A heredoc and its end word, quoted in any part (`<<EOF`, `<<-'EOF-1'`,
# `<<\EOF`, `<<E'OF'`, `<<""`, `<<$'EOF'`), or as written with a `$(...)`,
# `${...}` or backticks in it, which bash does not run there. scan() looks for
# one only where bash does, and end_word() reads its parts.
AS_WRITTEN = r"""\$\((?:[^()\n]|\([^()\n]*\))*\)|\$\{[^{}\n]*\}|`[^`\n]*`"""
END_PART = AS_WRITTEN + r"""|\\.|\$'(?:\\.|[^'\\\n])*'|'[^'\n]*'|\$?"(?:\\.|[^"\\\n])*"|[^\s'"\\<>|&;()`]"""
HEREDOC = re.compile(rf"<<(-?)[ \t]*((?:{END_PART})+)")
# Where a `<<` shifts a number: after the `[` of `a[1<<2]=x` or `a=([1<<2]=x)`.
# Its `]=` is no quoted one: `[ 'a]='` opens none.
SUBSCRIPT = re.compile(
    r"""([A-Za-z_][A-Za-z0-9_]*)?\[(?=(?:[^\n'"\\]|\\.|'[^'\n]*'|"(?:[^"\\\n]|\\.)*"){0,1000}?\]\+?=)""")
# How many characters scan() may read ahead for the ends of a call's `((`: all
# of them share it. ⚠️ Each `((` of a call full of open ones is looked for to
# the call's end, and a hook that times out lets the call through.
AHEAD = 200_000
# What counts on the way to the `)` that closes a `((`: not a quoted one.
PARENTHESIS = re.compile(r"""\\.|'[^']*'|"(?:\\.|[^"\\])*"|[()]""", re.DOTALL)
# A `case x in` and its `esac`: between them a `)` ends a pattern. Both only
# where a command starts (see COMMAND): `echo in case it is in main` has
# none. ⚠️ One way only to read each character of the subject, or a call with
# 40 `$(a)` in it is tried in 2 ** 40 ways, and the hook times out.
CASE = re.compile(r"""case\s+(?:\\.|'[^']*'|"(?:\\.|[^"\\])*"|\$\([^()]*\)|\$(?!\()|[^\s;'"\\$])+\s+in(?=\s)""", re.DOTALL)
ESAC = re.compile(r"esac(?=[\s;&|)<>`]|$)")
# ⚠️ **What a word may be, by the words before it, as bash knows it**: an
# argument; an assignment, after another one; or a command's first word, the
# only place where `case`, `do` or `{` is a keyword. Up to 0.4.1 the text just
# before it was looked at, so `echo to do case x in y` opened a case.
ARGUMENT, ASSIGNMENT, COMMAND = range(3)
ASSIGNS = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\+?=|\[)")
FUNCTION = re.compile(r"\(\s*\)")  # the `()` of `f() {`
# After one of these the next word is a command's first too.
KEYWORD = re.compile(r"(?:if|then|elif|else|fi|while|until|do|done|esac|time|coproc|[!{}])(?=[\s;&|()<>]|$)")
# And after these: `for i do`, `function f {`.
HEADER = re.compile(r"(?:for|select)\s+\w+(?=\s+do\s)|(?:function|coproc)\s+[^\s()]+(?=\s+\{\s)")
# `$'...'`, where a backslash escapes a quote, as in no other single quotes.
ANSI_STRING = re.compile(r"'((?:\\.|[^'\\])*)'", re.DOTALL)
# After one of these a word starts, and so a comment can.
WORD_START = " \t\n;&|()<>"
# ⚠️ **scan() puts this before each quoted string and escaped character**, so
# a quoted `<>`, `>|` or `;` is never equal to the operator: shlex takes the
# quotes away and tells nobody. No command can hold a NUL of its own.
MARK = "\0"

# Each starts a new command. ⚠️ `if`, `elif`, `while`, `until` and `!` too:
# the command they test runs as surely as one after `then`. And `|&`, which
# pipes both streams, and a process substitution, `<(...)` or `>(...)`: shlex
# reads each as one token, which was no separator, so the command after it
# was never at a command position.
SEPARATORS = {"&&", "||", ";", ";;", "|", "|&", "(", ")", "<(", ">(", "{", "}", "&", "then",
              "do", "else", "if", "elif", "while", "until", "!"}
# ⚠️ **Every redirect bash has**: a redirect may stand anywhere in a command,
# before it too, and one this set lacks was read as the command itself, with
# the file it names after it (`>| log docker compose up -d`).
REDIRECTS = {"<", ">", ">>", ">|", "<>", "<<", "<<<", "<&", ">&", "&>", "&>>"}
FD_NUMBER = re.compile(r"[0-9]+")
# A pipeline has ended at one of these, unless one of UNENDED is on the line: a
# compound command, opened here or on an earlier line, or its end, which a
# heredoc feeds as a whole, or a shell that runs on beside the next command.
LIST_OPERATORS = {"&&", "||", ";"}
UNENDED = {"{", "}", "if", "then", "elif", "else", "fi", "while", "until", "for", "do", "done",
           "case", "esac", "select", "function", "coproc", "&", "<(", ">("}
# ⚠️ **shlex reads a RUN of operator characters as one token**: `)<(`, `)&&`,
# `|&(`, none of them a separator, so the command after one was never at a
# command position. Each run is split into bash's operators, longest first.
PUNCTUATION = set("();<>|&")
OPERATOR = re.compile("|".join(
    re.escape(op) for op in sorted((op for op in SEPARATORS | REDIRECTS if set(op) <= PUNCTUATION),
                                   key=len, reverse=True)))


def tokenise(text: str, tokens: list[str] | None = None) -> list[str]:
    """Shell tokens of a scanned text, with the OPERATORS separated out.

    ⚠️ **`shlex.split` is not enough on its own**, and the gap is silent:
    `echo hi; docker compose up -d` comes back as `['echo', 'hi;', 'docker',
    ...]` -- the semicolon glued to `hi`, so `docker` is not at a command
    position and the call is allowed. `punctuation_chars=True` is what makes
    `;`, `&&` and `|` their own tokens, and it is the whole reason this is a
    function rather than one call.

    A token that was quoted, even in part, still holds its MARK. A quote that
    never ends raises ValueError; `tokens`, when given, then holds those before it.
    """
    lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""  # scan() cut them; shlex takes the `#` of `a#b` for one
    tokens = [] if tokens is None else tokens
    for token in lexer:
        # Not an empty word (`-p ''`): it is a word, and no run of operators.
        if token and set(token) <= PUNCTUATION:
            tokens.extend(OPERATOR.findall(token))
        else:
            tokens.append(token)
    return tokens


def scan(command: str, glued: bool = True) -> tuple[str, list[str], bool]:
    """(The command as tokenise should read it, each heredoc body a shell reads,
    whether every quote, `(` and heredoc in it came to its end.)

    ⚠️ **One walk that knows where it is, because a `<<` is a heredoc only
    where bash reads commands**: not in quotes, a comment, `$((1<<n))` or
    `${...}`. Up to 0.4.0 a pattern looked for it in the raw line, so
    `printf 'a <<\\n'` opened a heredoc that never ended, and the commands
    after it went with its body, unread. `inside` holds what is open, inner
    last, each named by what closes it: `"`, a backtick, `)` for `(`, `=)`
    for the `(` of `a=(`, `@)` for that of `@(a|b)`, `$)` for `$(`, `<(` and `>(`, `esac` for `case`, whose `)` closes nothing, `}` for `${`,
    `"}` for a `${` in double quotes, where `'` quotes nothing to sh and shlex
    (bash differs), `]` for `$[` and `a[`, and, twice, `))` for `((` and `$))`
    for `$((`. A `$(` in double quotes reads commands again: `"$(cat <<'MSG'`
    does open a heredoc. `state` is what the next word may be (see COMMAND).

    In the text it returns:

    - A quoted string and an escaped character has its MARK.
    - A comment is cut, and so is a backslash-newline, which joins two lines.
    - A newline between commands is a `;`: shlex reads it as plain whitespace,
      so the next line's command was never at a command position.
    - A heredoc's BODY is cut: it is DATA -- a commit message, a config file,
      a script being written. Leaving it in makes any sentence that starts
      with a command word look like a command. ⚠️ **Unless a shell reads it**
      (see fed_to_shell). Not in place then, either: an open quote in one
      (`echo don't`) would leave the whole call unread, and so allowed.

    A quote or heredoc that never ends takes the rest, as in bash; verdict()
    then reads the call by line too, since it may be this walk that is wrong.
    `glued`: a heredoc in a `$(...)` ends at `EOF)` too (see heredoc_body).
    """
    ended = True
    command = command.replace(MARK, "")  # JSON can hold one, a command cannot
    out: list[str] = []
    scripts: list[str] = []
    inside: list[str] = []
    # For the call, and for each `$(...)` or backtick open in it: the end words
    # of its heredocs whose bodies are to come, and where its line starts in
    # `out`. ⚠️ Each its own: in `cat <<A "$(cat <<B`, the newline is the inner
    # command's, and the next lines are B's body, not A's.
    ends: list[list[tuple[str, bool]]] = [[]]
    line_start = [0]
    state = COMMAND
    states: list[int] = []  # what it was before each of them
    starts_at = 0  # where a HEADER or a case's `in` ends, when one is open
    redirected = False  # the next word is the file a redirect names

    def substitute(closer: str) -> None:
        nonlocal state, redirected
        inside.append(closer)
        ends.append([])
        line_start.append(line_start[-1])
        states.append(state)
        state, redirected = COMMAND, False  # the `<` of a `<(` is no redirect

    def end_substitution() -> None:
        nonlocal state
        closer = inside.pop()
        line_start.pop()
        state = states.pop()
        left = ends.pop()
        if closer != "`":  # which holds all of its own
            ends[-1].extend(left)  # `$(cat <<A)`: its body is still to come

    ahead = AHEAD

    def is_arithmetic(start: int) -> bool:
        nonlocal ahead
        closed, stop = closes_twice(command, start, start + ahead)
        ahead -= stop - start
        return closed

    at = 0
    before = "\n"  # the character before this one; "" when it was quoted
    while at < len(command):
        char = command[at]
        where = inside[-1] if inside else ""
        reads = where in ("", ")", "$)", "`", "esac", "=)", "@)")
        starts_word = reads and before != "" and before in WORD_START
        piece = char
        if starts_at and at >= starts_at:
            state, starts_at = COMMAND, 0
        word = ARGUMENT
        if starts_word and char not in WORD_START and not command.startswith("\\\n", at):
            if where not in ("=)", "@)"):
                word = min(state, ASSIGNMENT) if redirected else state
            state = word if redirected else after_word(command, at, word)
            redirected = False
            if word == COMMAND and (opened := HEADER.match(command, at)):
                starts_at = opened.end()
        if char == "\\":
            piece = command[at:at + 2]
            at += 2
            if piece != "\\\n":
                out.append(MARK + piece)
                before = ""
            continue
        if char == "'" and where not in ('"', '"}'):
            if before == "$" and (ansi := ANSI_STRING.match(command, at)):
                at = ansi.end()
                out.append(MARK + "'" + ansi[1].replace("\\'", "'\\''") + "'")
            else:
                stop = command.find("'", at + 1) + 1 or len(command)
                out.append(MARK + command[at:stop])
                at = stop
            before = ""
            continue
        if char == "#" and starts_word:
            at = min(line_end(command, at), rest_of(command, at, [where]))
            continue
        if char == "\n" and reads:
            at += 1
            if ends[-1]:
                bodies = []
                for end, tabs in ends[-1]:
                    body, at, met = heredoc_body(command, at, end, tabs, inside, glued)
                    bodies.append(body)
                    ended = ended and met
                line = "".join(out[line_start[-1]:])
                out[line_start[-1]:] = [line]  # joined once, however many heredocs it holds
                fed = fed_to_shell(line, len(bodies), command[at:line_end(command, at)])
                scripts.extend(body for body, read in zip(bodies, fed) if read)
                ends[-1] = []
            out.append(" ; ")
            line_start[-1] = len(out)
            before = "\n"
            state = COMMAND
            continue
        if command.startswith("$$", at):  # a number: the `'` after it is no `$'`
            out.append("$$")
            at += 2
            before = ""
            continue
        if char == '"':
            if where == '"':
                inside.pop()
            else:
                inside.append('"')
                piece = MARK + char
        elif command.startswith("$((", at) and is_arithmetic(at + 3):
            piece = "$(("
            inside += ["$))", "$))"]
        elif reads and command.startswith("((", at) and is_arithmetic(at + 2):
            piece = "(("
            inside += ["))", "))"]
            state = COMMAND  # what `if ((x)) then` has after it
        elif command.startswith("$[", at) or (char == "[" and where == "]"):
            piece = "$[" if char == "$" else "["
            inside.append("]")
        elif (word != ARGUMENT or (starts_word and where == "=)")) and (
                opened := SUBSCRIPT.match(command, at)) and (opened[1] or where == "=)"):
            piece = opened[0]
            inside.append("]")
        elif word == COMMAND and (opened := CASE.match(command, at)):
            piece = "case"
            inside.append("esac")
            starts_at = opened.end()
        elif word == COMMAND and where == "esac" and ESAC.match(command, at):
            piece = "esac"
            inside.pop()
        elif command.startswith("$(", at):
            piece = "$("
            substitute("$)")
        elif command.startswith("${", at):
            piece = "${"
            inside.append('"}' if where in ('"', '"}') else "}")
        elif char == "`":
            if where == "`":
                end_substitution()
            else:
                substitute("`")
                out.append(piece)
                at += 1
                before = "("  # a word starts here, unlike after the closing one
                continue
        elif char == "(" and reads and before != "" and before in "<>":
            substitute("$)")
        elif char == "(" and where in ("))", "$))"):
            inside.append(where)
        elif char == "(" and reads:
            inside.append("=)" if before == "=" else ")" if starts_word or FUNCTION.match(command, at) else "@)")
        elif char == ")" and where == "$)":
            end_substitution()
        elif char in ")]}" and where in (char, char * 2, "$" + char * 2, '"' + char, "=" + char, "@" + char):
            inside.pop()
            state = {")": COMMAND, "=)": ASSIGNMENT, "@)": ARGUMENT}.get(where, state)
        elif char == ")" and where == "esac":
            state = COMMAND
        elif reads and command.startswith("<<<", at):
            piece = "<<<"
        elif reads and (heredoc := HEREDOC.match(command, at, rest_of(command, at, inside))):
            ends[-1].append((end_word(heredoc[2]), bool(heredoc[1])))
            out.append("<<" + MARK + " ")  # its end word is no word of the command
            at = heredoc.end()
            before = ""
            continue
        if reads and char in "<>":
            redirected = True
        elif reads and char in ";&|":
            state = COMMAND
        out.append(piece)
        at += len(piece.lstrip(MARK))
        # ⚠️ No word starts after the `)` of `$(x)`, `a=(x)` or `@(x)`: the `#`
        # of `$(x)#1` is no comment.
        before = "" if char == ")" and where[:1] in ("$", "=", "@") else piece[-1]
    return "".join(out), scripts, ended and not inside


def after_word(command: str, at: int, word: int) -> int:
    """What the word after the one at `at` may be, which may be a `word`."""
    if (word == COMMAND and KEYWORD.match(command, at)) or command.startswith("]]", at):
        return COMMAND  # `if [[ x ]] then` needs no `;`
    return ASSIGNMENT if word != ARGUMENT and ASSIGNS.match(command, at) else ARGUMENT


def line_end(command: str, at: int) -> int:
    """Where the line that holds `at` ends: its newline, or the command's end."""
    stop = command.find("\n", at)
    return len(command) if stop < 0 else stop


def closes_twice(command: str, at: int, limit: int) -> tuple[bool, int]:
    """(True when the `((` that ends at `at` is closed by a `))` before `limit`,
    where the search ended.) bash reads any other as a `( )` in a `( )`:
    `((ls) && docker ps)`."""
    depth = 0
    for match in PARENTHESIS.finditer(command, at, limit):
        if match[0] == "(":
            depth += 1
        elif match[0] == ")":
            if not depth:
                return command.startswith(")", match.end()), match.end()
            depth -= 1
    return False, min(limit, len(command))


def end_word(word: str) -> str:
    """A heredoc's end word as bash reads it: each part with its quotes gone,
    and the `$` of a `$'...'`, whose escapes count (`\\x41`), or `$"..."`."""
    word_of = []
    for part in re.findall(END_PART, word):
        if re.fullmatch(AS_WRITTEN, part):
            word_of.append(part)
        elif part.startswith("$'"):
            text = part[2:-1]
            try:
                text = text.encode("latin-1", "backslashreplace").decode("unicode_escape")
            except ValueError:
                pass  # no escape Python knows: as written
            word_of.append(text)
        else:
            word_of.extend(shlex.split(part.lstrip("$") if part[-1] in "'\"" else part))
    return "".join(word_of)


def heredoc_body(command: str, at: int, end: str, tabs: bool, inside: list[str],
                 glued: bool) -> tuple[str, int, bool]:
    """The heredoc body that starts at `at`, the place after its end line, and
    whether it has one. A body with none takes the rest of the command.

    ⚠️ **In a `$(...)`, bash also ends the body at a line that starts with the
    end word and holds a `)` (`EOF)"`)**, after tabs only for a `<<-` (`tabs`),
    and reads on after the word. sh and zsh do not: `glued` says which to read.
    """
    start = at
    rest = rest_of(command, at, inside)
    while at < rest:
        stop = min(line_end(command, at), rest)
        line = command[at:stop]
        if line.strip() == end:
            return command[start:at], stop + (stop < rest), True
        if glued and "$)" in inside:
            line = line.lstrip("\t") if tabs else line
            if line.startswith(end) and ")" in line[len(end):]:
                return command[start:at], stop - len(line) + len(end), True
        at = stop + 1
    return command[start:rest], rest, False


def rest_of(command: str, at: int, inside: list[str]) -> int:
    """Where a heredoc or a comment that starts at `at` must end: the command's
    end, or in backticks the closing one, which a shell finds before it reads
    the rest."""
    if "`" not in inside:
        return len(command)
    at = command.find("`", at)
    while at > 0 and command[at - 1] == "\\":
        at = command.find("`", at + 1)
    return len(command) if at < 0 else at


def fed_to_shell(line: str, count: int, following: str) -> list[bool]:
    """For each of the scanned line's `count` heredocs, in order: may a shell
    read its body as commands (`bash <<EOF`, `sudo -i <<EOF`, `cat <<EOF |
    bash`, see reads_commands)? A line that cannot be read (an open quote:
    `"$(cat <<'MSG'`) feeds none.

    ⚠️ **A shell that ran before the heredoc's own pipeline has ended, and
    reads none of it**: `bash x.sh && git commit -F - <<EOF`. One after it
    may, from a file: `cat <<EOF >x.sh && bash x.sh`. On a line with one of
    UNENDED, or a `( )` that is no `$( )`, nothing is known to have ended.

    A line that ends in a pipe goes on after the bodies, on the `following`
    line (`cat <<EOF |`, the body, then `bash`).
    """
    # Before the words are split: a line can hold thousands of heredocs.
    text = line + following
    for quoting in (MARK, "'", '"', "\\"):  # `bas"h"` is a shell too
        text = text.replace(quoting, "")
    if not any(name in text for name in STARTS_SHELL):
        return [False] * count
    try:
        tokens = tokenise(line)
        if tokens[-1:] in (["|"], ["|&"]):
            tokens += tokenise(scan(following)[0])
    except ValueError:
        return [False] * count
    plain = is_plain_list(tokens)
    # One in a "$(...)" is no token of its own: which is which is not known.
    if tokens.count("<<") != count:
        return [runs_a_shell(tokens)] * count
    fed: list[bool] = []
    depth = start = 0
    reads: dict[int, bool] = {}  # by `start`: a line can hold many heredocs
    for index, token in enumerate(tokens):
        if token in ("(", ")"):
            depth += 1 if token == "(" else -1
        elif token in LIST_OPERATORS and plain and not depth:
            start = index + 1
        elif token == "<<":
            if start not in reads:
                reads[start] = runs_a_shell(tokens[start:])
            fed.append(reads[start])
    return fed


def is_plain_list(tokens: list[str]) -> bool:
    """True when each command of the line has ended at the next `;`, `&&` or
    `||`: none of UNENDED, no `( )` but a `$( )`, and no `)` of an earlier line."""
    depth = 0
    for before, token in zip(["", *tokens], tokens):
        if token in UNENDED or (token == "(" and not before.endswith("$")):
            return False
        depth += (token == "(") - (token == ")")
        if depth < 0:
            return False
    return True


def runs_a_shell(tokens: list[str]) -> bool:
    """True when one of the commands reads its input as commands."""
    return any(reads_commands(words) for words in simple_commands(tokens))


def reads_commands(words: list[str]) -> bool:
    """True for a shell, behind a wrapper too; for su with no `-c`, which
    starts the user's shell; and for sudo or doas with no command left, as
    `sudo -i`, `sudo -s` or `doas -s`, which start one. (A `sudo -l` or `-v`
    with a heredoc reads none, and is read as if it did: errs toward reading.)"""
    run = unwrap(words)
    if not run:
        return any(program(word) in ("sudo", "doas") for word in words)
    name = program(run[0])
    return name in SHELLS or (name == "su" and not su_strings(run[1:]))


def verdict(command: str, config: dict[str, tuple[str, ...]] | None = None, cwd: str | None = None,
            depth: int = 0) -> str | None:
    """The reason to deny, or None to allow.

    `config` is `load_config`'s answer (none: the rule alone); `cwd` is the
    folder the command runs in, where a relative `-f` file is read from
    (None: this process's own). `depth` counts the `eval` and `-c` strings
    this one sits inside (see NESTING).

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
    they survive as separate tokens and still separate commands. A string is
    read as a command line only where a shell runs it: `bash -c` and `eval`.
    """
    if depth > NESTING:
        return None
    reading = scan(command)
    reason = judge_reading(command, reading, config, cwd, depth)
    if reason or "<<" not in command:
        return reason
    # ⚠️ Where only bash ends a heredoc at `EOF)`, sh and zsh may run what bash
    # does not: a call that comes to its end their way too is read both ways.
    other = scan(command, glued=False)
    return judge_reading(command, other, config, cwd, depth) if other[2] and other != reading else None


def judge_reading(command: str, reading: tuple[str, list[str], bool], config: dict[str, tuple[str, ...]] | None,
                  cwd: str | None, depth: int) -> str | None:
    """The reason to deny the command as scan() read it, or None."""
    text, scripts, ended = reading
    for script in scripts:
        reason = verdict(script, config, cwd, depth + 1)
        if reason:
            return reason
    tokens: list[str] = []
    try:
        tokenise(text, tokens)
    except ValueError:
        ended = False  # a quote that never ends: what stands before it is read
    if not ended and "\n" in command:
        # ⚠️ **What is left open took the rest of the call unread**, and it may
        # be this guard that lost its place, not the call that is broken: so
        # each line is judged alone too. bash runs the lines before a broken one.
        for line in lines_alone(command):
            reason = verdict(line, config, cwd, depth + 1)
            if reason:
                return reason
    here: list[list[str]] = []
    commands = simple_commands(tokens, here)
    for words, strings in zip(commands, here):
        # ⚠️ Each command answers for itself only, and the first refusal
        # wins: an allowed `docker compose ps` must not end the reading of
        # the `docker compose up -d` after it.
        reason = judge(words, config or {}, cwd, depth)
        if reason:
            return reason
        # A here-string fed to a shell (`bash <<< '...'`) is a command line.
        if strings and reads_commands(words):
            for string in strings:
                reason = verdict(string, config, cwd, depth + 1)
                if reason:
                    return reason
    return None


def lines_alone(command: str) -> list[str]:
    """Each line of the call, with the next one joined on where a backslash
    continues it. ⚠️ Only an odd run of them does (`C:\\\\` ends in an escaped
    one), and none in a comment: joined there, the next command went unread."""
    lines: list[str] = []
    joined: list[str] = []
    for line in command.split("\n"):
        continues = (len(line) - len(line.rstrip("\\"))) % 2 and (
            "#" not in line or scan(line)[0].endswith("\\"))
        joined.append(line[:-1] if continues else line)
        if not continues:
            lines.append("".join(joined))
            joined = []
    return [*lines, "".join(joined)]


def simple_commands(tokens: list[str], here: list[list[str]] | None = None) -> list[list[str]]:
    """The words of each command, split at the operators, with each redirect
    and the file it names left out: that file is not a command. `here`, when
    given, gets one list per command: the words of its here-strings (`<<<`).

    ⚠️ **And the number before a redirect**: shlex reads `2>/dev/null` as
    `2`, `>`, `/dev/null`, so a command that started with one began with the
    word `2`, and the docker after it was never at a command position.

    A quoted token equals no operator and no keyword, for its MARK, which
    goes here: the words are what the program gets.
    """
    commands: list[list[str]] = [[]]
    strings: list[list[str]] = [[]]
    redirect = None
    for token in tokens:
        if redirect is not None:
            last, redirect = redirect, None
            if token not in ("<(", ">("):  # ⚠️ `> >(cmd)` names no file: cmd runs
                if last == "<<<":
                    strings[-1].append(token)
                continue
        if token in REDIRECTS:
            redirect = token
            if commands[-1] and FD_NUMBER.fullmatch(commands[-1][-1]):
                commands[-1].pop()
        elif token in SEPARATORS:
            commands.append([])
            strings.append([])
        else:
            commands[-1].append(token.replace(MARK, ""))
    kept = [index for index, words in enumerate(commands) if words]
    if here is not None:
        here.extend(strings[index] for index in kept)
    return [commands[index] for index in kept]


def program(word: str) -> str:
    """`/usr/bin/docker` is `docker`."""
    return os.path.basename(word)


def judge(words: list[str], config: dict[str, tuple[str, ...]], cwd: str | None, depth: int) -> str | None:
    """The reason to deny one command, or None."""
    words = unwrap(words)
    if not words or depth > NESTING:
        return None
    name = program(words[0])
    if name in SHELLS:
        string = shell_string(words[1:])
        return None if string is None else verdict(string, config, cwd, depth + 1)
    if name == "eval":
        # eval joins its words with spaces and runs the result.
        return verdict(" ".join(words[1:]), config, cwd, depth + 1)
    if name == "su":
        for string in su_strings(words[1:]):
            reason = verdict(string, config, cwd, depth + 1)
            if reason:
                return reason
        return None
    if name == "watch":
        runs_as_is, command = watch_command(words[1:])
        if runs_as_is:
            return judge(command, config, cwd, depth + 1)
        return verdict(" ".join(command), config, cwd, depth + 1)
    if name == "find" or words[0].startswith("-"):
        # ⚠️ A bare `!` is read as the shell's, so the rest of a find arrives
        # as a command of its own, which starts with a predicate (`-name x
        # -exec ...`): no program starts with `-`.
        return judge_find(words, config, cwd, depth)
    if name == "docker-compose":
        return judge_compose(words[1:], config, cwd)
    if name == "docker":
        return judge_docker(words[1:], config, cwd)
    return None


def unwrap(words: list[str]) -> list[str]:
    """The command itself: past each `VAR=x`, and each wrapper (`sudo -E`,
    `timeout 60`, `nice -n 5`) with its options, however they are stacked."""
    while words:
        if "=" in words[0] and not words[0].startswith("-"):
            words = words[1:]
            continue
        name = program(words[0])
        if name not in WRAPPERS:
            return words
        if name == "env":
            words = words[:1] + split_strings(words[1:])
        start = 1 + options_width(words[1:], WRAPPERS[name])
        if name == "doas" and any(value_of(word, [], "-C", (), WRAPPERS[name])[0] is not None
                                  for word in words[1:start] if word.startswith("-")):
            return []  # `doas -C <config> cmd` only checks the config: it runs nothing
        if name == "timeout":
            start += 1  # its duration
        words = words[start:]
    return words


def split_strings(words: list[str]) -> list[str]:
    """env's words, each `-S <string>` replaced by the words of its string.

    ⚠️ **`env -S 'docker compose up -d'` runs `docker compose up -d`**: env
    splits the string into words and reads them in its place, its own
    options first. Each split takes one level of quotes away and leaves
    fewer characters, so the loop ends.
    """
    index = 0
    while index < len(words) and words[index].startswith("-"):
        string, width = value_of(words[index], words[index + 1:], "-S", ("--split-string",),
                                 WRAPPERS["env"])
        if string is None:
            index += width
            continue
        try:
            parts = shlex.split(string)
        except ValueError:
            parts = string.split()
        words = words[:index] + parts + words[index + width:]
    return words


def value_of(word: str, following: list[str], short: str, longs: tuple[str, ...],
             with_values: set[str]) -> tuple[str | None, int]:
    """The value `word` gives the option `short` or one of `longs`, and how
    many words it spans: `-c x`, `-cx`, `-lc x`, `--command x`, `--command=x`.
    (None, its width) when `word` is another option (see option_width)."""
    following = following[:1]
    as_next_word = ((following or [""])[0], 1 + len(following))
    if word == short or word in longs:
        return as_next_word
    for long in longs:
        if word.startswith(long + "="):
            return word[len(long) + 1:], 1
    if not word.startswith("--"):
        for position, letter in enumerate(word[1:], 1):
            if "-" + letter == short:
                rest = word[position + 1:]
                return (rest, 1) if rest else as_next_word
            if "-" + letter in with_values:
                break  # the rest of the word is that option's value
    return None, option_width(word, with_values)


def options_width(words: list[str], with_values: set[str]) -> int:
    """How many of `words` are options, and the values they take, before the
    first word that is not one. A `--` ends the options and is counted."""
    index = 0
    while index < len(words) and words[index].startswith("-"):
        word = words[index]
        if word == "--":
            return index + 1
        index += option_width(word, with_values)
    return index


def option_width(word: str, with_values: set[str]) -> int:
    """2 when the option's value is the next word, else 1.

    ⚠️ **Short options can share one dash, and the value can be attached**:
    in `-Eu root` the `u` takes `root`, but in `-uroot` the `u` took `root`
    already. So the first letter that takes a value decides: the rest of the
    word is its value, or the next word is when nothing is left.
    """
    if word in with_values:
        return 2
    if word.startswith("--"):
        return 1  # a flag, or `--name=value`
    for position, letter in enumerate(word[1:], 1):
        if "-" + letter in with_values:
            return 2 if position == len(word) - 1 else 1
    return 1


def shell_string(words: list[str]) -> str | None:
    """The string `bash -c '<string>'` runs, or None when the shell runs a
    script file or reads its input instead."""
    runs_string = False
    index = 0
    while index < len(words) and words[index][:1] in ("-", "+"):
        word = words[index]
        if word[0] == "-" and not word.startswith("--") and "c" in word:
            runs_string = True
        index += option_width("-" + word[1:], SHELL_OPTIONS)
    return words[index] if runs_string and index < len(words) else None


def su_strings(words: list[str]) -> list[str]:
    """Each string su's `-c`, `--command` or `--session-command` runs, among
    all of its words: su reads an option before the user or after it."""
    strings = []
    index = 0
    while index < len(words):
        word = words[index]
        if not word.startswith("-") or word in ("-", "--"):
            index += 1
            continue
        string, width = value_of(word, words[index + 1:], "-c", ("--command", "--session-command"),
                                 SU_RUNS)
        if string is not None:
            strings.append(string)
        index += width
    return strings


def watch_command(words: list[str]) -> tuple[bool, list[str]]:
    """(True when watch runs its command as it is, with `-x` or `--exec`, and
    not joined with `sh -c`; the command's words, past watch's options)."""
    runs_as_is = False
    index = 0
    while index < len(words) and words[index].startswith("-") and words[index] != "--":
        word = words[index]
        runs_as_is = runs_as_is or word == "--exec" or (not word.startswith("--") and "x" in word)
        index += option_width(word, WATCH_OPTIONS)
    if words[index:index + 1] == ["--"]:
        index += 1
    return runs_as_is, words[index:]


def judge_find(words: list[str], config: dict[str, tuple[str, ...]], cwd: str | None,
               depth: int) -> str | None:
    """Each command find runs: from an `-exec` (FIND_RUNS) to its `\\;`, its
    `{} +`, or the command's end. Each word is read once."""
    index = 0
    while index < len(words):
        if words[index] in FIND_RUNS:
            end = index + 1
            while end < len(words) and words[end] != ";" and not (
                    words[end] == "+" and words[end - 1] == "{}"):
                end += 1
            reason = judge(words[index + 1:end], config, cwd, depth + 1)
            if reason:
                return reason
            index = end
        index += 1
    return None


def judge_docker(words: list[str], config: dict[str, tuple[str, ...]], cwd: str | None) -> str | None:
    """`docker <words>`: past docker's own options to its subcommand."""
    words = words[options_width(words, DOCKER_OPTIONS):]
    if words[:1] == ["compose"]:
        return judge_compose(words[1:], config, cwd)
    name = words[:2] if words[:1] == ["container"] else words[:1]
    if name and name[-1] in DOCKER_CREATES:
        return f"`docker {' '.join(name)}` creates a container on a machine that may run live ones."
    return None


def stack_option(word: str) -> tuple[str | None, str | None]:
    """(`-p` or `-f`, and its value) for each way compose takes them: `-p x`,
    `-px`, `-p=x`, `--project-name x` and `--project-name=x`. The value is
    None when it is the next word, and the option None for any other word."""
    for short, long in (("-p", "--project-name"), ("-f", "--file")):
        if word in (short, long):
            return short, None
        if word.startswith(long + "="):
            return short, word[len(long) + 1:]
        if word.startswith(short) and not word.startswith("--"):
            value = word[len(short):]
            return short, value[1:] if value.startswith("=") else value
    return None, None


def stops(args: list[str]) -> bool:
    """`rm -s`, `rm --stop` or `--stop=true`, or an `s` among short options
    (`rm -fsv`). `--stop=false` (or `0`, `f`) stops nothing."""
    return any(arg == "--stop"
               or (arg.startswith("--stop=") and arg[len("--stop="):].lower() not in {"false", "0", "f"})
               or (arg.startswith("-") and not arg.startswith("--") and "s" in arg)
               for arg in args)


def judge_compose(words: list[str], config: dict[str, tuple[str, ...]], cwd: str | None) -> str | None:
    """`docker compose <words>`, or `docker-compose <words>`.

    ⚠️ **`-p` and `-f` scope the stack only BEFORE the subcommand.** After it
    they mean other things: `run -p` publishes a port, `rm -f` forces, `logs
    -f` follows, and after `run <service>` every word is the container's own
    command. Read anywhere, `docker compose -p shop rm -s -f` looked scoped.
    """
    project = ""
    files: list[str] = []
    subcommand = None
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word in COMPOSE_SUBCOMMANDS:
            subcommand = word
            break
        if word in COMPOSE_OPTIONS:
            index += 1  # and its value
            continue
        option, value = stack_option(word)
        if option is None:
            continue  # one of compose's own flags, or a word it does not know
        if value is None:
            value = words[index] if index < len(words) else ""
            index += 1
        # ⚠️ An EMPTY name scopes nothing: with `-p ''` compose falls back to
        # the folder's own project name, which is the live stack's.
        if option == "-p":
            project = value  # the last one wins, as in compose
        elif value:
            files.append(value)

    if subcommand == "rm" and stops(words[index:]):
        shown = "rm -s"
    elif subcommand in DESTRUCTIVE_COMPOSE:
        shown = subcommand
    else:
        return None
    # ⚠️ BOTH, not either. A `-p` alone still reads the real
    # `docker-compose.yml`, whose `container_name:` keys are absolute and
    # ignore the project name entirely -- so the rename buys nothing and the
    # collision happens anyway.
    if project and files:
        return protected(files, config, cwd)
    return (
        f"`docker compose {shown}` without BOTH `-p <name>-localtest` and "
        f"`-f docker-compose.local.yml` before `{subcommand}`."
    )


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
