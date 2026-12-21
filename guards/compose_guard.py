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
what backticks or a `$(...)` run, in double quotes too; the command after a
word the shell fills in (`$SUDO -E`, `$SHELL -c`, `$FIND . -exec`), and docker's
subcommand after one; the words a brace expansion gives (`{sudo,docker}`); and
each command after `|&` or an operator glued to another (`)&&`), in a
`<(...)` or `>(...)`, or behind a redirect that stands before it.

What is quoted, in a comment or in `$((...))` is text, never an operator or a
heredoc: see scan(). Where bash and sh read a call in two ways, it is read in
both.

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

__version__ = "0.4.4"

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
# sudo's options that take none. What stands after a variable is read as sudo's
# only when sudo has each option: in `$NPM --prefix docker run build` it has not.
SUDO_FLAGS = {*("-" + letter for letter in "ABEHKNPSVbehiklnsv"), "--askpass", "--background", "--bell", "--edit", "--help",
              "--list", "--login", "--no-update", "--non-interactive", "--preserve-env", "--preserve-groups",
              "--remove-timestamp", "--reset-timestamp", "--set-home", "--shell", "--stdin", "--validate", "--version"}
# ⚠️ **What `$x` is taken for, beside no word at all**: sudo, the wrapper named
# before it (NAMED: `nice $N -n 5 docker ...`), a shell (`$SHELL -c '...'`), or
# a find, for its `-exec`. See unwrap().
NAMED = "the wrapper named before it"
HELD = ("sudo", NAMED, "sh", "find")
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


HEREDOC_SIGN = re.compile(r"<<-?(?:[ \t]|\\\n)*")
# A part of a heredoc's end word that is quoted: `'EOF-1'`, `\\E`, `"EOF"`, `$'EOF'`.
QUOTED_PART = re.compile(r"""\\.|\$'(?:\\.|[^'\\])*'|'[^']*'|\$?"(?:\\.|[^"\\])*\"""", re.DOTALL)
# Where a subscript opens: at the `[` of `a[1<<2]=x` or of `a=([1<<2]=x)`.
SUBSCRIPT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)?\[")
# How many characters scan() may read a second time, for the `((` and `$((` that
# turn out to be a `( )` in another. After that it says that it lost its place.
# ⚠️ With no limit, 2,000 in each other take longer than the hook has, and a hook
# that times out lets the call through.
AGAIN = 50_000
# What opens or closes a part of an end word: not a quoted one.
BRACKET = re.compile(r"""\\.|'[^']*'|"(?:\\.|[^"\\])*"|([(\[{])|[)\]}]""", re.DOTALL)
# ⚠️ **What a word may be, by the words before it, as bash knows it**: an
# argument; an assignment or the command, after a redirect that an assignment
# stands before, where `a[` opens no subscript; the same after an assignment;
# the same after a redirect; a command's first word, the only place where
# `case`, `do` or `{` is a keyword; the `in` of a `case`; or, in sh, what follows
# one of CLOSERS: a keyword still, past a redirect too (`fi >f esac`). Up to 0.4.1
# the text just before it was looked at, so `echo to do case x in y` opened a case.
ARGUMENT, LATE, ASSIGNMENT, REDIRECTED, COMMAND, IN, CLOSED = range(7)
CLOSERS = {"esac", "fi", "done", "}"}  # and the `)` of a `( )`
PAST_REDIRECT = {COMMAND: REDIRECTED, ASSIGNMENT: LATE}
ASSIGNS = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")  # `a[0]=x` is one from its `]` on
JOINED = 4096  # how much of the lines a backslash joins to a heredoc's line is kept
END = r"(?=[\s;&|()<>]|$)"  # a word's
RESERVED = re.compile(r"(?:case|select|function|\[\[|if|then|elif|else|fi|while|until|for|do|done|esac|time|coproc|-p|--|[!{}])"
                      + END)
BASH_ONLY = {"select", "function", "[[", "time", "coproc"}  # to sh these are plain words
# After one of these: what the next word may be, and the one after that. After
# any other RESERVED word a command starts (`time -p` too).
AFTER = {"case": (ARGUMENT, IN), "for": (ARGUMENT, COMMAND), "select": (ARGUMENT, COMMAND),
         "function": (ARGUMENT, COMMAND), "coproc": (COMMAND, COMMAND), "[[": (ARGUMENT, None)}
# ⚠️ In these bash counts parentheses, past quotes and `$(...)`, and nothing
# else: an open `${` or `$[` there hides nothing after their end.
PAIRED = ("))", "$))", "@)")
TEST_ENDS = re.compile(r"\]\]" + END)
MATCHES = re.compile(r"=~(?=\s)")  # after it a `(` in a `[[ ]]` opens a pattern
FUNCTION = re.compile(r"\([ \t]*\)")  # the `()` of `f() {`
# The `2` of `2>f`, and the `{x}` of `{x}>f`, which keeps the number in x.
DESCRIPTOR = re.compile(r"(?:[0-9]+|\{[A-Za-z_][A-Za-z0-9_]*\})(?=[<>])")
# The backtick that closes another: one with an even run of backslashes before it.
BACKTICK = re.compile(r"(?<!\\)(?:\\\\)*`")
# `$'...'`, where a backslash escapes a quote, as in no other single quotes.
ANSI_STRING = re.compile(r"'((?:\\.|[^'\\])*)'", re.DOTALL)
# What a word holds up to its first quote, backslash or `#`.
PLAIN = re.compile(r"""[^\s\\'"`#]*""")
# After one of these a word starts, and so a comment can.
WORD_START = " \t\n;&|()<>"
# ⚠️ **scan() puts this before each quoted string and escaped character**, so
# a quoted `<>`, `>|` or `;` is never equal to the operator: shlex takes the
# quotes away and tells nobody. No command can hold a NUL of its own.
MARK = "\0"
# And this before the `${` and the `}` of each `${...}` the shell fills in:
# the word that reaches the program holds neither (see filled_in).
FILLED = "\1"
FILLED_SIGN = re.compile(FILLED + r"(?:\}|\$\{(?:(?:\w+|[@*?!$-])(?:\[[^\]\1]*\])?:?[-=+])?)")
# A word with nothing of its own: `$x`, `$1$2`, or the `$` scan() leaves for a `$(...)`.
# ⚠️ `$$` is two of those here. With a second way to read it, 40 of them took over 10 s.
FILLED_WORD = re.compile(r"(?:\$(?:\w+|[@*#?!-])?)+")
# What in_braces() reads a scanned text by: a quoted string, an escaped character,
# the start or the end of a `${...}`, a sign that counts there, or any other text.
BRACE_PIECE = re.compile(r"""\x00(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.)|\x01(?:\$\{|\})|\.\.|[^\s;&|()<>{},.\x00\x01]+|.""", re.DOTALL)
SEQUENCE = re.compile(r"\{(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.-?\d+)?\}")
# How many characters it may look at again or write anew, in one word and in one
# call. ⚠️ 40 `{a,b}` in a row are 2 ** 40 words. What is past that stays as
# written, but a word that takes all of its own leaves the ones after it theirs.
WORD_ROOM = 5_000
ROOM = 100_000
# What a backslash and a letter stand for in `$'...'`.
ESCAPES = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v",
           "\\": "\\", "'": "'", '"': '"', "?": "?"}
ESCAPE = re.compile(r"\\(?:x([0-9A-Fa-f]{1,2})|u([0-9A-Fa-f]{1,4})|U([0-9A-Fa-f]{1,8})|([0-7]{1,3})|(.))", re.DOTALL)


def other_readings(command: str) -> list[dict[str, bool]]:
    """scan()'s options for each other reading this call may have."""
    command = command.replace("\\\n", "")
    readings = []
    if any(sign in command for sign in ("<<", "[", "$'", "((", "case", "}>", "}<", "<(", ">(")):
        readings.append({"sh": True})
    if "!(" in command or "=(" in command or ("${" in command and "'" in command):
        readings.append({"bash": True})
    if any(sign in command for sign in ("$(", "<(", ">(")):
        readings.append({"whole": True})
    return readings


def filled_in(word: str) -> str:
    """The word as `eval` or a program gets it when x is not set: `${x:-a b}`
    gives `a b`. (as_one_word() has it as when x is set.)"""
    return FILLED_SIGN.sub("", word)


def as_one_word(text: str) -> str:
    """The scanned text with a `$` for each `${...}`, or nothing for a `${x+...}`.

    ⚠️ Its words are not always there: `docker compose ${F:+-f $F} up` has no
    `-f` when F is not set. And nothing in it ends a command: `${x%%;*}`."""
    kept: list[str] = []
    depth = at = 0
    for sign in FILLED_SIGN.finditer(text):
        if sign[0] == FILLED + "}":
            depth -= 1
            at = sign.end()
            continue
        if not depth:
            kept += [text[at:sign.start()], "" if sign[0][-1] == "+" else "$"]
        depth += 1
    return "".join(kept) + ("" if depth else text[at:])


def in_braces(text: str, room: list[int]) -> str:
    """The scanned text with each brace expansion written out, as bash, zsh and
    ksh do before anything else: `{sudo,docker} up` is `sudo docker up`.

    ⚠️ `$x{,}` is `$x $x`, and `{,}` no word at all. A word that was written out
    gets a MARK, since none of its words is a keyword: `{do,docker}`. `room` holds
    how many characters are left for this, and is counted down."""
    if "{" not in text or not ("," in text or ".." in text):
        return text
    out: list[str] = []
    word: list[str] = []
    depth = 0  # of the `${...}` it is in: bash writes nothing out there, and it is one piece of the word

    def end_of_word() -> None:
        made = []
        if "{" in word:
            own = [start := min(WORD_ROOM, room[0])]
            made = brace_words(word, own)
            room[0] -= start - own[0]
        whole = "".join(word)
        out.append(whole if made in ([], [whole]) else " ".join(MARK + one for one in made if one))
        word.clear()

    for match in BRACE_PIECE.finditer(text):
        piece = match[0]
        if depth:
            word[-1] += piece
        elif piece in WORD_START:
            end_of_word()
            out.append(piece)
        else:
            word.append(piece)
        depth += (piece == FILLED + "${") - (piece == FILLED + "}")
    end_of_word()
    return "".join(out)


def brace_words(word: list[str], room: list[int]) -> list[str]:
    """The words bash makes of this one, which is given in BRACE_PIECEs. Of a
    `{1..9}` the first and the last."""
    made = [""]
    at = 0
    while at < len(word):
        start = at
        while at < len(word) and word[at] != "{":
            at += 1
        choices = ["".join(word[start:at])]
        if at == start:
            choices, at = brace_choices(word, at, room)
        product = []
        for one, choice in ((one, choice) for one in made for choice in choices):
            if room[0] < 0:
                break
            product.append(one + choice)
            room[0] -= len(product[-1]) + 1
        made = product
    return made


def brace_choices(word: list[str], at: int, room: list[int]) -> tuple[list[str], int]:
    """What the `{` at `at` gives, and the place after its end. ⚠️ As in bash, a
    `}` ends it only after a comma or a `..`: `{a},b}` is `a}` and `b`. And the
    `{` of a `{}` opens nothing."""
    level = 0
    parts = [at + 1]  # where each choice starts
    dots = closed = False
    end = at
    opens = word[at + 1:at + 2] != ["}"] and room[0] > 0
    for end in range(at + 1, len(word) if opens else 0):
        piece = word[end]
        if piece == "{":
            level += 1
        elif piece == "}" and level:
            level -= 1
        elif piece == "}" and (dots or parts[1:]):
            closed = True
            break
        elif piece == "," and not level:
            parts.append(end + 1)
        elif piece == ".." and not level:
            dots = True
    room[0] -= end - at
    if not closed:
        return ["{"], at + 1
    if parts[1:]:
        return [made for start, stop in zip(parts, [*parts[1:], end + 1])
                for made in brace_words(word[start:stop - 1], room)], end + 1
    whole = "".join(word[at:end + 1])
    sequence = SEQUENCE.fullmatch(whole)
    return list(dict.fromkeys(sequence.groups())) if sequence else [whole], end + 1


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


class Substitution:
    """What scan() keeps for the call, and for each `$(...)` open in it."""

    def __init__(self, out: list[str], line_start: int = 0) -> None:
        self.out = out  # its text so far; its own when it stands in a word
        self.line_start = line_start  # where its line starts there
        # ⚠️ Its heredocs whose bodies are to come: in `cat <<A "$(cat <<B`, the
        # newline is the inner command's, and the next lines are B's body, not A's.
        # Each its end word, whether it is a `<<-`, whether its lines join, whether a
        # shell reads it (None: not known yet), and whether it is a `$(...)`'s.
        self.heredocs: list[tuple[str, bool, bool, bool | None, bool]] = []
        self.owed = False  # one of them is a `$(...)`'s
        # The end word of one the walk is in, and whether it is a `<<-`.
        self.naming: tuple[Attempt, bool] | None = None
        self.quotes = 0  # how many `"` are open in it
        self.state, self.later = COMMAND, None  # what the next word may be, and the one after it
        self.testing = False  # in a `[[ ]]`
        self.matches = False  # just after its `=~`
        self.redirected = False  # the next word is the file a redirect names


class Attempt:
    """A part scan() walks through for its end, and what to go back to when what
    it left behind does not count: a heredoc's end word, a `((`, a `$((`."""

    def __init__(self, at: int, depth: int, here: Substitution, *lists: list) -> None:
        self.at, self.depth = at, depth  # its place, and how much was open there
        self.lists = [(one, len(one)) for one in (here.out, here.heredocs, *lists)]
        self.here = {**vars(here)}

    def undo(self, here: Substitution) -> None:
        for one, count in self.lists:
            del one[count:]
        vars(here).update(self.here)


def scan(command: str, sh: bool = False, bash: bool = False, whole: bool = False) -> tuple[str, list[str], bool]:
    """(The command as tokenise should read it, each text in it that a shell
    reads as a call of its own, whether every quote, `(` and heredoc in it came
    to its end.)

    ⚠️ **One walk that knows where it is, because a `<<` is a heredoc only
    where bash reads commands**: not in quotes, a comment, `$((1<<n))` or
    `${...}`. Up to 0.4.0 a pattern looked for it in the raw line, so
    `printf 'a <<\\n'` opened a heredoc that never ended, and the commands
    after it went with its body, unread. `inside` holds what is open, inner
    last, each named by what closes it: `"`, `)` for `(`, `=)` for the `(` of
    `a=(`, `@)` for that of `@(a|b)` or `=~ (a|b)`, `t)` for one in a `[[ ]]`,
    `$)` for `$(`, `<(` and `>(`, `esac` for `case`, whose `)` closes nothing,
    `}` for `${`, `"}` for a `${` in double quotes, `]` for `$[`, `=]` for
    `a[`, and, twice, `))` for `((` and `$))` for `$((`.

    ⚠️ **In a pattern, a subscript, `$((...))` and `${...}` bash looks only for
    the end**, past quotes and substitutions: no word, comment or heredoc
    starts there. `reads` is false in them. What the walk knows of the
    commands around each is a Substitution.

    In the text it returns:

    - A quoted string and an escaped character has its MARK.
    - The number before a redirect is cut: a command that starts with one
      (`2>/dev/null docker ...`) began with the word `2`.
    - A comment is cut, and so is a backslash-newline, which joins two lines.
      ⚠️ Before the word it cuts is read: `the\\<newline>n(ls)` is a `then`.
    - A newline between commands is a `;`: shlex reads it as plain whitespace,
      so the next line's command was never at a command position.
    - A heredoc's BODY is cut: it is DATA -- a commit message, a config file,
      a script being written. Leaving it in makes any sentence that starts
      with a command word look like a command. ⚠️ **Unless a shell reads it**
      (see fed_to_shell). Not in place then, either: an open quote in one
      (`echo don't`) would leave the whole call unread, and so allowed.
    - A `$(...)` in double quotes is one `$`, and its text stands before the
      rest, as commands: shlex knows no quotes in quotes, and ended the string
      at the inner one. What backticks run, bash first reads to its end: a call
      of its own.

    A quote or heredoc that never ends takes the rest, as in bash; verdict()
    then reads the call by line too, since it may be this walk that is wrong.

    The other three options each ask for one of the other_readings():

    - `sh` has no subscript, `$'...'`, `$[`, `((` or `{x}>f`, and `time` or
      `[[` is a plain word there. It ends no heredoc at `EOF)` (see
      heredoc_body), and gives one in a `$(cat <<A)` no body at all.
    - `bash` quotes with a `'` in a `"${...}"` too, may take `!(a|b)` for a
      pattern, and drops the line on which an array literal is broken.
    - `whole` reads each `$(...)` and `$((...))` as one `$`, among a command's
      words too: the usual reading takes the word after it for a command, as
      `$(true) ls` is, and so lost the `up` of `docker compose $(true) up`.

    ⚠️ One of these that comes to no end gives the lines before the one that
    does not: a shell runs those before it finds out.
    """
    ended = True
    command = command.replace(MARK, "").replace(FILLED, "")  # JSON can hold one, a command cannot
    texts: list[str] = []  # of each `$(...)` that has its own
    scripts: list[str] = []
    inside: list[str] = []
    here = Substitution([])
    outer: list[Substitution] = []

    joined_to = 0  # up to here no backslash-newline cuts a word
    sums: list[Attempt] = []  # the `((` and `$((` open now
    in_two: set[int] = set()  # the places of those that turned out to be a `(` and a `(`
    again = 0
    room = [ROOM]  # for the braces on the lines of its heredocs, all together
    whole_lines = [(one, 0) for one in (here.out, texts, scripts)]  # what each held at the last newline with nothing open

    def substitute() -> None:
        """Into a `$(`, `<(` or `>(`."""
        nonlocal here
        inside.append("$)")
        outer.append(here)
        own = whole or here.quotes
        here = Substitution([] if own else here.out, 0 if own else here.line_start)

    def end_substitution() -> str:
        """Out of it, at its `)`. What the text around it then holds."""
        nonlocal here
        inside.pop()
        left, here = here, outer.pop()
        if sh:
            left.heredocs = []  # of `$(cat <<A)`: sh gives it no body, and runs the lines after it
        here.owed = here.owed or bool(left.heredocs)
        if left.out is here.out:
            here.heredocs += [(*heredoc[:4], True) for heredoc in left.heredocs]  # `$(cat <<A)`: its body is still to come
            return ")"
        texts.append("".join(left.out))
        # Its line says who reads them: the text around it no longer does.
        fed = fed_to_shell("".join(left.out[left.line_start:]), len(left.heredocs), "", room)
        here.heredocs += [(*heredoc[:3], feeds, True) for heredoc, feeds in zip(left.heredocs, fed)]
        return ""

    def blank(char: str) -> str:
        """A blank, as the text holds it: in `a[1 << 2]=` or `b=${x:-a b}` it ends no word."""
        return "_" if where in ("]", "=]") or (where == "}" and here.state in (LATE, ASSIGNMENT)) else char

    at = 0
    before = "\n"  # the character before this one; "" when it was quoted
    while at < len(command):
        if at >= joined_to:
            end = PLAIN.match(command, at).end()
            while command.startswith("\\\n", end):
                command = command[:end] + command[end + 2:]  # as bash takes it out
                end = PLAIN.match(command, end).end()
            if at == len(command):
                break
            joined_to = max(end, at + 1)
        char = command[at]
        if here.naming and char in WORD_START and len(inside) == here.naming[0].depth:
            # ⚠️ The walk goes through a heredoc's end word as through any, for
            # its quotes and `$(...)` end where bash ends them. bash runs
            # nothing in it, so what it left in the lists goes.
            name, tabs = here.naming
            name.undo(here)
            here.state = PAST_REDIRECT.get(here.state, here.state)  # `<<A case` opens no `case`
            end, quoted = end_word(command[name.at:at])
            here.heredocs.append((end, tabs, not quoted, None, False))
        where = inside[-1] if inside else ""
        reads = where in ("", ")", "$)", "`", "esac", "=)", "t)")
        starts_word = reads and before != "" and before in WORD_START
        piece = char
        word = ARGUMENT
        reserved = ""
        if starts_word and (char not in WORD_START or command.startswith(("<(", ">("), at)):
            if here.testing:
                if TEST_ENDS.match(command, at):
                    here.state, here.testing = COMMAND, False  # `if [[ x ]] then` needs no `;`
                here.redirected, here.matches = False, bool(MATCHES.match(command, at))
            elif where == "=)":
                pass  # no word of the command
            elif (number := DESCRIPTOR.match(command, at)) and not (sh and char == "{"):
                # ⚠️ Nor is this one, and only here is it known that it touches the
                # `>`: in `-p 2 >f` the stack is named 2.
                at = number.end()
                continue
            elif here.redirected:
                here.state, here.redirected = PAST_REDIRECT.get(here.state, here.state), False
            else:
                word = here.state
                if word in (COMMAND, CLOSED) and (opened := RESERVED.match(command, at)):
                    reserved = opened[0]
                if (sh and reserved in BASH_ONLY) or (bash and command.startswith("!(", at)):
                    reserved = ""
                if reserved in AFTER:
                    here.state, here.later = AFTER[reserved]
                    here.testing = reserved == "[["
                elif here.later is not None:
                    here.state, here.later = here.later, None
                elif reserved or word == IN:
                    here.state = CLOSED if sh and reserved in CLOSERS else COMMAND
                elif word == ARGUMENT or not ASSIGNS.match(command, at):
                    here.state = ARGUMENT
                elif word != LATE:
                    here.state = ASSIGNMENT
        if char == "\\":
            here.out.append(MARK + command[at:at + 2])
            at += 2
            before = ""
            continue
        if char == "'" and where != '"' and (bash or where != '"}') and not (sh and where == "$))"):
            if before == "$" and not sh and (ansi := ANSI_STRING.match(command, at)):
                at = ansi.end()
                here.out.pop()  # its `$`
                # What it stands for, up to a NUL, where bash ends it.
                piece = "'" + unquoted("$" + ansi[0]).split(MARK)[0].replace("'", "'\\''") + "'"
            else:
                stop = command.find("'", at + 1) + 1
                if not stop:  # it never ends
                    inside.append("'")
                piece = command[at:stop or len(command)]
                at += len(piece)
            here.out.append(MARK + (piece.replace("\\", "\\\\").replace('"', '\\"') if here.quotes else piece))
            before = ""
            continue
        if char == "#" and starts_word:
            at = line_end(command, at)
            continue
        if bash and where == "=)" and char in ";&|<>(":
            # No word of an array literal: bash drops the line, all that is open
            # with it, and reads on after it. (`a=(<(ls))` is one, and is read so
            # in the usual reading.)
            at = line_end(command, at)
            here = (outer or [here])[0]
            del here.out[here.line_start:]
            here.testing, here.quotes = False, 0
            inside.clear()
            outer.clear()
            sums.clear()
            continue
        if char == "\n" and (reads or here.owed):
            at += 1
            if here.heredocs:
                # ⚠️ The body owed to a `$(cat <<A)` starts at the next newline, one in
                # quotes or a `${...}` too. Any other waits for one between commands.
                due = [heredoc for heredoc in here.heredocs if reads or heredoc[4]]
                here.heredocs = [] if reads else [heredoc for heredoc in here.heredocs if not heredoc[4]]
                here.owed = False
                bodies = []
                for end, tabs, joins, _, inner in due:
                    body, at, met = heredoc_body(command, at, end, tabs, joins, not sh and (inner or "$)" in inside))
                    bodies.append(body)
                    ended = ended and met
                line = "".join(here.out[here.line_start:])
                if reads:
                    here.out[here.line_start:] = [line]  # joined once, however many heredocs it holds
                told = [feeds for *_, feeds, _ in due]
                fed = iter(fed_to_shell(line, told.count(None), command[at:line_end(command, at)], room))
                scripts.extend(body for body, feeds in zip(bodies, told) if (next(fed) if feeds is None else feeds))
            before = "\n"
            if not reads:
                here.out.append(blank(char))
                continue
            here.out.append(" ; ")
            here.line_start = len(here.out)
            if where != "=)" and here.state != IN:  # `case x` may have its `in` on the next line
                here.state, here.later = COMMAND, None
            if not inside:
                whole_lines = [(one, len(one)) for one in (here.out, texts, scripts)]
            continue
        if command.startswith("$$", at):  # a number: the `'` after it is no `$'`
            here.out.append("$$")
            at += 2
            before = ""
            continue
        if char == "`" and (closing := BACKTICK.search(command, at + 1)):
            # Its backslashes go first, then it is read by itself.
            script = command[at + 1:closing.end() - 1]
            scripts.append(re.sub(r'\\([\\`$"])' if here.quotes else r"\\([\\`$])", r"\1", script))
            here.out.append("$")
            at = closing.end()
            before = ""
            continue
        if char == ")" and sums and len(inside) == sums[-1].depth + 2:
            tried = sums.pop()
            # ⚠️ Arithmetic ends in `))`. Any other bash reads again, as a `(` and
            # a `(`: `((ls) && docker ps)`.
            if command.startswith(")", at + 1):
                if whole and command[tried.at] == "$":
                    out, count = tried.lists[0]
                    out[count:] = ["$"]
                    del inside[tried.depth:]
                    at += 2
                    before = ""
                    continue
            elif again > AGAIN:
                ended = False
            else:
                del inside[tried.depth:]
                tried.undo(here)
                in_two.add(tried.at)
                again += at - tried.at
                at = tried.at
                before = ";"
                continue
        took = 0  # how many characters, when it is not the piece's own length
        # ⚠️ Asked before SUBSCRIPT is tried: at each letter of a long word, that is slow.
        names = word not in (ARGUMENT, LATE)
        if char == '"':
            took = 1
            if where == '"':
                inside.pop()
                here.quotes -= 1
                piece = "" if here.quotes else char
            else:
                inside.append(char)
                if before == "$" and not here.quotes:
                    here.out.pop()  # the `$` of a `$"..."`
                piece = "" if here.quotes else MARK + char
                here.quotes += 1
        elif at not in in_two and (command.startswith("$((", at) or (
                reads and not sh and not here.testing and before != "=" and command.startswith("((", at))):
            sums.append(Attempt(at, len(inside), here, texts, scripts))
            piece = "$((" if char == "$" else "(("
            inside += ["$))" if char == "$" else "))"] * 2
        elif (command.startswith("$[", at) and not sh and where not in PAIRED) or (char == "[" and where in ("]", "=]")):
            piece = "$[" if char == "$" else "["
            inside.append("]")
        elif not sh and (names or (starts_word and where == "=)")) and (
                opened := SUBSCRIPT.match(command, at)) and bool(opened[1]) == names:
            piece = opened[0]
            inside.append("=]")
        elif char == "'" and not here.quotes:  # in the `$((...))` of sh, where it quotes nothing
            piece, took = "\\'", 1
        elif reserved == "case":
            piece = "case"
            inside.append("esac")
        elif reserved == "esac" and where == "esac":
            piece = "esac"
            inside.pop()
        elif command.startswith("$(", at):
            substitute()
            piece = "$" if here.out is not outer[-1].out else "$("
            outer[-1].out.append(piece)
            at += 2
            before = "("
            continue
        elif command.startswith("${", at) and where not in PAIRED:
            piece, took = FILLED + "${", 2
            inside.append('"}' if here.quotes else "}")
        elif char == "`":  # one that never ends
            inside.append("`")
            here.state = COMMAND
            before = "("
            here.out.append("$(")
            at += 1
            continue
        elif char == "(" and where in PAIRED:
            inside.append(where)
        elif char == "(" and (reads or (where == "}" and not sh)) and before != "" and before in "<>":
            here.redirected = False  # the `<` of a `<(` is no redirect
            substitute()
            if here.out is not outer[-1].out:
                outer[-1].out[-1] = "$"
                piece = ""
        elif char == "(" and reads:
            if here.testing:
                inside.append("t)" if starts_word and not here.matches else "@)")
                here.matches = False
            elif before == "=":
                inside.append("=)")
            else:  # where a command starts, a keyword's end too (`then(ls)`), or a function's `()`
                groups = here.state in (COMMAND, CLOSED) or FUNCTION.match(command, at)
                inside.append(")" if groups else "@)")
        elif char == ")" and where == "$)":
            piece = end_substitution()
        elif char in ")]}" and where[-1:] == char:
            inside.pop()
            if where == ")":
                here.state = CLOSED if sh else COMMAND
            elif where == "=]" and "=)" not in inside[-1:]:  # `a[0]` alone is a command
                here.state = ASSIGNMENT if command.startswith(("=", "+="), at + 1) else ARGUMENT
            elif char == "}":
                piece, took = FILLED + char, 1
        elif char == ")" and where == "esac":
            here.state, here.later = COMMAND, None
        elif reads and command.startswith("<<<", at):
            piece = "<<<"
        elif reads and command.startswith("<<", at):
            tabs = command.startswith("-", at + 2)
            here.out.append("<<" + MARK + " ")  # its end word is no word of the command
            at = HEREDOC_SIGN.match(command, at).end()
            here.naming = Attempt(at, len(inside), here, texts, scripts), tabs
            here.redirected = True
            before = " "
            continue
        if reads and char in "<>":
            here.redirected = True
        elif reads and char in ";&|" and not (before != "" and before in "<>") and not command.startswith("&>", at):
            here.state, here.later = COMMAND, None  # but not for the sign in `2>&1`, `>|f` or `&>f`
        elif char in WORD_START and blank(char) != char:
            here.out.append(blank(char))
            at += 1
            before = char
            continue
        here.out.append(piece)
        at += took or len(piece) or 1
        # ⚠️ No word starts after the `)` of `$(x)`, `a=(x)` or `@(x)`: the `#`
        # of `$(x)#1` is no comment.
        before = "" if char == ")" and where[:1] in ("$", "=", "@") else piece[-1:] or char
    open_ones = [*outer, here]  # the call's own, and those of what is open to the end
    if inside and (sh or bash or whole):
        del open_ones[1:]
        for one, count in whole_lines:
            del one[count:]
    for open_one in open_ones:
        if "".join(open_one.out) not in texts[-1:]:
            texts.append("".join(open_one.out))
    return " ; ".join(texts), scripts, ended and not inside


def line_end(command: str, at: int) -> int:
    """Where the line that holds `at` ends: its newline, or the command's end."""
    stop = command.find("\n", at)
    return len(command) if stop < 0 else stop


def closing(word: str, at: int) -> int:
    """The place after what closes the `(`, `{` or `[` at `at`, or the word's end."""
    depth = 0
    for match in BRACKET.finditer(word, at):
        depth += 1 if match[1] else -(match[0] in ")]}")
        if not depth:
            return match.end()
    return len(word)


def end_word(word: str) -> tuple[str, bool]:
    """A heredoc's end word as bash reads it, and whether a part of it is quoted.
    A `$(...)`, `${...}` or backticks in it stay as written: bash does not run
    them there."""
    word = word.replace("\\\n", "")
    parts: list[str] = []
    quoted = False
    at = 0
    while at < len(word):
        end = at + 1
        if part := QUOTED_PART.match(word, at):
            quoted, end = True, part.end()
            parts.append(unquoted(part[0]))
        else:
            if word[at] == "`" and (last := BACKTICK.search(word, end)):
                end = last.end()
            elif word[at] == "$" and word[end:end + 1] in tuple("({["):
                end = closing(word, end)
            parts.append(word[at:end])
        at = end
    return "".join(parts), quoted


def unquoted(part: str) -> str:
    """A QUOTED_PART of an end word with its quotes gone, and the `$` of a
    `$'...'`, whose escapes count (`\\x41`), or `$"..."`."""
    if not part.startswith("$'"):
        return "".join(shlex.split(part.lstrip("$")))

    def character(escape: re.Match) -> str:
        *hexes, octal, letter = escape.groups()
        if letter:
            return ESCAPES.get(letter, escape[0])  # bash keeps one it does not know
        code = int(octal, 8) % 256 if octal else int(next(filter(None, hexes)), 16)
        return chr(code) if code <= sys.maxunicode else escape[0]

    return ESCAPE.sub(character, part[2:-1])


def heredoc_body(command: str, at: int, end: str, tabs: bool, joins: bool, glued: bool) -> tuple[str, int, bool]:
    """The heredoc body that starts at `at`, the place after its end line, and
    whether it has one. A body with none takes all of the rest.

    ⚠️ **In a `$(...)`, or for a heredoc that stood in one, bash also ends the
    body at a line that starts with the end word and holds a `)` (`EOF)"`)**,
    after tabs only for a `<<-` (`tabs`), and reads on after the word. sh and
    zsh do not: `glued` says which to read.
    `joins`: no part of its end word was quoted, so a backslash at a line's end
    joins the next one to it, and `EO\\`, then `F`, ends it.
    """
    start = first = at
    held = ""  # the lines joined to this one
    while at < len(command):
        stop = line_end(command, at)
        line = held + command[at:stop]
        if joins and (len(line) - len(line.rstrip("\\"))) % 2:
            held = line[:-1][:JOINED]
            at = stop + 1
            continue
        if line.strip() == end:
            return command[start:first], stop + (stop < len(command)), True
        if glued:
            line = line.lstrip("\t") if tabs else line
            if line.startswith(end) and ")" in line[len(end):]:
                after = stop - len(line) + len(end)
                return command[start:first], max(after, at), True
        at = first = stop + 1
        held = ""
    return command[start:], len(command), False


def fed_to_shell(line: str, count: int, following: str, room: list[int]) -> list[bool]:
    """For each of the scanned line's `count` heredocs, in order: may a shell
    read its body as commands (`bash <<EOF`, `sudo -i <<EOF`, `cat <<EOF |
    bash`, see reads_commands)? A line that cannot be read (an open quote:
    `"$(cat <<'MSG'`) feeds none.

    ⚠️ **A shell that ran before the heredoc's own pipeline has ended, and
    reads none of it**: `bash x.sh && git commit -F - <<EOF`. One after it
    may, from a file: `cat <<EOF >x.sh && bash x.sh`. On a line with one of
    UNENDED, or a `( )` that is no `$( )`, nothing is known to have ended.

    A line that ends in a pipe goes on after the bodies, on the `following`
    line (`cat <<EOF |`, the body, then `bash`). `room`: see in_braces().
    """
    line = in_braces(line, room)
    # Before the words are split: a line can hold thousands of heredocs.
    text = line + following
    for quoting in (MARK, "'", '"', "\\"):  # `bas"h"` is a shell too
        text = text.replace(quoting, "")
    if "{" not in following and not any(name in text for name in STARTS_SHELL):  # `{bas,-}h` is a shell
        return [False] * count
    try:
        tokens = tokenise(line)
        if tokens[-1:] in (["|"], ["|&"]):
            tokens += tokenise(in_braces(scan(following)[0], room))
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
    for run in (unwrap(words, "sudo"), unwrap(words, NAMED)):
        if not run:
            return any(program(word) in ("sudo", "doas") for word in words)
        name = program(run[0])
        if name in SHELLS or (name == "su" and not su_strings(run[1:])):
            return True
    return False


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
    readings = [scan(command)]
    # ⚠️ **Where two shells read a text in two ways, it is read in both**: the
    # agent's shell is not known, and `sh -c` runs sh.
    for options in other_readings(command):
        other = scan(command, **options)
        if other not in readings:
            readings.append(other)
    judged: set[str] = set()
    for reading in readings:
        # Only the usual reading tells whether the guard may have lost its place.
        lines = command if reading is readings[0] else ""
        if reason := judge_reading(lines, reading, judged, config, cwd, depth):
            return reason
    return None


def judge_reading(lines: str, reading: tuple[str, list[str], bool], judged: set[str],
                  config: dict[str, tuple[str, ...]] | None, cwd: str | None, depth: int) -> str | None:
    """The reason to deny a call as scan() read it, or None. `lines` are the
    call's own, to judge each alone when the reading came to no end. `judged` has
    the scripts of the readings before this one, and gets its own: ⚠️ each read
    once, or a script in a script, nine deep, is read 3 ** 9 times."""
    text, scripts, ended = reading

    def judge_each(calls: list[str]) -> str | None:
        for call in calls:
            if call not in judged:
                judged.add(call)
                reason = verdict(call, config, cwd, depth + 1)
                if reason:
                    return reason
        return None

    if reason := judge_each(scripts):
        return reason
    tokens, read_all = tokens_of(text)
    if not (ended and read_all) and "\n" in lines:
        # ⚠️ **What is left open took the rest of the call unread**, and it may
        # be this guard that lost its place, not the call that is broken: so
        # each line is judged alone too. bash runs the lines before a broken one.
        if reason := judge_each(lines_alone(lines)):
            return reason
    here: list[list[str]] = []
    commands = simple_commands(tokens, here)
    others = [as_one_word(text)] if FILLED in text else []
    # ⚠️ Beside the text as it stands: dash knows no braces.
    others += [in_braces(one, [ROOM]) for one in (text, *others)]
    for other in dict.fromkeys(others):
        if other != text:
            commands += simple_commands(tokens_of(other)[0], here)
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


def tokens_of(text: str) -> tuple[list[str], bool]:
    """tokenise(), and whether that came to the end: of a text with a quote that
    never ends, the tokens before it."""
    tokens: list[str] = []
    try:
        tokenise(text, tokens)
    except ValueError:
        return tokens, False
    return tokens, True


def lines_alone(command: str) -> list[str]:
    """Each line of the call, with the next one joined on where a backslash
    continues it. ⚠️ Only an odd run of them does (`C:\\\\` ends in an escaped
    one), and none in a comment: joined there, the next command went unread."""
    lines: list[str] = []
    joined: list[str] = []
    for line in command.split("\n"):
        last = joined[-1][-1:] if joined else ""  # the `a` of `a\`, then `#b`: no comment
        continues = (len(line) - len(line.rstrip("\\"))) % 2 and (
            "#" not in line or scan(last + line)[0].endswith("\\"))
        joined.append(line[:-1] if continues else line)
        if not continues:
            lines.append("".join(joined))
            joined = []
    return [*lines, "".join(joined)]


def simple_commands(tokens: list[str], here: list[list[str]] | None = None) -> list[list[str]]:
    """The words of each command, split at the operators, with each redirect
    and the file it names left out: that file is not a command. `here`, when
    given, gets one list per command: the words of its here-strings (`<<<`).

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
                    strings[-1].append(filled_in(token))
                continue
        if token in REDIRECTS:
            redirect = token
        elif token in SEPARATORS:
            commands.append([])
            strings.append([])
        elif word := filled_in(token):  # an unquoted `${x:-}` leaves no word
            commands[-1].append(word.replace(MARK, ""))
    kept = [index for index, words in enumerate(commands) if words]
    if here is not None:
        here.extend(strings[index] for index in kept)
    return [commands[index] for index in kept]


def program(word: str) -> str:
    """`/usr/bin/docker` is `docker`."""
    return os.path.basename(word)


def judge(words: list[str], config: dict[str, tuple[str, ...]], cwd: str | None, depth: int,
          seen: set[tuple] | None = None) -> str | None:
    """The reason to deny one command, or None. `seen` holds what was judged of
    it before. ⚠️ With several readings of each `$x -exec`, eight deep, the same
    words would be read 4 ** 8 times."""
    seen = set() if seen is None else seen
    if (depth, *words) in seen:
        return None
    seen.add((depth, *words))
    usual = unwrap(words)
    for held in HELD:
        behind = unwrap(words, held)
        if behind != usual and (reason := judge(behind, config, cwd, depth, seen)):
            return reason
    words = usual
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
            return judge(command, config, cwd, depth + 1, seen)
        return verdict(" ".join(command), config, cwd, depth + 1)
    if name == "find" or words[0].startswith("-"):
        # ⚠️ A bare `!` is read as the shell's, so the rest of a find arrives
        # as a command of its own, which starts with a predicate (`-name x
        # -exec ...`): no program starts with `-`.
        return judge_find(words, config, cwd, depth, seen)
    if name == "docker-compose":
        return judge_compose(words[1:], config, cwd)
    if name == "docker":
        return judge_docker(words[1:], config, cwd)
    return None


def unwrap(words: list[str], held: str | None = None) -> list[str]:
    """The command itself: past each `VAR=x`, and each wrapper (`sudo -E`,
    `timeout 60`, `nice -n 5`) with its options, however they are stacked.
    ⚠️ And past each word that is all the shell's to fill in (`$SUDO`, `$(which
    sudo)`): it may be a wrapper, or no word. `$HOME/bin/docker` is a docker.

    `held`, one of HELD: what such a word is taken for (`$SUDO -E docker ...`),
    and NAMED a `VAR=x` too (`sudo A=1 -E docker ...`). ⚠️ Which one it holds is
    not known, so the caller asks each."""
    named = None
    while words:
        past = 0
        while past < len(words) and (
                FILLED_WORD.fullmatch(words[past]) or ("=" in words[past] and not words[past].startswith("-"))):
            past += 1
        if past:
            filled = any(FILLED_WORD.fullmatch(word) for word in words[:past])
            words = words[past:]
            holds = named if held == NAMED else held if filled else None
            if holds and (holds != "sudo" or are_sudos(words)):
                words = [holds, *words]
            continue
        name = program(words[0])
        if name not in WRAPPERS:
            return words
        named = name
        if name == "env":
            words = words[:1] + split_strings(words[1:])
        start = 1 + options_width(words[1:], WRAPPERS[name])
        if name == "doas" and any(value_of(word, [], "-C", (), WRAPPERS[name])[0] is not None
                                  for word in words[1:start] if word.startswith("-")):
            return []  # `doas -C <config> cmd` only checks the config: it runs nothing
        if name == "timeout" and not FILLED_WORD.fullmatch("".join(words[start:start + 1])):
            start += 1  # its duration; but in `timeout $T -k 5 60 docker ...` the `$T` may be no word
        words = words[start:]
    return words


def are_sudos(words: list[str]) -> bool:
    """Does sudo have each option that the words start with?"""
    index = 0
    while index < len(words) and words[index].startswith("-") and words[index] != "--":
        word = words[index]
        if word.startswith("--"):
            if word.split("=")[0] not in WRAPPERS["sudo"] | SUDO_FLAGS:
                return False
        else:
            for letter in word[1:]:
                if "-" + letter in WRAPPERS["sudo"]:
                    break  # the rest is its value
                if "-" + letter not in SUDO_FLAGS:
                    return False
        index += option_width(word, WRAPPERS["sudo"])
    return True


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
               depth: int, seen: set[tuple]) -> str | None:
    """Each command find runs: from an `-exec` (FIND_RUNS) to its `\\;`, its
    `{} +`, or the command's end. Each word is read once."""
    index = 0
    while index < len(words):
        if words[index] in FIND_RUNS:
            end = index + 1
            while end < len(words) and words[end] != ";" and not (
                    words[end] == "+" and words[end - 1] == "{}"):
                end += 1
            reason = judge(words[index + 1:end], config, cwd, depth + 1, seen)
            if reason:
                return reason
            index = end
        index += 1
    return None


def judge_docker(words: list[str], config: dict[str, tuple[str, ...]], cwd: str | None) -> str | None:
    """`docker <words>`: past docker's own options to its subcommand, and past
    each word the shell fills in (`$OPTS`), which may be options or no word."""
    name: list[str] = []
    index = 0
    while index < len(words) and name in ([], ["container"]):
        if width := options_width(words[index:index + 2], DOCKER_OPTIONS):
            index += width
            continue
        if not words[index].startswith("$"):
            name.append(words[index])
        index += 1
    if name == ["compose"]:
        return judge_compose(words[index:], config, cwd)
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
