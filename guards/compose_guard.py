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

## What it will never do

⚠️ **It never denies on a parse failure -- it allows.** A guard that blocks
work because it could not read its own input is worse than the collision it
prevents, and this one can block work. Every unexpected shape, missing key or
exception exits 0.
"""

from __future__ import annotations

import codecs
import json
import os
import re
import shlex
import sys
from pathlib import Path

__version__ = "0.4.0"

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


# `<<EOF`, `<<-'EOF'`; never the `<<<` of a here-string, which has no body.
# Its end word, quoted (`<<'EOF-1'`, `<<""`) or not (`<<EOF-1`, `<<\EOF`): a
# word cut short at its `-` never meets its end line, so the body ran on to
# the end of the call, and the commands after it were dropped with it.
HEREDOC = re.compile(r"""(?<!<)<<-?\s*(?:'([^'\n]*)'|"([^"\n]*)"|\\?([A-Za-z_][^\s'"<>|&;()]*))""")
# A line that ends in a pipe (`|` or `|&`, never `||`) goes on after the
# heredoc's body, and feeds its output to the next line's command.
GOES_ON = re.compile(r"(?<!\|)\|&?\s*$")
# A backslash and the character it escapes (a newline too), or a bare newline.
BACKSLASH_OR_NEWLINE = re.compile(r"\\(.)|\n", re.DOTALL)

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
# ⚠️ **shlex reads a RUN of operator characters as one token**: `)<(`, `)&&`,
# `|&(`, none of them a separator, so the command after one was never at a
# command position. Each run is split into bash's operators, longest first.
PUNCTUATION = set("();<>|&")
OPERATOR = re.compile("|".join(
    re.escape(op) for op in sorted((op for op in SEPARATORS | REDIRECTS if set(op) <= PUNCTUATION),
                                   key=len, reverse=True)))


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
    tokens: list[str] = []
    for token in lexer:
        # Not an empty word (`-p ''`): it is a word, and no run of operators.
        if token and set(token) <= PUNCTUATION:
            tokens.extend(OPERATOR.findall(token))
        else:
            tokens.append(token)
    return tokens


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


def strip_heredocs(command: str, scripts: list[str] | None = None) -> str:
    """Remove every heredoc BODY, keeping the line that opens it.

    A heredoc body is DATA -- a commit message, a config file, a script being
    written -- and the shell never executes it. Leaving it in makes any
    sentence that starts with a command word look like a command.

    ⚠️ **Unless the line runs a shell** (`bash <<EOF`, `sudo -i <<EOF`,
    `cat <<EOF | bash`, see reads_commands), or goes on after the bodies into
    one (`cat <<EOF |`, the body, then `bash`): a shell reads its input as
    commands, so `scripts`, when given, gets each body of that line, to be
    read as a command line of its own. Not in place: an open quote in one
    (`echo don't`) would leave the whole call unread, and so allowed.

    Each heredoc of a line has a body, in order (`cat <<A <<B`). Kept simple
    on purpose: the opening line stays, because it holds the real command.
    An unterminated heredoc drops the rest, which errs toward allowing --
    which is the direction this file always errs.
    """
    lines = command.split("\n")
    kept: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        kept.append(line)
        index += 1
        bodies = []
        for match in HEREDOC.finditer(line):
            terminator = next(word for word in match.groups() if word is not None)
            start = index
            while index < len(lines) and lines[index].strip() != terminator:
                index += 1
            bodies.append("\n".join(lines[start:index]))
            index += 1  # the terminator itself
        if bodies and scripts is not None:
            goes_on = lines[index:index + 1] if GOES_ON.search(line) else []
            if runs_a_shell(" ".join([line, *goes_on])):
                scripts.extend(bodies)
    return "\n".join(kept)


def runs_a_shell(line: str) -> bool:
    """True when a command on the line reads its input as commands (see
    reads_commands). A line that cannot be read (an open quote: `"$(cat
    <<'MSG'`) runs none."""
    try:
        tokens = tokenise(line)
    except ValueError:
        return False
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
    scripts: list[str] = []
    text = strip_heredocs(command, scripts)
    for script in scripts:
        reason = verdict(script, config, cwd, depth + 1)
        if reason:
            return reason
    try:
        tokens = tokenise(text)
    except ValueError:
        # Unbalanced quotes, usually a partial command. Fail open.
        return None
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


def simple_commands(tokens: list[str], here: list[list[str]] | None = None) -> list[list[str]]:
    """The words of each command, split at the operators, with each redirect
    and the file it names left out: that file is not a command. `here`, when
    given, gets one list per command: the words of its here-strings (`<<<`).

    ⚠️ **And the number before a redirect**: shlex reads `2>/dev/null` as
    `2`, `>`, `/dev/null`, so a command that started with one began with the
    word `2`, and the docker after it was never at a command position.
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
            commands[-1].append(token)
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
        # ⚠️ shlex reads find's `\;`, `!`, `\(` and `\)` as the shell's, so
        # the rest of a find arrives as a command of its own, which starts
        # with a predicate (`-name x -exec ...`): no program starts with `-`.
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
    """Each command find runs: from an `-exec` (FIND_RUNS) to its `{} +`, or
    to the command's end, where shlex took its `;`. Each word is read once."""
    index = 0
    while index < len(words):
        if words[index] in FIND_RUNS:
            end = index + 1
            while end < len(words) and not (words[end] == "+" and words[end - 1] == "{}"):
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
