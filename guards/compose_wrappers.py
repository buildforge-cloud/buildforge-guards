"""What a command runs, past the commands that run it: compose_guard's wrapper reader.

Not a hook. compose_guard.py imports it from its own folder, so the two go
together: copied without it, compose_guard allows each call and warns the
user on each one. Stdlib only. compose_guard's page, docs/compose_guard.md, has the
install steps.

⚠️ **A project that pins compose_guard pins this file beside it, at the same
release, with `shared_checks.py update compose_wrappers <release>`, never by a
copy or an edit by hand**: the pin refuses a file that is not its release byte
for byte, and compose_guard's `__needs__` line refuses a lock without this
file. The lock never held it before 0.4.5, so the first update says where it
lives: `shared_checks.py update compose_wrappers <release> --from
https://github.com/buildforge-cloud/buildforge-guards.git --path guards/compose_wrappers.py
--into .claude/hooks`.

It reads the words of one command, as compose_guard's scan() and
simple_commands() leave them: past each `VAR=x` and each wrapper (`sudo -E`,
`timeout 60`, `nice -n 5`) with its options, to the command itself; and the
string a shell's `-c`, `su -c` or `watch` runs.
"""

from __future__ import annotations

import os
import re
import shlex

__version__ = "0.4.5"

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
# A word with nothing of its own: `$x`, `$1$2`, or the `$` compose_guard's scan() leaves for a `$(...)`.
# ⚠️ `$$` is two of those here. With a second way to read it, 40 of them took over 10 s.
FILLED_WORD = re.compile(r"(?:\$(?:\w+|[@*#?!-])?)+")


def program(word: str) -> str:
    """`/usr/bin/docker` is `docker`."""
    return os.path.basename(word)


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
