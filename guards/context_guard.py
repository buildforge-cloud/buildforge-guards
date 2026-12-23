#!/usr/bin/env python3
"""Keep big dumps out of an agent's context: a whole diff, a long file, an image,
a long program typed into the chat, file text written in the chat.

A Claude Code `PreToolUse` hook on Bash, Read, Write, Edit, MultiEdit and
NotebookEdit. Stdlib only, with the shell reader `shellparse.py` beside it:
copy both files, wire this one, done (README.md).

## Why

⚠️ **What a tool returns stays in the context for the rest of the session.**
A whole PR diff, a 2,000-line file or a screenshot costs as much on every
later turn as on the first, and crowds out what the session is for. A
session meant to hand its reading and writing to subagents (a lead, an
orchestrator) still does it itself, one call at a time, unless something
stops it. This makes the habit code: the call is refused, with the way that
works.

## What it refuses, by rule

- `diff`: `gh pr diff` without `--name-only`.
- `patch`: `gh api` that asks for a patch: an Accept header for a diff or a
  patch, on any path; a filter (`--jq`, `-q`, `--template`, `-t`) that names
  the field patch; or a files list (`pulls/<n>/files`), compare or commit,
  whose JSON holds every patch, unless its filter, or the jq it pipes into,
  names fields and none is patch.
- `raw`: `gh api` with a raw Accept header on `contents/<a source file>`,
  whose length is not known here, unless it pipes into head, tail or sed that
  shows at most `max_source` lines.
- `source`: a read that shows over `max_source` lines of a source file
  (SOURCE): Read (what its offset and limit leave), cat, sed (`-n` with
  `12p`, `1,40p`, `30,$p` addresses is counted), head, tail, awk; and grep
  with over MAX_CONTEXT context lines on one. A reader is found behind a
  wrapper, a shell word (`if`, `!`) or its full path too.
- `long`: Read with no limit, or cat, of a file over `max_lines` lines.
- `image`: Read of an image.
- `program`: the programs typed into one Bash call, over `max_program`
  characters in all: a `-c` / `-e` script or an awk program by its own text,
  a shell loop or a heredoc fed to an interpreter by the whole call's.
- `write`: file text in the chat. A heredoc body of over `max_text` lines
  written to a file through cat or tee; and every Write, Edit, MultiEdit and
  NotebookEdit, but in a folder the caller of refusal() exempts: the
  session's own scratchpad (a Write up to `max_scratch` lines, an Edit up to
  `max_edit` lines of old and new text) and a memory folder (a new file up to
  `max_memory` lines, an Edit up to `max_edit`), each at most MAX_BYTES.
- `output`: `gh api` with `-o` or `--output`, which gh does not have: the call
  fails and prints its help.
- `git-output`: `git show` or `git cat-file` with `-o` or `--output`: `git show
  --output` leaves the file empty and prints the whole blob.

Each simple command of a Bash call is read on its own (shellparse.py). A
command whose output goes to a file passes, but a `cat` of that file later in
the same call gets its refusal. A subagent's call (it carries `agent_id`)
passes, since a refusal hands the work to one; the two output rules refuse it
too, as their calls only fail or flood.

⚠️ **The config can only tighten it.** The `context_guard` section of
`.claude/guards.json` can lower a limit (LIMITS has the defaults); a raise is
ignored, as a value it cannot use is, so one file write, the agent's own too,
cannot loosen the guard. No folder is exempt from the `write` rule but those
the caller of refusal() passes in code, as `scratchpads` (each holds
`<project>/<session id>/scratchpad/`, or `s/<n>/scratchpad/` with n made from
the session id, short_name(); claude_tmp.own_roots() gives Claude Code's own)
and `memories` (each holds `<project>/memory/`). The hook run on its own
passes none.

## What it does not catch

A dump through a program it does not read (`git diff`, `jq .`, a non-source
`head`), a read into a pipe (`cat x.py | head -500`), `grep -r`, a file
written by printf, echo or cp, a program it does not count (a here-string,
`perl -E`, a heredoc piped into an interpreter), and what shellparse.py does
not read. README.md lists each one.

## What it will never do

⚠️ **It never refuses because of its own trouble.** A payload it cannot read
allows the call. A config it cannot use keeps the default limits. A missing
shellparse.py beside it, or an exception of its own, allows the call and says
why on stderr.

⚠️ **It never hangs on a file.** It counts the lines of a regular file only,
in pieces of CHUNK bytes: a named pipe (whose open waits for a writer) or a
device (/dev/zero never ends) is a file it cannot count, and passes.

## The rule log

With `BF_GUARDS_RULELOG` set to a file path, each refusal appends one JSON
row to it: `{ts, guard, rule, tool}`, after the answer is written. A row that
cannot be written is one line on stderr and never changes the answer. Unset
or empty, nothing is written.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

__version__ = "0.4.1"

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)  # its reader beside this file, under `python3 -I` too
try:
    import shellparse
except ImportError:  # copied without its reader: main() allows each call and says why
    shellparse = None

# Where a project tunes this guard, relative to its root, and its section there.
CONFIG = Path(".claude") / "guards.json"
SECTION = "context_guard"
RULELOG = "BF_GUARDS_RULELOG"  # a file each refusal appends a row to; unset: none
# The settings each rule reads, at their defaults. The config can only lower one.
LIMITS = {
    "max_lines": 300,  # lines of a file read whole (Read with no limit, cat)
    "max_source": 60,  # lines of a source file one read shows
    "max_program": 600,  # characters of the programs typed into one Bash call
    "max_text": 5,  # lines of a heredoc body written to a file through Bash
    "max_scratch": 60,  # lines of a Write in an exempt scratchpad
    "max_memory": 20,  # lines of a new file in an exempt memory folder
    "max_edit": 20,  # lines of an Edit's old and new text together, in either
}
MAX_CONTEXT = 20  # grep -A/-B/-C lines on a source file
MAX_BYTES = 8000  # bytes of a write it lets pass: one long line is bloat too
UNKNOWN = 10 ** 9  # the lines of a file whose length is not known here (gh api's raw contents)
CHUNK = 1 << 16  # bytes read at a time when counting a file's lines
SHORT = "s"  # the folder of Claude Code's short scratchpads: <root>/s/<short_name()>/scratchpad/

SOURCE = {".py", ".sh", ".yml", ".yaml", ".js", ".cjs", ".mjs", ".tsx", ".ts", ".css", ".html", ".vue", ".svelte",
          ".astro"}
IMAGES = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
PAGED = {".pdf", ".ipynb"}  # Read shows pages or cells, not lines: a line count does not apply
EDITS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
READERS = {"cat", "sed", "head", "tail", "awk"}
HOME_VAR = re.compile(r"^\$(?:HOME|\{HOME\})(?=/|$)")
FILTERS = {"-q", "--jq", "-t", "--template"}
OPTIONS = FILTERS | {"-H", "--header"}
FILES = re.compile(r"/pulls/\d+/files|/compare/|/commits/[^/?]+(?:\?|$)")  # their JSON holds every patch
DIFF_TYPE = re.compile(r"vnd\.github(?:\.v3)?\.(?:diff|patch)\b")
FIELD = re.compile(r"\.([A-Za-z_]\w*)")  # a field a jq filter or a template names
SELECT = re.compile(r"\bselect\s*\(")  # a jq select( call
RANGE = re.compile(r"(\d+|\$)(?:,(\d+|\$))?p")  # a sed -n address: 12p, 1,40p, 30,$p
CONTEXT = re.compile(r"-[A-Za-z]*[ABC](\d*)|--(?:after-|before-)?context=(\d+)")
LONG_CONTEXT = {"--context", "--after-context", "--before-context"}  # grep's, with the next word as the value
RAW_TYPE = re.compile(r"vnd\.github(\.v3)?\.raw\b")
CONTENTS = re.compile(r"/contents/([^?]+)")
PYTHON = re.compile(r"python[0-9.]*")
PYTHON_VALUE = ("-W", "-X", "--check-hash-based-pycs")  # python's options that take the next word
INLINE = {"python": ("-c",), "node": ("-e", "--eval"), "perl": ("-e",), "ruby": ("-e",), "bash": ("-c",),
          "sh": ("-c",)}  # an interpreter's options whose value is a script
AWK_VALUE = ("-F", "-v")  # awk's options that take the next word
LOOPS = {"for", "while", "until"}

# Each refusal's text, filled in from the settings where it names a limit.
DIFF_WHY = ("a whole PR diff fills your context. Delegate: a subagent reads the diff and returns the verdict; "
            "for a look use --name-only.")
PATCH_WHY = ("a patch from gh api fills your context. Delegate: a subagent reads the patch and returns the verdict; "
             "ask gh api for file names only.")
SOURCE_WHY = ("a source read shows over {max_source} lines (grep: over {context} context lines). Delegate: a "
              "subagent reads it and returns the finding; or show fewer (a Read limit, sed -n, head -n, grep -n).")
RAW_WHY = ("gh api's raw text of a source file has no known length. Delegate: a subagent reads it and returns the "
           "finding; or pipe it into head -n {max_source}.")
LONG_WHY = ("{path} has over {max_lines} lines. Delegate: a subagent reads it and answers your question; or Read "
            "with a limit, or grep.")
IMAGE_WHY = "an image fills your context. Delegate: a subagent looks at it and says what it shows."
PROGRAM_WHY = "code in chat over {max_program} characters. Delegate: a subagent with a brief writes and runs it."
WRITE_WHY = "file text in chat. It passes only as {passes}. Delegate: a subagent with a brief writes the file."
OUTPUT_WHY = ("gh api has no -o or --output; the call fails and prints its help. Instead: gh api <path> > <file>, "
              "or git show origin/main:<path> > <file> in a clone after a fetch.")
GIT_OUTPUT_WHY = ("git show --output leaves the file empty and prints the whole blob into your context; -o and git "
                  "cat-file's flags only fail. Instead: git show <ref>:<path> > <file>.")


def load_config(project: str) -> dict:
    """LIMITS, with each one the `context_guard` section of `<project>/.claude/guards.json`
    lowers.

    ⚠️ **The config can only tighten the guard.** A limit above its default is ignored, as a
    value this cannot use is, and nothing else in the section is read: no exempt folder comes
    from it. One file write, the agent's own too, must not loosen the guard.

    ⚠️ **A config this cannot use is ignored, never fatal**: no file, not JSON, not an object,
    or a section that is not one leave every default; a limit that is not a whole number from 0
    to its default leaves that one. A typo in an optional file must not switch the guard off,
    and must never make it block work by itself. Bytes, so JSON's UTF-16 and UTF-32 are read too.
    """
    settings = dict(LIMITS)
    try:
        data = json.loads((Path(project) / CONFIG).read_bytes())
        section = data.get(SECTION) if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 -- a config it cannot read is no config
        section = None
    if not isinstance(section, dict):
        return settings
    for key, default in LIMITS.items():
        value = section.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= default:
            settings[key] = value
    return settings


# ---- the Bash rules: each simple command of a call on its own


def count_lines(f, stop: int | None = None) -> int:
    """The lines of a binary file, a last one with no newline too. It reads CHUNK bytes at a
    time, so one long line costs no more memory than a short one, and reads no further once
    it has counted past stop, so a huge file costs no more than a small one."""
    total, last = 0, b"\n"
    while stop is None or total <= stop:
        chunk = f.read(CHUNK)
        if not chunk:
            return total + (last != b"\n")
        total += chunk.count(b"\n")
        last = chunk[-1:]
    return total


def line_count(path: str, stop: int | None = None) -> int | None:
    """The file's lines (counted to just past stop); None for anything but a regular file
    it can read. ⚠️ Not a named pipe, which blocks until a writer comes, nor a device, such
    as /dev/zero, which never ends: either would hang the hook."""
    try:
        if not os.path.isfile(path):
            return None
        with open(path, "rb") as f:
            return count_lines(f, stop)
    except OSError:
        return None


def long_file(path: str, limit: int) -> bool:
    """True for a file over limit lines; False for one line_count() cannot count."""
    return (line_count(path, limit) or 0) > limit


def is_source(word: str) -> bool:
    return os.path.splitext(word)[1].lower() in SOURCE


def path_of(word: str, cwd: str) -> str:
    """A file word as a path: ~ and $HOME expanded, a relative one under cwd, and
    normalised, so ./d.txt and d.txt are one file."""
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(HOME_VAR.sub("~", word))))


def fields(texts) -> set[str]:
    """The fields the jq filters or templates name: .filename gives filename."""
    return {name for text in texts for name in FIELD.findall(text)}


def options(words: list[str]) -> tuple[list[str], list[str]]:
    """gh api's (filters, headers): each value of --jq, -q, --template, -t and of -H, --header."""
    filters, headers = [], []
    for word, after in zip(words, words[1:] + [""]):
        name, joined, value = word.partition("=")
        if word in OPTIONS:
            (filters if word in FILTERS else headers).append(after)
        elif joined and name in OPTIONS:
            (filters if name in FILTERS else headers).append(value)
    return filters, headers


def steps(program: str) -> list[str]:
    """A jq program's steps: it split at each | outside brackets and strings."""
    found, depth, quoted, start, at = [], 0, False, 0, 0
    while at < len(program):
        char = program[at]
        if quoted:
            at += char == "\\"  # an escaped character, the ( of an interpolation too, is skipped
            quoted = char != '"'
        elif char == '"':
            quoted = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "|" and depth == 0:
            found.append(program[start:at])
            start = at + 1
        at += 1
    return found + [program[start:]]


def without_selects(step: str) -> str:
    """The step with each select(...) cut out: it picks whole objects, and names no field it shows."""
    while found := SELECT.search(step):
        depth, at = 1, found.end()
        while at < len(step) and depth:
            depth += {"(": 1, ")": -1}.get(step[at], 0)
            at += 1
        step = step[:found.start()] + step[at:]
    return step


def narrowed(program: str) -> set[str]:
    """The fields a jq program's output is narrowed to: those its last step names, but in a
    select(...); none when that step deletes a field (del(...) prints the rest of each object)."""
    last = steps(program)[-1]
    return set() if "del(" in last else fields([without_selects(last)])


def asks_patch(words: list[str], following: list[str]) -> bool:
    """True when gh api asks for a patch: an Accept header for a diff or a patch, a
    filter that names the field patch, or a files list, compare or commit whose JSON
    (every patch in it) is not narrowed to named fields, by its filter or by the jq
    it pipes into (following: that command's words). A filter whose last step only
    picks or trims whole objects (select, del) narrows nothing."""
    filters, headers = options(words)
    if any(DIFF_TYPE.search(header) for header in headers) or "patch" in fields(filters):
        return True
    if not any(FILES.search(word) for word in words):
        return False
    if filters:
        return not set().union(*map(narrowed, filters))
    if following[:1] != ["jq"]:
        return True
    programs = [word for word in following[1:] if not word.startswith("-")]
    return not set().union(*map(narrowed, programs)) or "patch" in fields(programs)


def raw_source(words: list[str]) -> bool:
    """True when gh api asks for a source file's raw text: contents/<a source path> with
    an Accept header for vnd.github.raw."""
    paths = [found[1] for found in map(CONTENTS.search, words) if found]
    return (shellparse.runs(words, ["gh", "api"]) and any(RAW_TYPE.search(header) for header in options(words)[1])
            and any(map(is_source, paths)))


def sed_shown(words: list[str], total: int) -> int:
    """The lines sed prints of a file of `total` lines: none with -i; all without -n; with
    -n the sum of its 12p, 1,40p, 30,$p addresses, and all for any other script."""
    if any(word.startswith(("-i", "--in-place")) for word in words[1:]):
        return 0
    quiet, scripts, plain_words, rest = False, [], [], iter(words[1:])
    for word in rest:
        if word.startswith("-") and not word.startswith("--"):
            quiet = quiet or "n" in word[1:]
            if word.endswith("e"):
                scripts.append(next(rest, ""))
        elif not word.startswith("-"):
            plain_words.append(word)
    if not quiet:
        return total
    shown_lines = 0
    for part in re.split(r"[;\n]", ";".join(scripts or plain_words[:1])):
        address = RANGE.fullmatch(part.strip())
        if address is None:
            return total
        start = total if address[1] == "$" else int(address[1])
        end = start if address[2] is None else total if address[2] == "$" else int(address[2])
        shown_lines += max(0, min(end, total) - start + 1)
    return shown_lines


def count_of(words: list[str]) -> str | None:
    """head's or tail's count: the value of -n K, -nK, --lines K, --lines=K or -K; None for none."""
    rest = iter(words[1:])
    for word in rest:
        if word in ("-n", "--lines"):
            return next(rest, None)
        if word.startswith("--lines="):
            return word.partition("=")[2]
        if word.startswith("-n"):
            return word[2:]
        if re.fullmatch(r"-\d+", word):
            return word[1:]
    return None


def end_shown(words: list[str], total: int) -> int:
    """The lines head or tail shows of a file of `total` lines (10 by default): head -n -K
    all but K, tail -n +K from line K; a count it cannot read, or -c / --bytes (bytes, not
    lines: tail -c +1 is the whole file), all."""
    if any(word.startswith(("-c", "--bytes")) for word in words[1:]):
        return total
    count = count_of(words) or "10"
    try:
        if words[0] == "head" and count.startswith("-"):
            return max(0, total - int(count[1:]))
        if words[0] == "tail" and count.startswith("+"):
            return max(0, total - int(count[1:]) + 1)
        return min(int(count.lstrip("-")), total)
    except ValueError:
        return total


def shown(words: list[str], total: int) -> int:
    """The lines a READERS command shows of a file of `total` lines."""
    if words[0] == "sed":
        return sed_shown(words, total)
    if words[0] in ("head", "tail"):
        return end_shown(words, total)
    return total


def context(words: list[str]) -> int:
    """The most lines grep's context options add: -A, -B, -C (joined, in a cluster),
    --context, --after-context and --before-context (with = or the next word), and -NUM."""
    most, rest = 0, iter(words[1:])
    for word in rest:
        found = CONTEXT.fullmatch(word)
        if word in LONG_CONTEXT:
            value = next(rest, "0")
        elif re.fullmatch(r"-\d+", word):
            value = word[1:]
        elif found:
            value = found[2] or found[1] or next(rest, "0")
        else:
            continue
        most = max(most, int(value) if value.isdigit() else 0)
    return most


def grep_files(words: list[str]) -> list[str]:
    """grep's file words: not its options, a context option's value, or its pattern (the
    first other word, unless -e gave one)."""
    found, pattern, rest = [], False, iter(words[1:])
    for word in rest:
        if word == "-e" or word in LONG_CONTEXT or (CONTEXT.fullmatch(word) and not word.startswith("--")
                                                     and not word[-1].isdigit()):
            pattern = pattern or word == "-e"
            next(rest, None)
        elif not word.startswith("-"):
            found.append(word)
    return found if pattern else found[1:]


def source_why(words: list[str], inputs: list[str], cwd: str, settings: dict) -> tuple[str, str] | None:
    """`source` when the command shows over max_source lines of a source file, or grep
    shows over MAX_CONTEXT lines of context in one; else None."""
    why = ("source", SOURCE_WHY.format(max_source=settings["max_source"], context=MAX_CONTEXT))
    if words[0] == "grep" and any(map(is_source, grep_files(words) + inputs)) and context(words) > MAX_CONTEXT:
        return why
    if words[0] not in READERS:
        return None
    for word in (word for word in words[1:] + inputs if is_source(word)):
        total = line_count(path_of(word, cwd))
        if total is not None and shown(words, total) > settings["max_source"]:
            return why
    return None


def program_of(words: list[str]) -> list[str]:
    """The words from the program run on, past the shell words before it (if, then, !, time)
    and the wrappers (VAR=x, timeout, sudo ...), its full path cut to its name."""
    run = shellparse.unwrapped(shellparse.after_keywords(words))
    return [os.path.basename(run[0]), *run[1:]] if run else []


def command_why(words, inputs, piped, following, cwd, written, settings) -> tuple[str, str] | None:
    """The refusal of one simple command, or None. written: {path: the refusal of the
    command that put its output there, earlier in the same call}."""
    if shellparse.runs(words, ["gh", "pr", "diff"]) and "--name-only" not in words:
        return "diff", DIFF_WHY
    if shellparse.runs(words, ["gh", "api"]) and asks_patch(words, following):
        return "patch", PATCH_WHY
    if raw_source(words) and not (following and shown(following, UNKNOWN) <= settings["max_source"]):
        return "raw", RAW_WHY.format(max_source=settings["max_source"])
    run = program_of(words)
    if not piped and run and (found := source_why(run, inputs, cwd, settings)):
        return found
    if run[:1] == ["cat"] and not piped:
        for path in [path_of(word, cwd) for word in run[1:] + inputs]:  # a flag counts no lines
            if path in written:
                return written[path]
            if long_file(path, settings["max_lines"]):
                return "long", LONG_WHY.format(path=path, max_lines=settings["max_lines"])
    return None


def bash_why(command: str, cwd: str, settings: dict) -> tuple[str, str] | None:
    """Each simple command on its own. One whose output goes to a file passes, but a
    `cat` of that file later in the same call gets its refusal."""
    try:
        found = shellparse.split(shellparse.plain(command))
    except ValueError:  # a bad quote: bash refuses it too
        return None
    written = {}
    for at, (words, inputs, outputs, piped, _) in enumerate(found):
        reason = command_why(words, inputs, piped, found[at + 1][0] if piped else [], cwd, written, settings)
        if reason is not None and not outputs:
            return reason
        if reason is not None:
            written.update((path_of(output, cwd), reason) for output in outputs)
    return None


def output_flag(words: list[str]) -> bool:
    """True when a word is -o, -o<x>, --output or --output=<x>."""
    return any(word.startswith(("-o", "--output=")) or word == "--output" for word in words)


def git_output(words: list[str]) -> bool:
    """True when words run git show or git cat-file, past git's own options (shellparse's one
    table, push_guard's too), with an output flag before any --; a word after a -- is a path."""
    if not words or os.path.basename(words[0]) != "git":
        return False
    verb = shellparse.git_verb(words[1:])
    args = verb[1:]
    return verb[:1] in (["show"], ["cat-file"]) and output_flag(args[:args.index("--")] if "--" in args else args)


def output_why(command: str) -> tuple[str, str] | None:
    """`output` when a simple command runs gh api with -o, -o<x>, --output or --output=<x>,
    `git-output` when it runs git show or git cat-file with one; else None. gh run download -o
    and curl -o pass."""
    try:
        found = shellparse.split(shellparse.plain(command))
    except ValueError:
        return None
    for words, *_ in found:
        words = program_of(words)
        if words[1:2] == ["api"] and words[0] == "gh" and output_flag(words[2:]):
            return "output", OUTPUT_WHY
        if git_output(words):
            return "git-output", GIT_OUTPUT_WHY
    return None


def interpreter(word: str) -> str | None:
    """The INLINE key of the program word (python3.12 is python); None for no interpreter."""
    name = os.path.basename(word)
    return "python" if PYTHON.fullmatch(name) else name if name in INLINE else None


def inline_script(words: list[str]) -> str:
    """The script an interpreter's -c / -e gives: the next word, also after a group of flags
    that ends in it (perl -ne, bash -ec, python3 -uc); joined to it (-cprint(1)); or after
    --eval=. Read among its options only: after its first other word (the script file) they
    are the script's."""
    flags, rest = INLINE[interpreter(words[0])], iter(words[1:])
    letters = {flag[1] for flag in flags if len(flag) == 2}  # c, or e
    for word in rest:
        name, joined, value = word.partition("=")
        if word in flags:
            return next(rest, "")
        if joined and name in flags:
            return value
        if any(map(word.startswith, flags)):
            return word[2:]
        if not word.startswith("-"):
            break
        if not word.startswith("--") and word[-1] in letters:
            return next(rest, "")
        if word in PYTHON_VALUE:
            next(rest, "")
    return ""


def awk_program(words: list[str]) -> str:
    """awk's program: its first word that is no option nor an option's value; none with -f."""
    rest = iter(words[1:])
    for word in rest:
        if word.startswith("-f"):
            return ""
        if word in AWK_VALUE:
            next(rest, None)
        elif not word.startswith("-"):
            return word
    return ""


def program_size(words: list[str], heredoc: bool, size: int) -> int:
    """The characters of the simple command's program: a -c / -e script or an awk program
    its own text; a shell loop or a heredoc fed to an interpreter the call's `size`; 0 for
    none. Wrappers in front (env, timeout ...) are skipped."""
    if words[0] in LOOPS:
        return size
    program = program_of(words)
    if not program:
        return 0
    if interpreter(program[0]):
        return size if heredoc else len(inline_script(program))
    return len(awk_program(program)) if os.path.basename(program[0]) == "awk" else 0


def program_why(command: str, settings: dict) -> tuple[str, str] | None:
    """`program` when the programs of the Bash call hold over max_program characters in all
    (a loop or a heredoc program: the whole call), their output sent to a file or not: the
    code shows in the chat either way; else None."""
    try:
        found = shellparse.split(shellparse.plain(command))
    except ValueError:
        return None
    total = sum(program_size(words, heredoc, len(command)) for words, *_, heredoc in found)
    if min(total, len(command)) > settings["max_program"]:
        return "program", PROGRAM_WHY.format(max_program=settings["max_program"])
    return None


def writes_file(words: list[str], outputs: list[str]) -> bool:
    """True when a command fed by a heredoc writes it to a file: cat with its output sent
    to one, or tee naming one (not a terminal)."""
    name = os.path.basename(words[0])
    if name == "tee":
        return any(not word.startswith("-") and word not in shellparse.TERMINALS for word in words[1:])
    return name == "cat" and bool(outputs)


def text_why(command: str, settings: dict, folders: dict) -> tuple[str, str] | None:
    """`write` when the Bash call writes a heredoc body of over max_text lines to a file
    through cat or tee, the one it feeds or one down its pipe (cat <<EOF | tee x.md)."""
    bodies = []
    try:
        shellparse.plain(command, bodies)
        for line, size in bodies:
            fed = False  # a heredoc flows into this command, itself or up its pipe
            for words, _, outputs, piped, heredoc in shellparse.split(line):
                fed = fed or heredoc
                if size > settings["max_text"] and fed and writes_file(words, outputs):
                    return "write", write_why(settings, folders)
                fed = fed and piped
    except ValueError:
        return None
    return None


# ---- the Read, Write and Edit rules


def read_why(tool_input: dict, settings: dict) -> tuple[str, str] | None:
    path = tool_input.get("file_path")
    if not isinstance(path, str) or not path:
        return None
    suffix = os.path.splitext(path)[1].lower()
    if suffix in IMAGES:
        return "image", IMAGE_WHY
    if suffix in SOURCE and (total := line_count(path)) is not None:
        offset = tool_input.get("offset")  # the line it starts at: the lines before it are not shown
        left = total - offset + 1 if isinstance(offset, int) and not isinstance(offset, bool) and offset > 1 else total
        if min(tool_input.get("limit") or left, left) > settings["max_source"]:
            return "source", SOURCE_WHY.format(max_source=settings["max_source"], context=MAX_CONTEXT)
    if tool_input.get("limit") is None and suffix not in PAGED and long_file(path, settings["max_lines"]):
        return "long", LONG_WHY.format(path=path, max_lines=settings["max_lines"])
    return None


def write_why(settings: dict, folders: dict) -> str:
    """WRITE_WHY, naming what passes with these settings and exempt folders."""
    passes = [f"a heredoc of up to {settings['max_text']} lines into a file"]
    if folders["scratchpads"]:
        passes.append(f"a Write of up to {settings['max_scratch']} lines, or an Edit of up to {settings['max_edit']} "
                      "(old and new), in your scratchpad")
    if folders["memories"]:
        passes.append(f"a new memory file of up to {settings['max_memory']} lines, or an Edit of up to "
                      f"{settings['max_edit']}, in a memory folder")
    return WRITE_WHY.format(passes="; ".join(passes))


def line_total(text: str) -> int:
    """The lines of a text: a last line with no newline counts too; an empty text has none."""
    return text.count("\n") + (text != "" and not text.endswith("\n"))


def fits(texts: list[str], lines: int) -> bool:
    """True when the texts together hold at most `lines` lines and MAX_BYTES bytes."""
    size = sum(len(text.encode("utf-8", "surrogatepass")) for text in texts)  # JSON lets a lone surrogate through
    return sum(map(line_total, texts)) <= lines and size <= MAX_BYTES


def parts_under(path: str, root: str) -> list[str] | None:
    """The path's parts below root, links and .. resolved on both; None outside root."""
    rel = os.path.relpath(os.path.realpath(path), os.path.realpath(root))
    return None if rel == os.pardir or rel.startswith(os.pardir + os.sep) else rel.split(os.sep)


def short_name(session: str) -> str:
    """The number Claude Code (2.1.335 on) names a session's short folder by: the first 8 bytes of
    the sha256 of its id, big-endian, mod 10**12, with zeros in front up to 12 digits."""
    digest = hashlib.sha256(session.encode("utf-8", "surrogatepass")).digest()  # JSON lets a lone surrogate through
    return f"{int.from_bytes(digest[:8], 'big') % 10 ** 12:012d}"


def place(path: str, session: str, folders: dict) -> str | None:
    """"scratchpad" for a file in the session's own <project>/<session>/scratchpad/ or
    s/<short_name()>/scratchpad/ under one of the exempt scratchpads (in a sub-folder too),
    "memory" for one in a <project>/memory/ folder under one of the exempt memories; else
    None. A call with no session id has no scratchpad."""
    for root in folders["scratchpads"] if session else ():
        parts = parts_under(path, root)
        if parts is not None and len(parts) >= 4 and parts[2] == "scratchpad" and (
                parts[1] == session or parts[:2] == [SHORT, short_name(session)]):
            return "scratchpad"
    for root in folders["memories"]:
        parts = parts_under(path, root)
        if parts is not None and len(parts) == 3 and parts[1] == "memory":
            return "memory"
    return None


def small_write(tool: str, tool_input: dict, session: str, settings: dict, folders: dict) -> bool:
    """True for a write that may pass: in the session's exempt scratchpad a Write of up to
    max_scratch lines; in an exempt memory folder a Write of a new file of up to max_memory
    lines; in either an Edit of up to max_edit lines of old and new text. Each at most MAX_BYTES."""
    path = tool_input.get("file_path")
    where = place(path, session, folders) if isinstance(path, str) and path else None
    if where is None:
        return False
    if tool == "Edit":
        return fits([tool_input["old_string"], tool_input["new_string"]], settings["max_edit"])
    if tool == "Write" and where == "scratchpad":
        return fits([tool_input["content"]], settings["max_scratch"])
    if tool == "Write":
        return not os.path.exists(path) and fits([tool_input["content"]], settings["max_memory"])
    return False


# ---- the hook


def refusal(hook: dict, settings: dict | None = None, scratchpads=(), memories=()) -> tuple[str, str] | None:
    """(rule, why) the call is refused under; None when it passes. settings: LIMITS by default.

    scratchpads and memories are the folders the caller exempts from the `write` rule, in
    code: roots that each hold <project>/<session id>/scratchpad/ or s/<short_name()>/scratchpad/
    (claude_tmp.own_roots() gives Claude Code's own), and roots that each hold <project>/memory/.
    None by default, and never from the config: a file write must not loosen the guard."""
    settings = LIMITS if settings is None else settings
    folders = {"scratchpads": tuple(scratchpads), "memories": tuple(memories)}
    tool, tool_input = hook.get("tool_name"), hook.get("tool_input")
    if not isinstance(tool_input, dict):
        return None
    command = tool_input.get("command")
    if tool == "Bash" and not isinstance(command, str):
        return None
    if tool == "Bash" and (found := output_why(command)):  # a subagent's too: it only fails or floods
        return found
    if "agent_id" in hook:  # a subagent: a refusal hands the work to one
        return None
    if tool == "Bash":
        cwd = hook.get("cwd")
        cwd = cwd if isinstance(cwd, str) and cwd else os.getcwd()
        return (bash_why(command, cwd, settings) or program_why(command, settings)
                or text_why(command, settings, folders))
    if tool == "Read":
        return read_why(tool_input, settings)
    if tool in EDITS:
        if small_write(tool, tool_input, str(hook.get("session_id") or ""), settings, folders):
            return None
        return "write", write_why(settings, folders)
    return None


def log_refusal(path: str, rule: str, tool, now) -> None:
    """One row, {ts, guard, rule, tool}, appended to the rule log at path."""
    row = {"ts": now().isoformat(timespec="seconds"), "guard": "context_guard", "rule": rule, "tool": tool}
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def utc_now():
    from datetime import datetime, timezone  # only for a row of the rule log
    return datetime.now(timezone.utc)


def main(stdin=None, stdout=None, stderr=None, now=None) -> int:
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        hook = json.loads(stdin.read())
        if not isinstance(hook, dict) or not isinstance(hook.get("tool_input"), dict):
            return 0
    except Exception:  # noqa: BLE001 -- no tool call to read: nothing to guard
        return 0
    if shellparse is None:
        stderr.write(f"context guard: allowed, no shellparse.py beside {HERE} to read the call with\n")
        return 0
    try:
        found = refusal(hook, load_config(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()))
    except Exception as error:  # noqa: BLE001 -- fail open, always, and say why
        stderr.write(f"context guard: allowed, an error of its own: {type(error).__name__}: {error}\n")
        return 0
    if found is None:
        return 0
    stdout.write(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": f"context guard: {found[1]}",
    }}) + "\n")
    log = os.environ.get(RULELOG)
    if log:
        try:
            log_refusal(log, found[0], hook.get("tool_name"), now or utc_now)
        except Exception as error:  # noqa: BLE001 -- the answer is written; a log row never changes it
            stderr.write(f"context guard: the refusal was not logged to {log}: {type(error).__name__}: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
