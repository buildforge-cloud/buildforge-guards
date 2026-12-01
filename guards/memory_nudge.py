#!/usr/bin/env python3
"""Ask once, before an agent saves a memory: could a gate in code do its job instead?

A Claude Code `PreToolUse` hook on Write, Edit and Bash. Stdlib only, with
the shell reader `shellparse.py` beside it: copy both files, wire this one,
done (README.md).

## Why

A memory works only when it is recalled; a gate in code (a test, a hook, a
check in a script that already runs) works every time. Much of what an agent
writes down as a lesson ("check X before Y") is a rule a gate could hold
instead. This asks the question in code, where it cannot be skipped: the first
write of each memory file in a session is denied once, with the question, and
the next write of that file goes through.

## What it denies

Once per memory file and session:

- the first Write or Edit of a memory file, `~/.claude/projects/<one
  folder>/memory/<name>.md`, but not the index `MEMORY.md`;
- the first Bash call that writes one, as shellparse.py reads it: a
  redirect of a command's output (`>`, `>>`, `>|`, `&>`), or `tee` with any
  flags, behind `sudo` and the other wrappers too. A path that starts with
  `~`, `$HOME` or `${HOME}` is read as your home, and `//`, `/./` and `..` are
  folded, so a Bash write and a Write of one file count once.

It lets the write through:

- the second and later writes of that file in the session;
- at once, when the new text holds a line that starts with the marker,
  `Deterministic:` by default (a bold, list or quote mark before it is fine):
  a Write's content, the Bash command, or for an Edit the file as the edit
  leaves it.

## The config

The `memory_nudge` section of `.claude/guards.json` can set `marker`, the
marker line's wording. ⚠️ **A marker it cannot use keeps the default**: one
that is not a string, or holds no letter or digit (it would match most lines),
so no config makes the marker line optional. A marker most memories already
hold (`name:`, from their frontmatter) lets them pass at once; that loosens
nothing an agent could not do anyway, by writing the marker line.

## The state

`{"<session id> <path>": true}`, one JSON file per user in the temp folder,
`memory-nudge-<uid>.json`, replaced whole through a new, randomly named part
file. ⚠️ **A denial is written to the state first**: one that cannot be
remembered is no denial, since it would deny that file forever. A broken
state file starts over.

## What it will never do

⚠️ **It never blocks a write because of its own trouble.** Broken input, a
state file it cannot write, a missing shellparse.py beside it, or any error
of its own lets the write through, with one line on stderr. It is a nudge:
the second try always passes.

## The rule log

With `BF_GUARDS_RULELOG` set to a file path, each denial appends one JSON row
to it: `{ts, guard, rule, tool}`, after the answer is written and flushed,
so a log that blocks cannot hold the answer back. A row that
cannot be written is one line on stderr and never changes the answer. Unset
or empty, nothing is written.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path

__version__ = "0.5.0"

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)  # its reader beside this file, under `python3 -I` too
try:
    import shellparse
except ImportError:  # copied without its reader: main() allows each call and says why
    shellparse = None

# Where a project sets the marker, relative to its root, and its section there.
CONFIG = Path(".claude") / "guards.json"
SECTION = "memory_nudge"
MARKER = "Deterministic:"  # the marker line's wording, unless the config sets another
RULELOG = "BF_GUARDS_RULELOG"  # a file each denial appends a row to; unset: none
STATE = Path(tempfile.gettempdir()) / f"memory-nudge-{os.getuid()}.json"
INDEX = "MEMORY.md"
LEAD = r"^[\s*_>-]*"  # what may stand before the marker on its line: space, a bold, list or quote mark
WORD = re.compile(r"[^\W_]")  # a letter or digit: a marker of marks alone would match most lines
HOME_WORD = re.compile(r"^(?:~|\$HOME|\$\{HOME\})(?=/)")  # at a path's start: your home

WHY = ("memory nudge: before you save this memory, ask: can a gate in code prevent the mistake instead, such as "
       "a test, a hook, a check in a script that already runs, or a tool? If yes: build it or file an issue for it, "
       "then write the memory as a pointer to it, or skip the memory. If no: write it again and it passes. Either "
       "way, add one line to the memory: '{marker} <the gate>' or '{marker} no (<why>)'. A person turns this nudge "
       "off by removing its hook entry (see /hooks).")


def load_config(project: str) -> str:
    """The marker the `memory_nudge` section of `<project>/.claude/guards.json` sets, else MARKER.

    ⚠️ **A config this cannot use is ignored, never fatal**: no file, not JSON, not an object,
    a section that is not one, or a marker that is not a string or holds no letter or digit
    all keep MARKER. Bytes, so JSON's UTF-16 and UTF-32 are read too."""
    try:
        data = json.loads((Path(project) / CONFIG).read_bytes())
        section = data.get(SECTION) if isinstance(data, dict) else None
        marker = section.get("marker") if isinstance(section, dict) else None
    except Exception:  # noqa: BLE001 -- a config it cannot read is no config
        return MARKER
    if isinstance(marker, str) and WORD.search(marker):
        return marker
    return MARKER


def normal(path: str, home: Path) -> str:
    """One spelling of a path: ~, $HOME or ${HOME} at its start is your home, and //, /./
    and .. are folded, so each way to write one file names it the same."""
    return os.path.normpath(HOME_WORD.sub(lambda _: str(home), path))


def is_memory(path: str, home: Path) -> bool:
    """True for ~/.claude/projects/<one folder>/memory/<name>.md, not the index. path is normal()."""
    path = Path(path)
    return (path.suffix == ".md" and path.name != INDEX and path.parent.name == "memory"
            and path.parent.parent.parent == home / ".claude" / "projects")


def targets(hook: dict, home: Path) -> tuple[list[str], str]:
    """(the memory files this call writes, the new text it writes)."""
    tool, given = hook["tool_name"], hook["tool_input"]
    if tool in ("Write", "Edit"):
        path = os.path.normpath(given["file_path"])  # absolute: the harness sends no ~
        if not is_memory(path, home):  # only a memory file is read
            return [], ""
        return [path], given["content"] if tool == "Write" else after_edit(path, given)
    if tool == "Bash":
        command = given["command"]
        paths = [normal(path, home) for path in written(command)]
        return [path for path in paths if is_memory(path, home)], command
    return [], ""


def written(command: str) -> list[str]:
    """The files a Bash call writes, as shellparse reads it: where each command's output goes
    (>, >>, >|, &>), and the files tee writes, behind sudo and the other wrappers too."""
    try:
        commands = shellparse.split(shellparse.plain(command))
    except ValueError:  # a bad quote: bash refuses the call, so nothing is written
        return []
    files = []
    for words, _, outputs, _, _ in commands:
        files += outputs
        run = shellparse.unwrapped(shellparse.after_keywords(words))
        if run and os.path.basename(run[0]) == "tee":
            files += run[1:]  # its flags too: none is a memory file
    return files


def after_edit(path: str, given: dict) -> str:
    """The text an Edit leaves: its new string, and the file on disk with the edit made, so an
    Edit that drops the marker line is read without it."""
    old, new = given["old_string"], given["new_string"]
    return new + "\n" + on_disk(path).replace(old, new, -1 if given.get("replace_all") else 1)


def on_disk(path) -> str:
    """The file's text now ("" when it cannot be read): an Edit keeps its marker line.

    ⚠️ A regular file only: opening a named pipe waits for a writer. Bytes that are not
    UTF-8 are replaced, so a marker in a Latin-1 file is still found."""
    try:
        path = Path(path)
        return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""
    except (OSError, ValueError):
        return ""


def load(state: Path) -> dict:
    """The state; {} when it is missing or broken, so it starts over."""
    try:
        seen = json.loads(state.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return seen if isinstance(seen, dict) else {}


def save(state: Path, seen: dict) -> None:
    """Replace the state whole, through a new part file: a partial write leaves the old file,
    and a failed one leaves no part file."""
    handle, part = tempfile.mkstemp(dir=state.parent, prefix=f"{state.name}.", suffix=".part")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            out.write(json.dumps(seen))
        os.replace(part, state)
    except BaseException:
        os.unlink(part)
        raise


def log_refusal(path: str, tool, now) -> None:
    """One row, {ts, guard, rule, tool}, appended to the rule log at path."""
    row = {"ts": now().isoformat(timespec="seconds"), "guard": "memory_nudge", "rule": "memory", "tool": tool}
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def utc_now():
    from datetime import datetime, timezone  # only for a row of the rule log
    return datetime.now(timezone.utc)


def main(stdin=None, stdout=None, stderr=None, home=None, state=None, now=None) -> int:
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    try:
        hook = json.loads(stdin.read())
        if shellparse is None:
            stderr.write(f"memory nudge: allowed, no shellparse.py beside {HERE} to read the call with\n")
            return 0
        paths, text = targets(hook, Path.home() if home is None else home)
        if not paths:
            return 0
        marker = load_config(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        if re.search(LEAD + re.escape(marker), text, re.M):
            return 0
        session = hook["session_id"]
        state = STATE if state is None else state
        seen = load(state)
        new = [key for key in (f"{session} {path}" for path in paths) if key not in seen]
        if not new:
            return 0
        seen.update(dict.fromkeys(new, True))
        save(state, seen)  # first: a denial that cannot be remembered is no denial
    except Exception as error:  # noqa: BLE001 -- fail open, always, and say why
        stderr.write(f"memory nudge: allowed, an error of its own: {type(error).__name__}: {error}\n")
        return 0
    stdout.write(json.dumps({"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": WHY.format(marker=marker),
    }}) + "\n")
    stdout.flush()  # before the log: a log that blocks must not hold the answer back
    log = os.environ.get(RULELOG)
    if log:
        try:
            log_refusal(log, hook.get("tool_name"), now or utc_now)
        except Exception as error:  # noqa: BLE001 -- the answer is written; a log row never changes it
            stderr.write(f"memory nudge: the refusal was not logged to {log}: {type(error).__name__}: {error}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
