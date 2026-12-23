"""Where Claude Code keeps a session's temp folders.

Not a hook: a hook of your own that calls context_guard's refusal() uses it
to name the session's scratchpad roots, the folders that call exempts from
the write rule: `refusal(hook, settings, scratchpads=own_roots())`. Stdlib
only. Copy it beside the hook that imports it (README.md).

Claude Code makes `claude-<uid>` in `$CLAUDE_CODE_TMPDIR`, else `$TMPDIR`,
else `/tmp` (own_root()), with each session's `<project folder>/<session
id>/` (its scratchpad, its tasks) under it. From 2.1.335 on the scratchpad may
be in `s/<n>/` there instead, n made from the session id
(context_guard.short_name()). A value that is empty or not an
absolute path is passed over: a relative one would name a folder under
whatever the cwd is. Python's `tempfile.gettempdir()` is not used: it does
not read `CLAUDE_CODE_TMPDIR`.
"""

from __future__ import annotations

import os

__version__ = "0.4.1"

TMP = "/tmp"
NAMES = ("CLAUDE_CODE_TMPDIR", "TMPDIR")  # the first one set to an absolute path wins


def root(base: str, uid: int | None = None) -> str:
    """<base>/claude-<uid>: Claude Code's temp folder of that user (default: this one) under base."""
    return os.path.join(os.path.normpath(base), f"claude-{os.getuid() if uid is None else uid}")


def own_root(environ=None, uid: int | None = None) -> str:
    """The root a session with this environment (default: this process's) makes its folders in."""
    environ = os.environ if environ is None else environ
    return root(next((environ[name] for name in NAMES if os.path.isabs(environ.get(name, ""))), TMP), uid)


def unique(paths) -> tuple[str, ...]:
    """The paths in their order, each folder once under its first name: a link, or
    a second spelling of one folder, names it only once."""
    seen: dict[str, str] = {}
    for path in paths:
        seen.setdefault(os.path.realpath(path), path)
    return tuple(seen.values())


def own_roots(environ=None) -> tuple[str, ...]:
    """own_root() and /tmp's, each once: where a session's own hook finds its
    scratchpad. /tmp's stays: a Claude Code that ignores the variables keeps
    its folder there."""
    return unique((own_root(environ), root(TMP)))
