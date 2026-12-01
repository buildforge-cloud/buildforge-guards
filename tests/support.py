"""What the guards' tests share: a guard run as the harness runs it, and its answer.

Not a test module (unittest's discover reads only test*.py), and stdlib only,
like the tests that import it.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

# Every subprocess here ends inside this many seconds, or the test fails.
LIMIT = 30

# The caller's own values of these are never passed on, so a config or a log
# set in the session running the tests cannot change their answers.
UNSET = ("CLAUDE_PROJECT_DIR", "BF_GUARDS_RULELOG")


def run_guard(payload, *, guard: Path, cwd: Path, project: Path | None, flags: tuple[str, ...] = (),
              env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """The guard as the harness runs it: a JSON payload on stdin.

    `project` is what `$CLAUDE_PROJECT_DIR` names; None leaves it unset. `env`
    adds variables of the test's own."""
    environ = {key: value for key, value in os.environ.items() if key not in UNSET}
    if project is not None:
        environ["CLAUDE_PROJECT_DIR"] = str(project)
    environ.update(env or {})
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run(
        [sys.executable, *flags, str(guard)],
        input=text, capture_output=True, text=True, cwd=cwd, env=environ,
        timeout=LIMIT, check=False,
    )


def answer_of(done: subprocess.CompletedProcess) -> dict | None:
    """The hook's decision, or None when it printed nothing (allowed)."""
    if done.returncode != 0:
        raise AssertionError(f"the guard exited {done.returncode}: {done.stderr}")
    if not done.stdout.strip():
        return None
    return json.loads(done.stdout)["hookSpecificOutput"]
