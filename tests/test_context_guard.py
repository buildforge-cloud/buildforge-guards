"""guards/context_guard.py: it refuses the calls that fill a session's context
(a whole diff, a long file, an image, a long program typed into the chat,
file text written in the chat), it allows the near misses, and it never
blocks work because it could not read its own input, its config or its readers.

    python3 -m unittest discover -s tests

⚠️ **Both directions, because either alone is a guard that does not guard.**
A guard that misses `gh pr diff 5 | head -400` refuses nothing that matters.
A guard that also refuses `gh pr diff 5 --name-only` or a 40-line read gets
switched off, and then it refuses nothing either.

Temp folders and fake environments; nothing real is read or written. Stdlib
only, like the guard: a stranger runs these with nothing installed.
"""

from __future__ import annotations

import ast
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "guards" / "context_guard.py"
PAGE = ROOT / "docs" / "context_guard.md"

sys.path.insert(0, str(GUARD.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))  # support.py
import claude_tmp  # noqa: E402
import context_guard as g  # noqa: E402
from support import LIMIT, answer_of, run_guard  # noqa: E402

NOW = datetime(2026, 1, 2, 12, 0, 0, 123456, tzinfo=timezone.utc)
SUBAGENT = {"agent_id": "a1", "agent_type": "general-purpose"}  # what a subagent's call carries


def lines_of(count: int) -> str:
    return "".join(f"line {i}\n" for i in range(count))


def heredoc(head: str, count: int) -> str:
    return f"{head} <<'EOF'\n{lines_of(count)}EOF"


def inline(size: int) -> str:
    """A python script of exactly `size` characters."""
    return "print('" + "a" * (size - 9) + "')"


def awk_program(size: int) -> str:
    """An awk program of exactly `size` characters."""
    return "{print " + "x" * (size - 8) + "}"


def sized(head: str, tail: str, size: int) -> str:
    """head, x's, tail: a command of exactly `size` characters."""
    return head + "x" * (size - len(head) - len(tail)) + tail


class InAFolder(unittest.TestCase):
    """A temp folder the session works in (its cwd), with a space in its name,
    and the guard's default settings: no folder is exempt from the write rule."""

    FILES: dict[str, int] = {}  # name: lines, made in the folder

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.tmp = Path(scratch.name) / "a folder"
        self.tmp.mkdir()
        self.settings = dict(g.LIMITS)
        self.folders = {}  # the folders the caller of refusal() exempts from the write rule: none
        for name, count in self.FILES.items():
            self.file(name, count)

    def file(self, name: str, count: int) -> str:
        path = self.tmp / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(lines_of(count), encoding="utf-8")
        return str(path)

    def hook(self, tool: str, tool_input: dict, **extra) -> dict:
        return {"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": str(self.tmp), "tool_name": tool,
                "tool_input": tool_input, **extra}

    def found(self, tool: str, tool_input: dict, **extra):
        return g.refusal(self.hook(tool, tool_input, **extra), self.settings, **self.folders)

    def assertRefused(self, tool: str, tool_input: dict, rule: str | None = None, **extra) -> str:
        found = self.found(tool, tool_input, **extra)
        self.assertIsNotNone(found, f"{tool} {tool_input} passed")
        if rule is not None:
            self.assertEqual(found[0], rule, f"{tool} {tool_input}")
        return found[1]

    def assertPasses(self, tool: str, tool_input: dict, **extra) -> None:
        found = self.found(tool, tool_input, **extra)
        self.assertIsNone(found, f"{tool} {tool_input} was refused: {found}")

    def run_main(self, payload, env: dict | None = None) -> tuple[str, str]:
        """main() on one payload, its project the folder and no rule log unless env names one: (stdout, stderr)."""
        stdin = io.StringIO(payload if isinstance(payload, str) else json.dumps(payload))
        stdout, stderr = io.StringIO(), io.StringIO()
        environ = {key: value for key, value in os.environ.items() if key != "BF_GUARDS_RULELOG"}
        environ["CLAUDE_PROJECT_DIR"] = str(self.tmp)
        environ.update(env or {})
        with mock.patch.dict(os.environ, environ, clear=True):
            self.assertEqual(g.main(stdin, stdout, stderr, now=lambda: NOW), 0)
        return stdout.getvalue(), stderr.getvalue()

    def check_table(self, table: list[tuple[str, str | None]]) -> None:
        """Each Bash call in the table is refused under its rule, or passes (None)."""
        wrong = []
        for command, rule in table:
            found = self.found("Bash", {"command": command})
            if (found and found[0]) != rule:
                wrong.append(f"{command[:70]!r}: {found[0] if found else 'passes'}, not {rule or 'passes'}")
        self.assertEqual(wrong, [], "rows the guard answers wrongly")


# (command, rule): a whole PR diff; None for a call that passes.
DIFF = [
    ("gh pr diff 12 --repo o/r", "diff"),
    ("cd /x && gh pr diff 12 | head -400", "diff"),
    ("gh pr diff 12 --repo o/r --name-only", None),
    ("gh pr view 12 --json title,body", None),
    ('grep -n "gh pr diff" src/*.py', None),
    ('git commit -m "skipped gh pr diff"', None),
    ("gh pr diff 1 --name-only; gh pr diff 2", "diff"),
    ("gh pr diff 1 --name-only\ngh pr diff 2", "diff"),
    ("gh pr diff 1; gh pr diff 2 --name-only", "diff"),
    ("gh pr diff 1\ngh pr diff 2 --name-only", "diff"),
    ("gh pr diff 1&&gh pr diff 2 --name-only", "diff"),
    ("gh pr list --search diff", None),
    ("gh pr diff 1 --name-only && gh pr diff 2 --name-only", None),
    ("echo $(gh pr diff 1)", "diff"),
    ("echo x#1; gh pr diff 1", "diff"),
    ("gh pr diff 312 --stat", "diff"),  # gh pr diff has no --stat
    # its output into a file passes; into a terminal, or with only its errors moved, it does not
    ("gh pr diff 1 > /tmp/pr1.diff", None),
    ("gh pr diff 1 >> d.txt", None),
    ("gh pr diff 1 1>d.txt", None),
    ("gh pr diff 1 &> d.txt", None),
    ("gh pr diff 1 > d.txt 2>&1", None),
    ("gh pr diff 1 >| d.txt", None),
    ("gh pr diff 1 &>> d.txt", None),
    (">d.txt gh pr diff 1", None),
    ("gh pr diff 1 2>/dev/null", "diff"),
    ("gh pr diff 1 >&2", "diff"),
    ("gh pr diff 1 > d.txt; gh pr diff 2", "diff"),
    ("cat <(gh pr diff 1)", "diff"),
    ("gh pr diff 312 > /dev/stdout", "diff"),
    ("gh pr diff 312 > /dev/stderr", "diff"),
    ("gh pr diff 312 > /dev/tty", "diff"),
    ("gh pr diff 312 > /dev/fd/1", "diff"),
    ("gh pr diff 312 > /dev/fd/2", "diff"),
    ("gh pr diff 312 > /proc/self/fd/1", "diff"),
    ("gh pr diff 312 > /proc/self/fd/2", "diff"),
    # a file a refused command wrote earlier in the call, read back with cat
    ("gh pr diff 312 > d.txt && cat d.txt", "diff"),
    ("gh pr diff 1 > d.txt; cat ./d.txt", "diff"),
    ("gh pr diff 312 > d.txt && wc -l d.txt", None),
    ("echo x > note.txt && cat note.txt", None),
    # comments, quotes and heredocs: only a command is a command
    ("gh pr diff 312  # not --stat", "diff"),
    ("echo hi # gh pr diff 312", None),
    ("echo 'a # b'; gh pr diff 312", "diff"),
    ("echo 'x' # gh pr diff 312", None),
    ('echo "a \\" # b"; gh pr diff 312', "diff"),
    ("echo 'use <<EOF'\ngh pr diff 312", "diff"),
    ("echo $((1 << 2))\ngh pr diff 312", "diff"),
    ("bash <<'EOF'\ngh pr diff 312\nEOF", "diff"),
    ("/bin/sh <<'EOF'\ngh pr diff 312\nEOF", "diff"),
    ("cat <<'EOF' | sh\ngh pr diff 312\nEOF", "diff"),
    ("cat > run.sh <<'EOF'\ngh pr diff 312\nEOF", None),
    ("cat > brief.md <<'EOF'\nrun gh pr diff 312\nEOF", None),
    ("cat > brief.md <<'EOF'\nit's gh pr diff 312\nEOF\ngh pr diff 3", "diff"),
    ('python3 - <<"PY"\nprint("gh pr diff 1")\nPY', None),
    ("cat > b.md <<-EOF\n\tgh pr diff 1\n\tEOF\ngh pr diff 2", "diff"),
    ('cat <<< "x"\ngh pr diff 1', "diff"),
    ("echo it\\'s > n.md <<EOF\ngh pr diff 312\nEOF", None),
    ("echo $((1 + 1)) > n.md <<EOF\ngh pr diff 312\nEOF", None),
    ("cat > a.md <<EOF\nx\nEOF\necho hi\ngh pr diff 312", "diff"),
    ("bash -c true\ncat > a.md <<EOF\ngh pr diff 312\nEOF", None),
]

# (command, rule): gh api that asks for a patch: an Accept header for a diff or a
# patch, a filter that names the field patch, or a files list, compare or commit
# whose JSON holds every patch and is not narrowed to named fields.
PATCH = [
    ('gh api repos/o/r/pulls/1 -H "Accept: application/vnd.github.diff"', "patch"),
    ('gh api repos/o/r/pulls/1 -H "Accept: application/vnd.github.v3.patch"', "patch"),
    ('gh api repos/o/r/pulls/1 -H "Accept: application/vnd.github+json"', None),
    ("gh api repos/o/r/commits/abc123", "patch"),
    ("gh api repos/o/r/commits/abc123/pulls", None),
    ("gh api 'repos/o/r/commits?per_page=5'", None),
    ('gh api repos/o/r/issues/5/comments -f body="send Accept: application/vnd.github.diff"', None),
    ("grep -q .patch notes.md", None),
    ("gh api repos/o/r/pulls/1/files --jq .", "patch"),
    ("gh api repos/o/r/pulls/1/files --jq '.[]'", "patch"),
    ("gh api repos/o/r/pulls/1/files | cat", "patch"),
    ("gh api repos/o/r/pulls/1/files | jq .", "patch"),
    ("gh api repos/o/r/pulls/1/files | head -50", "patch"),
    ("gh api repos/o/r/pulls/1/files | jq -r '.[] | .patch'", "patch"),
    ("gh api repos/o/r/pulls/1/files | jq -r '.[].filename'", None),
    ("gh api repos/o/r/pulls/1/files | jq -r '.[].filename' | grep patch", None),
    ("gh api repos/o/r/compare/a...b --jq '.files[].filename'", None),
    ("gh api repos/o/r/commits/abc --jq '.files[].filename'", None),
    ("""gh api repos/o/r/pulls/1/files --jq '.[] | select(.filename | test("patch")) | .filename'""", None),
    ("gh api repos/o/r/compare/a...b --jq '.files[].patch'", "patch"),
    ('gh api repos/o/r/pulls/3/files --jq ".[] | .patch"', "patch"),
    ('gh api repos/o/r/pulls/3 -H "Accept: application/vnd.github.patch"', "patch"),
    ("gh api repos/o/r/pulls/3/files --jq '.[].filename'", None),
    ("gh api -X PATCH repos/o/r/issues/5 -f state=closed", None),
    ("gh api --method patch repos/o/r/issues/5 -f state=closed", None),
    ("gh api -X patch repos/o/r/issues/5 -f state=closed", None),
    ("gh api --method=patch repos/o/r/issues/5", None),
    ('gh api repos/o/r/issues -f title="PATCH notes"', None),
    ('gh api -X PATCH repos/o/r/issues/5 -f body="apply the patch"', None),
    ("git log --format=%s | grep patch", None),
    ("""gh api repos/o/r/issues --jq '.[] | select(.title | test("PATCH"))'""", None),
    ('gh api -X GET repos/o/r/pulls/3 -H "Accept: application/vnd.github.patch"', "patch"),
    ("gh api repos/o/r/pulls/3/files --jq '.[].filename' | grep patch", None),
    ("gh api repos/o/r/pulls/1/files", "patch"),
    ("gh api repos/o/r/compare/main...x", "patch"),
    ("gh api repos/o/r/pulls/1/files | jq -r '.[].patch'", "patch"),
    ("gh api repos/o/r/pulls/1/files | head -c 100000 | jq -r '.[].patch'", "patch"),
    ('gh api repos/o/r/pulls/1/files -H "Accept: application/vnd.github+json"', "patch"),
    ("grep -H patch notes.md", None),
    ("gh api repos/o/r/pulls/1/files > files.json", None),
    ("gh api repos/o/r/contents/docs/patch-notes.md", None),  # a path that only holds the word
    ("gh api repos/o/r/git/refs/heads/x-patch-1", None),  # a ref that only holds the word
    ("gh api repos/o/r/pulls/1", None),
    ("gh api repos/o/r/commits/abc --jq=.files[].patch", "patch"),
    ("gh api repos/o/r/pulls/1 --header=Accept:application/vnd.github.patch", "patch"),
    ("gh api repos/o/r/pulls/1/files --jq=.[].filename", None),
    ('grep -n "gh api" x.py | grep patch', None),
    ("gh api repos/o/r/pulls/3 --jq .title && git log | grep patch", None),
    *[(f'gh api repos/o/r/issues/5/comments {flag} body="this patch fixes it"', None)
      for flag in ("-f", "-F", "--field", "--raw-field")],
    *[(f"gh api repos/o/r/issues/5/comments '{flag}=body=the patch'", None) for flag in ("--field", "--raw-field")],
    *[(f"gh api repos/o/r/commits/abc {flag} '.files[].patch'", "patch") for flag in ("-q", "--jq", "-t", "--template")],
    *[(f"gh api repos/o/r/pulls/1/files {flag} '.[].filename'", None) for flag in ("-q", "--jq", "-t", "--template")],
    *[(f'gh api repos/o/r/pulls/1 {flag} "Accept: application/vnd.github.patch"', "patch") for flag in ("-H", "--header")],
    # a filter whose last step picks or trims whole objects still prints each patch (self-review)
    ("gh api repos/o/r/pulls/5/files --jq '.[] | select(.filename==\"a.py\")'", "patch"),
    ("gh api repos/o/r/pulls/5/files | jq '.[] | select(.filename==\"a.py\")'", "patch"),
    ("gh api repos/o/r/pulls/5/files | jq '.[] | del(.sha)'", "patch"),
    ("gh api repos/o/r/pulls/5/files --jq 'map(select(.status==\"added\"))'", "patch"),
    ("gh api repos/o/r/compare/a...b --jq '.files | .[]'", "patch"),
    ("gh api repos/o/r/pulls/5/files --jq '.[] | select(.status==\"added\") | .filename'", None),
    ("gh api repos/o/r/pulls/5/files --jq '[.[] | .filename]'", None),
    ("gh api repos/o/r/pulls/5/files --jq 'map(.filename)'", None),
    ("gh api repos/o/r/pulls/5/files --jq '.[] | \"\\(.filename) | x\"'", None),
]

RAW = 'gh api repos/o/r/contents/x.py -H "Accept: application/vnd.github.raw"'

# (command, rule): a source read over 60 lines, a long cat, and gh api's raw text
# of a source file. The folder holds x.py, X.PY and x.yml (120 lines), e60.py
# (60), e61.py (61), notes.md and run.log (120), big.py (301), big2 and big.txt
# (301), edge.txt (300), small.py and a.py (3).
READS = [
    # cat
    ("cat x.py", "source"),
    ("cat x.yml", "source"),
    ("cat -n x.py", "source"),
    ("cat <x.py", "source"),
    ("cat e60.py", None),
    ("cat X.PY", "source"),
    ("cat e61.py", "source"),
    ("cat notes.md run.log", None),
    ("cat big.txt", "long"),
    ("cat edge.txt", None),
    ("cat a.txt big.txt", "long"),
    ("cat gone.py big.py", "source"),
    ("cat a.py big.py", "source"),
    ("cat big.py; echo done", "source"),
    ("cat big.py 2>/dev/null", "source"),
    ("cat small.py 2>big.py", None),
    ("cat big.py |& head -50", None),
    ("cat big.py | head -50", None),
    ("cat big.py > copy.py", None),
    ("cat big.py > copy.txt; cat copy.txt", "source"),
    ("cat big2>out.txt; cat out.txt", "long"),
    ("cat big.py # | grep x", "source"),
    ("cat big.py |\ngrep def", None),
    ("cat big.py |&\ngrep def", None),
    ("cat 'big.py", None),
    ("python3 big.py", None),
    ("  ", None),
    # sed: what it prints
    ("sed -n 1,120p x.py", "source"),
    ("sed -n '1,120p' x.yml", "source"),
    ("sed -n 1,60p x.py", None),
    ("sed -n 1,61p x.py", "source"),
    ("sed -n 5,64p x.py", None),
    ("sed -n 5,65p x.py", "source"),
    ("sed -n 12p x.py", None),
    ("sed -n '1,30p;60,90p' x.py", "source"),
    ("sed -n '1,30p;60,89p' x.py", None),
    ("sed -n '1,$p' x.py", "source"),
    ("sed -n '70,$p' x.py", None),
    ("sed -n '$p' x.py", None),
    ("sed -n '$,$p' x.py", None),
    ("sed -n '/def/,/end/p' x.py", "source"),
    ("sed -ne 1,120p x.py", "source"),
    ("sed -n -e 1,10p x.py", None),
    ("sed 's/a/b/' x.py", "source"),
    ("sed 1,5p x.py", "source"),
    ("sed -i 's/a/b/' x.py", None),
    ("sed -n 1,120p e60.py", None),
    ("sed -n 1,120p notes.md", None),
    ("sed -n 1,40p gone.py", None),
    # head and tail
    ("head x.py", None),
    ("head -n 120 x.py", "source"),
    ("head -n 60 x.py", None),
    ("head -n 61 x.py", "source"),
    ("head -120 x.yml", "source"),
    ("head -n120 x.py", "source"),
    ("head --lines=120 x.py", "source"),
    ("head -n -60 x.py", None),
    ("head -n -59 x.py", "source"),
    ("head -n 2K x.py", "source"),
    ("head -n 120 e60.py", None),
    ("head -n 120 notes.md", None),
    ("tail x.py", None),
    ("tail -n 120 x.py", "source"),
    ("tail -n 60 x.yml", None),
    ("tail -n +61 x.py", None),
    ("tail -n +60 x.py", "source"),
    ("tail -90 x.py", "source"),
    ("head -c 100000 x.py", "source"),
    ("tail -n 5 -c 100000 x.py", "source"),
    # awk
    ("awk 'NR<5' x.py", "source"),
    ("awk '{print}' x.yml", "source"),
    ("awk '{print}' e60.py", None),
    ("awk '{print}' run.log", None),
    # grep's context lines
    ("grep -A 30 def x.py", "source"),
    ("grep -B 30 def x.yml", "source"),
    ("grep -C 21 def x.py", "source"),
    ("grep -A30 def x.py", "source"),
    ("grep -nA 30 def x.py", "source"),
    ("grep --context=30 def x.py", "source"),
    ("grep --after-context=21 def x.py", "source"),
    ("grep --before-context=21 def x.py", "source"),
    ("grep -C x def x.py", None),
    ("grep -A 20 def x.py", None),
    ("grep -n -A6 'def a\\|def b' x.py", None),
    ("grep -n def x.py", None),
    ("grep -rn def src/", None),
    ("grep -A 30 def notes.md", None),
    ("grep -A 30 setup.py run.log", None),
    ("grep -n -A 30 setup.py run.log", None),
    ("grep -A 30 -e x setup.py", "source"),
    # gh api's raw text: its length is not known here, so only a pipe that shows at most 60 lines passes
    ('gh api "repos/o/r/contents/deploy.py?ref=main" -H "Accept: application/vnd.github.raw"', "raw"),
    ("gh api repos/o/r/contents/.github/workflows/deploy.yml -H 'Accept: application/vnd.github.raw'", "raw"),
    ('gh api repos/o/r/contents/x.py --header="Accept: application/vnd.github.v3.raw"', "raw"),
    ("gh api repos/o/r/contents/deploy.py", None),
    ("echo repos/o/r/contents/x.py -H 'Accept: application/vnd.github.raw'", None),
    ('gh api repos/o/r/contents/README.md -H "Accept: application/vnd.github.raw"', None),
    ('gh api repos/o/r/contents/x.py -H "Accept: application/vnd.github.raw" > x2.py', None),
    (f"{RAW} | head -n 60", None),
    (f"{RAW} | head -n 61", "raw"),
    (f"{RAW} | head", None),
    (f"{RAW} | sed -n 20,79p", None),
    (f"{RAW} | sed -n 20,80p", "raw"),
    (f"{RAW} | tail -n 60", None),
    (f"{RAW} | tail -n +2", "raw"),
    (f"{RAW} | grep def", "raw"),
    (f"{RAW} | cat", "raw"),
    (f"{RAW} | tail -c +1", "raw"),
    (f"{RAW} | head -c 500000", "raw"),
    (f"{RAW} | head --bytes=500000", "raw"),
    # long options with their value as the next word, and grep's -NUM (self-review)
    ("head --lines 120 x.py", "source"),
    ("tail --lines 120 x.py", "source"),
    ("head --lines 60 x.py", None),
    ("grep --context 30 def x.py", "source"),
    ("grep --after-context 30 def x.py", "source"),
    ("grep --before-context 21 def x.py", "source"),
    ("grep -30 def x.py", "source"),
    ("grep --context 20 def x.py", None),
    ("grep --context 30 setup.py run.log", None),
    ("grep -20 def x.py", None),
    # a reader behind a wrapper, a shell word or its full path (self-review)
    ("timeout 5 cat big.txt", "long"),
    ("/bin/cat big.txt", "long"),
    ("sudo sed -n 1,120p x.py", "source"),
    ("nohup head -n 120 x.py", "source"),
    ("if cat x.py; then echo; fi", "source"),
    ("env grep -A 30 def x.py", "source"),
    ("timeout 5 cat small.py", None),
    # the rest passes
    ("wc -l x.py", None),
    ("ls src", None),
    ("git log --oneline -5", None),
    ("git status", None),
    ("python3 x.py", None),
    ("cat x.py | grep def", None),
]

READ_FILES = {"x.py": 120, "X.PY": 120, "x.yml": 120, "notes.md": 120, "run.log": 120, "e60.py": 60, "e61.py": 61,
              "big.py": 301, "big2": 301, "big.txt": 301, "edge.txt": 300, "small.py": 3, "a.py": 3, "a.txt": 3}

# (command, rule): a program typed into the call, over 600 characters: a -c / -e
# script or an awk program by its own text, a heredoc fed to an interpreter or a
# loop by the whole call's.
SHORT_PROGRAM = """python3 - <<'PY'
from pathlib import Path
p = Path("notes/index.md")
t = p.read_text()
line = "- [A note](a-note.md) - what it says, in one line\\n"
assert line not in t
if not t.endswith("\\n"):
    t += "\\n"
p.write_text(t + line)
print("ok")
PY"""
LONG_LOOP = sized("for x in a b; do echo ", "; done", 601)
PROGRAMS = [
    # a heredoc fed to an interpreter
    (sized("python3 - <<'PY'\nprint('", "')\nPY", 601), "program"),
    (sized("python3 - <<'PY'\nprint('", "')\nPY", 600), None),
    ("python3 - <<'PY'\nimport json\nprint(1)\nPY", None),
    (SHORT_PROGRAM, None),
    (sized("python <<EOF\nprint('", "')\nEOF", 601), "program"),
    (sized("node <<EOF\nconsole.log('", "')\nEOF", 601), "program"),
    (sized("perl <<EOF\nprint '", "';\nEOF", 601), "program"),
    (sized("ruby <<EOF\nputs '", "'\nEOF", 601), "program"),
    (sized("bash <<EOF\necho ", "\nEOF", 601), "program"),
    (sized("bash <<EOF\necho ", "\nEOF", 600), None),
    (sized("sh <<'EOF'\necho ", "\nEOF", 601), "program"),
    (sized("/usr/bin/python3.12 - <<'PY'\nprint('", "')\nPY", 601), "program"),
    (sized("cat > notes.md <<EOF\nsome ", "\nEOF", 601), None),
    ("cat <<< 'print(1)'", None),
    (sized("python3 - <<'PY' > out.txt\nprint('", "')\nPY", 601), "program"),
    (sized("cat > n.md <<EOF\n", "\nEOF\npython3 x.py", 601), None),
    ("FOO=1", None),
    ("python3 - <<PY", None),
    ('echo "unclosed', None),
    # -c / -e: 600 characters pass, 601 are refused
    (f'python3 -c "{inline(601)}"', "program"),
    (f'python3 -c "{inline(600)}"', None),
    (f'python3 -c"{inline(601)}"', "program"),
    (f'python3 -W ignore -c "{inline(601)}"', "program"),
    (f"node -e \"{'x' * 601}\"", "program"),
    (f"node --eval \"{'x' * 601}\"", "program"),
    (f"perl -e \"{'x' * 601}\"", "program"),
    (f"ruby -e \"{'x' * 601}\"", "program"),
    (f"bash -c \"{'x' * 601}\"", "program"),
    (f"bash -e -c \"{'x' * 601}\"", "program"),
    (f"sh -c \"{'x' * 601}\"", "program"),
    (f"node -e \"{'x' * 600}\"", None),
    (f'timeout 60 python3 -c "{inline(601)}"', "program"),
    (f'nohup python3 -c "{inline(601)}"', "program"),
    (f'python3 -c "{inline(601)}" > out.txt', "program"),
    (f'cd /x && python3 -c "{inline(601)}" | head', "program"),
    (f"python3 tool.py -c \"{'x' * 601}\"", None),
    # the scripts of one call add up: 600 characters in all pass
    (f'python3 -c "{inline(300)}"; python3 -c "{inline(301)}"', "program"),
    (f'python3 -c "{inline(300)}"; python3 -c "{inline(300)}"', None),
    (f"awk '{awk_program(301)}' run.log; node -e \"{'x' * 300}\"", "program"),
    (sized("for x in a b; do echo ", "; done; for y in c; do echo y; done", 400), None),
    (f"python3 tool.py ask --detail \"{'x' * 900}\"", None),
    (f"gh issue create --title t --body \"{'x' * 900}\"", None),
    # awk: 600 characters pass, 601 are refused
    (f"awk '{awk_program(601)}' run.log", "program"),
    (f"awk '{awk_program(600)}' run.log", None),
    (f"awk -F: '{awk_program(601)}' run.log", "program"),
    (f"awk -v n=1 '{awk_program(601)}' run.log", "program"),
    (f"awk -F : '{awk_program(601)}' run.log", "program"),
    (f"/usr/bin/awk '{awk_program(601)}' run.log", "program"),
    (f"ps aux | awk '{awk_program(601)}'", "program"),
    (f"awk -f {'p' * 601}.awk run.log", None),
    # a shell loop
    (LONG_LOOP, "program"),
    (sized("for x in a b; do echo ", "; done", 600), None),
    ("for x in a b; do echo $x; done", None),
    (sized("while read l; do echo ", "; done < run.log", 601), "program"),
    (sized("until false; do echo ", "; break; done", 601), "program"),
    (sized("ls | while read l; do echo ", "; done", 601), "program"),
    (sized("for x in a b\ndo\n  echo ", "\ndone", 601), "program"),
    (sized('echo "for x in a b; do echo ', '; done"', 601), None),
    ("grep -n while src/x.py", None),
    # the script flag at the end of a group of flags, --eval=, and a shell word first (self-review)
    (f"perl -ne \"{'x' * 601}\" run.log", "program"),
    (f"perl -lane \"{'x' * 601}\" run.log", "program"),
    (f"perl -ne \"{'x' * 600}\" run.log", None),
    (f"bash -ec \"{'x' * 601}\"", "program"),
    (f"sh -xc \"{'x' * 601}\"", "program"),
    (f'python3 -uc "{inline(601)}"', "program"),
    (f"node --eval=\"{'x' * 601}\"", "program"),
    (f"node --eval=\"{'x' * 600}\"", None),
    (f'if python3 -c "{inline(601)}"; then echo; fi', "program"),
    ("bash -e run.sh", None),
    ("python3 -u x.py", None),
]

# (command, rule): a heredoc body of over 5 lines written to a file through cat or tee.
TEXT = [
    (heredoc("cat > x.md", 6), "write"),
    (heredoc("cat > x.md", 5), None),
    *[(heredoc(head, 6), "write") for head in ("cat >> x.md", "tee x.md", "tee -a x.md", "tee x.md > /dev/null",
                                                "cd /tmp && cat > x.md", "/usr/bin/tee x.md", "cat - > x.md")],
    (f"cat <<'EOF' > x.md\n{lines_of(6)}EOF", "write"),
    *[(f"cat <<'EOF' {tail}\n{lines_of(6)}EOF", "write")
      for tail in ("| tee x.md", "| tee -a x.md", "| grep -v x | tee x.md")],
    (f"cat <<'EOF' | tee x.md\n{lines_of(5)}EOF", None),
    (f"cat <<'EOF' | wc -l; ls | tee x.md\n{lines_of(6)}EOF", None),
    (heredoc("tee x.md", 5), None),
    ("cat > x.md <<-EOF\n" + lines_of(6) + "\tEOF", "write"),
    ("cat > x.md <<EOF\n" + lines_of(6), "write"),
    *[(heredoc(head, 6), None) for head in ("cat", "cat > /dev/stdout", "tee", "tee -a", "tee /dev/stderr",
                                             "grep line", "cat | wc -l")],
    *[(heredoc(f"tee {terminal}", 6), None) for terminal in ("/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/1",
                                                             "/dev/fd/2", "/proc/self/fd/1", "/proc/self/fd/2")],
    (heredoc("gh issue comment 1 --body-file -", 9) + "\n" + heredoc("cat > x.md", 2), None),
    (heredoc("cat a.md > x.md && gh issue comment 1 --body-file -", 9), None),
    (heredoc("cat > a.md", 2) + "\n" + heredoc("cat > b.md", 6), "write"),
    ("echo 'x\n" + heredoc("cat > x.md", 6), None),  # a bad quote: bash refuses it too
]

# (command, rule): gh api has no -o or --output; git show --output prints the whole blob.
OUTPUT = [
    *[(f'gh api "repos/o/r/contents/README.md?ref=main" -H "Accept: application/vnd.github.raw" {flag}', "output")
      for flag in ("-o R.md", "-oR.md", "--output R.md", "--output=R.md")],
    ("cd /x && gh api repos/o/r/contents/a.md -o a.md", "output"),
    ("if gh api repos/o/r/contents/a.md -o a.md; then echo; fi", "output"),
    ("timeout 30 gh api repos/o/r/contents/a.md --output=a.md", "output"),
    ("/usr/bin/gh api repos/o/r/contents/a.md -o a.md", "output"),
    ("gh api repos/o/r/contents/a.md -o a.md > log.txt", "output"),
    ("gh run download 123 -R o/r -o logs", None),
    ("curl -sS -o page.html https://example.com", None),
    ("gh api repos/o/r/pulls/1 --jq '.output'", None),
    ("gh api repos/o/r/issues -f title=x -f output=y", None),
    ("gh api repos/o/r/contents/a.md > a.md", None),
    ("gh pr view 1 && curl -o x https://example.com", None),
    ("echo 'gh api x -o y'", None),
    ("grep -n 'gh api .* -o' notes.md", None),
    ('gh api repos/o/r/contents/a.md -o a.md "an unterminated quote', None),
    *[(f"git show HEAD:x {flags}", "git-output") for flags in ("--output=y", "--output y", "-o y", "-oy")],
    ("git show --output=y HEAD:x", "git-output"),
    *[(f"git cat-file -p HEAD:x {flags}", "git-output") for flags in ("--output=y", "--output y", "-o y")],
    *[(f"{start} show HEAD:x --output=y", "git-output")
      for start in ("git -C /clone", "git -c core.pager=cat", "git --git-dir /clone/.git", "git --work-tree /clone",
                    "git --git-dir=/clone/.git", "git --no-pager", "git -C /clone --no-pager -c a=b")],
    *[(f"git {option} show HEAD:a --output=b", "git-output")
      for option in ("--namespace x", "--config-env a=B", "--attr-source x")],  # push_guard's git options
    ("cd /x && git show HEAD:x --output=y", "git-output"),
    ("git status; git show HEAD:x --output=y", "git-output"),
    ("timeout 30 git show HEAD:x -o y", "git-output"),
    ("/usr/bin/git show HEAD:x --output=y", "git-output"),
    ("git show HEAD:x --output=y > log.txt", "git-output"),
    ("git show --output=y HEAD -- x", "git-output"),
    *[(command, None) for command in (
        "git show HEAD:x", "git show --stat", "git log -1", "git cat-file -p HEAD:x", "git -C /clone show HEAD:x",
        "git show HEAD:x > y", "git show --output-indicator-new=+ HEAD", "git show --oneline -s",
        "git show -Oorder HEAD", "git log --output=y", "git diff -o y", "git -C show log -o y",
        "git show HEAD -- -o", "git show HEAD -- --output=y", "echo 'git show x -o y'",
        "grep -n 'git show .* -o' notes.md", "show HEAD:x -o y", "notgit show HEAD:x -o y", "A=1", "timeout 5",
        "git", "git -C", "git -C /clone", "git --no-pager", 'git show HEAD:x --output=y "an unterminated quote')],
]


class TheBashRules(InAFolder):
    FILES = READ_FILES

    def test_a_whole_pr_diff(self):
        self.check_table(DIFF)

    def test_a_patch_from_gh_api(self):
        self.check_table(PATCH)

    def test_a_source_read_a_long_cat_and_raw_text(self):
        self.check_table(READS)

    def test_a_program_typed_into_the_call(self):
        self.check_table(PROGRAMS)

    def test_the_sizes_in_the_program_table_are_exact(self):
        self.assertEqual((len(inline(601)), len(inline(600))), (601, 600))
        self.assertEqual((len(awk_program(601)), len(awk_program(600))), (601, 600))
        self.assertEqual(len(LONG_LOOP), 601)
        self.assertLess(len(SHORT_PROGRAM), 600)

    def test_file_text_through_a_heredoc(self):
        self.check_table(TEXT)

    def test_an_output_flag(self):
        self.check_table(OUTPUT)

    def test_a_path_under_home(self):
        with mock.patch.dict(os.environ, {"HOME": str(self.tmp)}):
            self.check_table([("cat ~/big.py", "source"), ("cat $HOME/big.py", "source"),
                              ('cat "${HOME}/big.py"', "source"), ("cat ~/small.py", None)])

    def test_a_cat_after_a_cd_reads_the_path_it_names(self):
        self.check_table([(f"cd /tmp && cat {shlex.quote(str(self.tmp / 'big.py'))}", "source")])

    def test_counting_stops_after_one_line_past_the_limit(self):
        """A huge file costs no more than a small one: nothing after the line past the limit is read."""
        class OneChunk:
            reads = 0

            def read(self, size):
                self.reads += 1
                if self.reads > 1:
                    raise AssertionError("read past line 301")
                return b"x\n" * 301
        self.assertEqual(g.count_lines(OneChunk(), 300), 301)

    def test_a_last_line_with_no_newline_counts_and_an_empty_file_has_none(self):
        self.assertEqual([g.count_lines(io.BytesIO(text)) for text in (b"", b"a", b"a\n", b"a\nb", b"a\n\n")],
                         [0, 1, 1, 2, 2])

    def test_one_long_line_is_read_in_bounded_pieces(self):
        """⚠️ A file of one 5 GB line, read line by line, would be held in memory whole (self-review)."""
        class Bounded(io.BytesIO):
            def read(self, size=-1):
                assert 0 < size <= 1 << 20, f"a read of {size} bytes"
                return super().read(size)
        self.assertEqual(g.count_lines(Bounded(b"x" * 3_000_000)), 1)


class EachRefusal(InAFolder):
    """What a refusal says: the rule, and the way that works."""

    FILES = READ_FILES

    def test_a_diff_names_a_subagent_and_name_only(self):
        why = self.assertRefused("Bash", {"command": "gh pr diff 12"}, "diff")
        self.assertIn("subagent", why)
        self.assertIn("--name-only", why)

    def test_a_patch_names_a_subagent(self):
        self.assertIn("subagent", self.assertRefused("Bash", {"command": "gh api repos/o/r/pulls/1/files"}, "patch"))

    def test_a_source_read_names_its_limits(self):
        why = self.assertRefused("Bash", {"command": "sed -n 1,120p x.py"}, "source")
        self.assertIn("over 60 lines", why)
        self.assertIn("over 20 context lines", why)

    def test_raw_text_names_head(self):
        self.assertIn("head -n 60", self.assertRefused("Bash", {"command": RAW}, "raw"))

    def test_a_long_file_names_the_file_and_a_limit(self):
        why = self.assertRefused("Read", {"file_path": str(self.tmp / "big.txt")}, "long")
        self.assertIn(str(self.tmp / "big.txt"), why)
        self.assertIn("over 300 lines", why)
        self.assertIn("limit", why)

    def test_a_program_names_its_limit(self):
        self.assertIn("over 600 characters", self.assertRefused("Bash", {"command": LONG_LOOP}, "program"))

    def test_an_output_flag_names_the_reads_that_work(self):
        why = self.assertRefused("Bash", {"command": "gh api repos/o/r/contents/a.md -o a.md"}, "output")
        self.assertIn("gh api has no -o or --output", why)
        self.assertIn("> <file>", why)
        why = self.assertRefused("Bash", {"command": "git show HEAD:x --output=y"}, "git-output")
        self.assertIn("git show <ref>:<path> > <file>", why)

    def test_each_text_is_one_line_with_no_rule_id(self):
        for tool, tool_input in (("Bash", {"command": "gh pr diff 1"}), ("Bash", {"command": RAW}),
                                 ("Bash", {"command": "cat x.py"}), ("Bash", {"command": LONG_LOOP}),
                                 ("Bash", {"command": heredoc("cat > x.md", 6)}),
                                 ("Bash", {"command": "git show HEAD:x -o y"}),
                                 ("Read", {"file_path": str(self.tmp / "big.txt")}),
                                 ("Read", {"file_path": self.file("shot.png", 1)}),
                                 ("Write", {"file_path": str(self.tmp / "n.md"), "content": "x\n"})):
            with self.subTest(tool=tool, tool_input=tool_input):
                why = self.assertRefused(tool, tool_input)
                self.assertNotIn("\n", why)
                self.assertNotIn("[r:", why)


class TheReadRule(InAFolder):
    FILES = {"x.py": 120, "x.yml": 120, "e60.py": 60, "e61.py": 61, "notes.md": 120, "run.log": 120}

    def test_each_image_type_is_refused(self):
        for name in ("shot.png", "shot.jpg", "shot.jpeg", "shot.gif", "shot.webp", "SHOT.PNG"):
            with self.subTest(name=name):
                self.assertIn("subagent", self.assertRefused("Read", {"file_path": self.file(name, 1)}, "image"))

    def test_pair_301_lines_with_no_limit_are_refused_and_300_pass(self):
        self.assertRefused("Read", {"file_path": self.file("big.txt", 301)}, "long")
        self.assertPasses("Read", {"file_path": self.file("edge.txt", 300)})

    def test_a_limit_lets_a_long_file_pass_and_an_offset_alone_is_no_limit(self):
        self.assertPasses("Read", {"file_path": self.file("big.txt", 301), "limit": 50})
        self.assertRefused("Read", {"file_path": self.file("big.txt", 301), "offset": 200}, "long")

    def test_a_pdf_with_pages_and_a_notebook_pass(self):
        self.assertPasses("Read", {"file_path": self.file("big.pdf", 301), "pages": "1-2"})
        self.assertPasses("Read", {"file_path": self.file("big.ipynb", 301)})

    def test_a_missing_file_and_a_folder_pass(self):
        self.assertPasses("Read", {"file_path": str(self.tmp / "gone.py")})
        self.assertPasses("Read", {"file_path": str(self.tmp)})

    def test_a_source_read_with_no_limit_is_refused(self):
        for name in ("x.py", "x.yml"):
            self.assertRefused("Read", {"file_path": str(self.tmp / name)}, "source")

    def test_each_source_type_is_refused(self):
        for suffix in (".py", ".ts", ".tsx", ".js", ".mjs", ".cjs", ".sh", ".yml", ".yaml", ".css", ".html",
                       ".vue", ".svelte", ".astro", ".PY"):
            with self.subTest(suffix=suffix):
                self.assertRefused("Read", {"file_path": self.file("s" + suffix, 120)}, "source")

    def test_pair_60_lines_pass_and_61_are_refused(self):
        self.assertPasses("Read", {"file_path": str(self.tmp / "e60.py")})
        self.assertRefused("Read", {"file_path": str(self.tmp / "e61.py")}, "source")

    def test_pair_a_limit_of_60_passes_and_61_is_refused(self):
        self.assertPasses("Read", {"file_path": str(self.tmp / "x.py"), "limit": 60})
        self.assertRefused("Read", {"file_path": str(self.tmp / "x.py"), "limit": 61}, "source")

    def test_a_short_read_of_a_long_source_passes(self):
        self.assertPasses("Read", {"file_path": str(self.tmp / "x.yml"), "offset": 14, "limit": 32})
        self.assertPasses("Read", {"file_path": str(self.tmp / "e60.py"), "limit": 100})

    def test_pair_an_offset_counts_the_lines_left_after_it(self):
        """A read near the end of a long source file shows only the lines left (self-review)."""
        self.assertPasses("Read", {"file_path": str(self.tmp / "x.py"), "offset": 61, "limit": 100})
        self.assertRefused("Read", {"file_path": str(self.tmp / "x.py"), "offset": 60, "limit": 100}, "source")
        self.assertPasses("Read", {"file_path": str(self.tmp / "x.py"), "offset": 61})

    def test_markdown_and_a_log_pass(self):
        for name in ("notes.md", "run.log"):
            self.assertPasses("Read", {"file_path": str(self.tmp / name)})

    def test_a_read_with_no_path_passes(self):
        self.assertPasses("Read", {})
        self.assertPasses("Read", {"file_path": 5})


class TheWriteRule(InAFolder):
    """File text written through Write, Edit, MultiEdit or NotebookEdit is refused,
    but in a folder the caller of refusal() exempts: the session's own scratchpad
    (a Write up to 60 lines, an Edit up to 20) and a memory folder (a new file up
    to 20, an Edit up to 20). With no folder exempt, each one is refused."""

    def setUp(self):
        super().setUp()
        self.scratch = self.tmp / "claude-1" / "-proj-x" / "s1" / "scratchpad"
        self.scratch.mkdir(parents=True)
        self.memory = self.tmp / "projects" / "-proj-x" / "memory"
        self.memory.mkdir(parents=True)
        (self.memory / "MEMORY.md").write_text("- [A](a.md) - one\n- [B](b.md) - two\n", encoding="utf-8")
        self.folders = {"scratchpads": (str(self.tmp / "claude-1"),), "memories": (str(self.tmp / "projects"),)}

    def write(self, path, content) -> dict:
        return {"file_path": str(path), "content": content}

    def edit(self, path, old: str, new: str, **extra) -> dict:
        return {"file_path": str(path), "old_string": old, "new_string": new, **extra}

    def test_pair_a_scratchpad_write_of_60_lines_passes_and_61_are_refused(self):
        self.assertPasses("Write", self.write(self.scratch / "body.md", lines_of(60)))
        self.assertRefused("Write", self.write(self.scratch / "body.md", lines_of(61)), "write")

    def test_pair_a_one_line_write_of_8000_bytes_passes_and_8001_is_refused(self):
        """Lines alone let one long line through: a minified JSON of 50 KB is bloat too."""
        self.assertPasses("Write", self.write(self.scratch / "canvas.json", "é" * 4000))
        self.assertRefused("Write", self.write(self.scratch / "canvas.json", "é" * 4000 + "x"), "write")

    def test_an_edit_or_a_new_memory_file_of_8001_bytes_is_refused(self):
        self.assertRefused("Edit", self.edit(self.memory / "a.md", "x" * 4000, "y" * 4001), "write")
        self.assertRefused("Write", self.write(self.memory / "new.md", "x" * 8001), "write")

    def test_a_scratchpad_write_in_a_sub_folder_or_over_a_file_passes(self):
        (self.scratch / "old.md").write_text("x\n", encoding="utf-8")
        for path in (self.scratch / "notes" / "n.md", self.scratch / "old.md"):
            self.assertPasses("Write", self.write(path, "x\n"))

    def test_a_script_in_the_scratchpad_passes_like_any_file(self):
        self.assertPasses("Write", self.write(self.scratch / "fix.py", "x = 1\n"))

    def test_another_session_s_scratchpad_is_refused(self):
        other = self.tmp / "claude-1" / "-proj-x" / "s2" / "scratchpad" / "x.md"
        self.assertRefused("Write", self.write(other, "x\n"), "write")

    def test_the_session_folder_beside_the_scratchpad_is_refused(self):
        session = self.scratch.parent
        for path in (session / "x.md", session / "tasks" / "x.md", session / "scratchpads" / "x.md",
                     self.tmp / "claude-1" / "x.md"):
            with self.subTest(path=path):
                self.assertRefused("Write", self.write(path, "x\n"), "write")

    def test_a_path_that_leaves_the_scratchpad_is_refused(self):
        for path in (self.scratch / ".." / ".." / ".." / ".." / "notes.md", self.tmp / "s1" / "scratchpad" / "x.md"):
            with self.subTest(path=path):
                self.assertRefused("Write", self.write(path, "x\n"), "write")

    def test_a_link_out_of_the_scratchpad_is_refused(self):
        repo = self.tmp / "repo"
        repo.mkdir()
        (self.scratch / "out").symlink_to(repo)
        self.assertRefused("Write", self.write(self.scratch / "out" / "PLAN.md", "x\n"), "write")

    def test_a_file_outside_the_folders_is_refused_at_any_size(self):
        for name in ("verdict.md", "CLAUDE.md", "canvas.json", "notes.txt", "README", "x.py"):
            with self.subTest(name=name):
                self.assertRefused("Write", self.write(self.tmp / name, "x\n"), "write")
        self.assertRefused("Edit", self.edit(self.tmp / "body.md", "a", "b"), "write")

    def test_pair_an_edit_of_20_lines_passes_and_21_are_refused(self):
        for folder in (self.scratch, self.memory):
            with self.subTest(folder=folder):
                self.assertPasses("Edit", self.edit(folder / "body.md", lines_of(8), lines_of(12)))
                self.assertRefused("Edit", self.edit(folder / "body.md", lines_of(8), lines_of(13)), "write")

    def test_an_edit_that_deletes_20_lines_passes(self):
        """An empty text is no line: unknown is never shown as more."""
        self.assertPasses("Edit", self.edit(self.memory / "tokens.md", lines_of(20), ""))

    def test_a_last_line_with_no_newline_counts(self):
        self.assertRefused("Edit", self.edit(self.memory / "t.md", lines_of(10), lines_of(10) + "end"), "write")
        self.assertRefused("Write", self.write(self.memory / "new.md", lines_of(20) + "end"), "write")

    def test_pair_a_new_memory_file_of_20_lines_passes_and_21_are_refused(self):
        self.assertPasses("Write", self.write(self.memory / "new.md", lines_of(20)))
        self.assertRefused("Write", self.write(self.memory / "new.md", lines_of(21)), "write")

    def test_a_write_over_an_old_memory_file_is_refused(self):
        """It could drop a memory; an Edit shows the change."""
        (self.memory / "old.md").write_text("x\n", encoding="utf-8")
        self.assertRefused("Write", self.write(self.memory / "old.md", "y\n"), "write")

    def test_a_file_next_to_the_memory_folder_is_refused(self):
        for path in (self.memory.parent / "new.md", self.memory.parent.parent / "p" / "notes" / "x.md",
                     self.memory / "sub" / "new.md", self.tmp / "projects" / "memory" / "x.md",
                     self.tmp / "projects" / ".." / "memory" / "x.md"):
            with self.subTest(path=path):
                self.assertRefused("Write", self.write(path, "x\n"), "write")

    def test_a_short_edit_of_the_index_passes(self):
        index = self.memory / "MEMORY.md"
        self.assertPasses("Edit", self.edit(index, "- [B](b.md) - two\n", "- [B](b.md) - two\n- [C](c.md) - 3\n"))
        self.assertPasses("Edit", self.edit(index, "- two", "- 2", replace_all=True))

    def test_a_notebook_edit_and_a_multi_edit_are_refused(self):
        self.assertRefused("NotebookEdit", {"notebook_path": str(self.tmp / "n.ipynb"), "new_source": "x"}, "write")
        self.assertRefused("MultiEdit", {"file_path": str(self.tmp / "n.md"), "edits": []}, "write")
        self.assertRefused("MultiEdit", {"file_path": str(self.scratch / "n.md"), "edits": []}, "write")

    def test_pair_with_no_folder_exempt_each_write_is_refused(self):
        self.folders = {}
        self.assertRefused("Write", self.write(self.scratch / "body.md", "x\n"), "write")
        self.assertRefused("Write", self.write(self.memory / "new.md", "x\n"), "write")
        self.assertRefused("Edit", self.edit(self.memory / "a.md", "x", "y"), "write")

    def test_the_refusal_names_what_passes_with_these_settings(self):
        why = self.assertRefused("Write", self.write(self.tmp / "n.md", "x\n"), "write")
        for limit in ("up to 60 lines", "up to 20", "up to 5 lines"):
            self.assertIn(limit, why)
        self.folders = {}
        why = self.assertRefused("Write", self.write(self.tmp / "n.md", "x\n"), "write")
        self.assertNotIn("scratchpad", why)
        self.assertNotIn("memory", why)
        self.assertIn("up to 5 lines", why)


class TheShortScratchpad(InAFolder):
    """Claude Code's short layout (2.1.335 on): <root>/s/<n>/scratchpad/, n a number made from
    the session's id. The numbers below are written out, not made with the guard's own code."""

    S1, S2 = "561571426695", "354479899434"  # of the sessions s1 (this hook's) and s2

    def setUp(self):
        super().setUp()
        self.root = self.tmp / "claude-1"
        self.scratch = self.root / "s" / self.S1 / "scratchpad"
        self.scratch.mkdir(parents=True)
        self.folders = {"scratchpads": (str(self.root),)}

    def write(self, path, count: int = 1) -> dict:
        return {"file_path": str(path), "content": lines_of(count)}

    def test_pair_the_session_s_own_is_its_scratchpad_and_another_session_s_is_not(self):
        other = self.root / "s" / self.S2 / "scratchpad"
        other.mkdir(parents=True)
        self.assertEqual(g.place(str(self.scratch / "x.md"), "s1", {**self.folders, "memories": ()}), "scratchpad")
        self.assertPasses("Write", self.write(self.scratch / "x.md"))
        self.assertPasses("Write", self.write(self.scratch / "notes" / "x.md"))
        self.assertRefused("Write", self.write(other / "x.md"), "write")
        self.assertPasses("Write", self.write(other / "x.md"), session_id="s2")

    def test_pair_its_limits_are_the_long_layout_s(self):
        self.assertPasses("Write", self.write(self.scratch / "x.md", 60))
        self.assertRefused("Write", self.write(self.scratch / "x.md", 61), "write")
        edit = {"file_path": str(self.scratch / "x.md"), "old_string": lines_of(8)}
        self.assertPasses("Edit", {**edit, "new_string": lines_of(12)})
        self.assertRefused("Edit", {**edit, "new_string": lines_of(13)}, "write")

    def test_pair_a_small_number_has_its_zeros_in_front(self):
        """Claude Code pads it to 12 digits: a folder with the bare number is none it made."""
        for name, passes in (("004290636982", True), ("4290636982", False)):  # the session s22
            with self.subTest(name=name):
                found = self.found("Write", self.write(self.root / "s" / name / "scratchpad" / "x.md"),
                                   session_id="s22")
                self.assertEqual(found is None, passes, found)

    def test_a_path_that_leaves_it_is_refused(self):
        repo = self.tmp / "repo"
        repo.mkdir()
        (self.scratch / "out").symlink_to(repo)
        for path in (self.scratch / ".." / "x.md", self.scratch / ".." / ".." / self.S2 / "scratchpad" / "x.md",
                     self.scratch / ".." / ".." / ".." / ".." / "x.md", self.scratch / "out" / "x.md"):
            with self.subTest(path=path):
                self.assertRefused("Write", self.write(path), "write")

    def test_a_folder_beside_it_is_refused(self):
        own = self.scratch.parent
        for path in (own / "x.md", own / "tasks" / "x.md", own / "scratchpads" / "x.md", self.scratch,
                     self.root / "t" / self.S1 / "scratchpad" / "x.md", self.root / self.S1 / "scratchpad" / "x.md",
                     self.tmp / "s" / self.S1 / "scratchpad" / "x.md"):
            with self.subTest(path=path):
                self.assertRefused("Write", self.write(path), "write")

    def test_a_call_with_no_session_id_has_none(self):
        """The empty id has a number too: a folder of that name is no session's."""
        path = self.root / "s" / "232824261652" / "scratchpad" / "x.md"
        for session in ("", None):
            with self.subTest(session=session):
                self.assertRefused("Write", self.write(path), "write", session_id=session)

    def test_an_id_that_is_no_text_is_refused_not_an_error(self):
        """⚠️ JSON lets a lone surrogate through, and an exception in the guard allows the call."""
        self.assertRefused("Write", self.write(self.tmp / "x.md"), "write", session_id="\ud800")
        self.assertRefused("Write", self.write(self.scratch / "x.md"), "write", session_id="\ud800")


class ASubagent(InAFolder):
    """A refusal hands the work to a subagent, so a subagent's own call passes,
    but for the two output flags, which only fail or flood the context."""

    FILES = READ_FILES

    def test_each_rule_but_the_output_flags_lets_a_subagent_pass(self):
        for tool, tool_input in (("Bash", {"command": "gh pr diff 1"}),
                                 ("Bash", {"command": "gh api repos/o/r/pulls/1/files"}),
                                 ("Bash", {"command": RAW}), ("Bash", {"command": "sed -n 1,120p x.py"}),
                                 ("Bash", {"command": "cat big.txt"}), ("Bash", {"command": LONG_LOOP}),
                                 ("Bash", {"command": heredoc("cat > x.md", 6)}),
                                 ("Read", {"file_path": str(self.tmp / "x.py")}),
                                 ("Read", {"file_path": str(self.tmp / "big.txt")}),
                                 ("Read", {"file_path": self.file("shot.png", 1)}),
                                 ("Write", {"file_path": str(self.tmp / "v.md"), "content": lines_of(40)}),
                                 ("Edit", {"file_path": str(self.tmp / "v.md"), "old_string": "a", "new_string": "b"}),
                                 ("NotebookEdit", {"notebook_path": str(self.tmp / "n.ipynb"), "new_source": "x"})):
            with self.subTest(tool=tool, tool_input=tool_input):
                self.assertIsNotNone(self.found(tool, tool_input), "the main session's call is refused")
                self.assertPasses(tool, tool_input, **SUBAGENT)

    def test_the_output_flags_refuse_a_subagent_too(self):
        self.assertRefused("Bash", {"command": "gh api repos/o/r/contents/a.md -o a.md"}, "output", **SUBAGENT)
        self.assertRefused("Bash", {"command": "git show HEAD:x --output=y"}, "git-output", **SUBAGENT)


class OtherInput(InAFolder):
    def test_another_tool_passes(self):
        self.assertPasses("Grep", {"pattern": "x", "path": str(self.tmp)})

    def test_a_command_that_is_no_string_passes(self):
        self.assertPasses("Bash", {"command": ["gh", "pr", "diff", "1"]})
        self.assertPasses("Bash", {})

    def test_with_no_cwd_a_relative_path_is_read_from_the_hook_s_own(self):
        self.file("big.txt", 301)
        hook = self.hook("Bash", {"command": "cat big.txt"})
        del hook["cwd"]
        with mock.patch("os.getcwd", return_value=str(self.tmp)):
            self.assertEqual((g.refusal(hook, self.settings) or ("none",))[0], "long")


class TheHook(InAFolder):
    """main(): the payload on stdin, the answer on stdout, and never a block of its own making."""

    FILES = {"big.txt": 301}

    def test_a_refusal_is_one_deny_line_that_starts_with_the_guard_s_name(self):
        out, err = self.run_main(self.hook("Bash", {"command": "gh pr diff 1"}))
        self.assertEqual(err, "")
        answer = json.loads(out)["hookSpecificOutput"]
        self.assertEqual((answer["hookEventName"], answer["permissionDecision"]), ("PreToolUse", "deny"))
        reason = answer["permissionDecisionReason"]
        self.assertTrue(reason.startswith("context guard: a whole PR diff"), reason)
        self.assertNotIn("\n", reason)
        self.assertNotIn("[r:", reason)

    def test_pair_a_near_miss_prints_nothing(self):
        self.assertEqual(self.run_main(self.hook("Bash", {"command": "gh pr diff 1 --name-only"})), ("", ""))

    def test_each_tool_is_answered(self):
        for tool, tool_input in (("Bash", {"command": "cat big.txt"}),
                                 ("Read", {"file_path": str(self.tmp / "big.txt")}),
                                 ("Write", {"file_path": str(self.tmp / "n.md"), "content": "x\n"}),
                                 ("Edit", {"file_path": str(self.tmp / "n.md"), "old_string": "a", "new_string": "b"}),
                                 ("MultiEdit", {"file_path": str(self.tmp / "n.md"), "edits": []}),
                                 ("NotebookEdit", {"notebook_path": str(self.tmp / "n.ipynb"), "new_source": "x"})):
            with self.subTest(tool=tool):
                self.assertIn('"deny"', self.run_main(self.hook(tool, tool_input))[0])

    def test_a_malformed_payload_is_allowed_silently(self):
        for payload in ("not json at all", "[]", "null", '{"tool_name": "Bash", "tool_input": "gh pr diff 1"}',
                        '{"tool_name": "Bash", "tool_input": {"command": ["gh", "pr", "diff", "1"]}}', ""):
            with self.subTest(payload=payload):
                self.assertEqual(self.run_main(payload), ("", ""))

    def test_its_own_error_allows_and_says_why(self):
        with mock.patch.object(g, "refusal", side_effect=RuntimeError("a bug of its own")):
            out, err = self.run_main(self.hook("Bash", {"command": "gh pr diff 1"}))
        self.assertEqual(out, "")
        self.assertIn("a bug of its own", err)
        self.assertEqual(err.count("\n"), 1)


class TheRuleLog(InAFolder):
    """BF_GUARDS_RULELOG names a file: each refusal appends one JSON row to it.
    Unset, nothing is written. A row that cannot be written never changes the answer."""

    def setUp(self):
        super().setUp()
        self.log = self.tmp / "refusals.jsonl"

    def rows(self) -> list[dict]:
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def test_a_refusal_appends_one_row_naming_its_rule(self):
        out, err = self.run_main(self.hook("Bash", {"command": "gh pr diff 1"}), {"BF_GUARDS_RULELOG": str(self.log)})
        self.assertIn('"deny"', out)
        self.assertEqual(err, "")
        self.assertEqual(self.rows(), [{"ts": "2026-01-02T12:00:00+00:00", "guard": "context_guard", "rule": "diff",
                                        "tool": "Bash"}])

    def test_each_refusal_adds_a_row(self):
        env = {"BF_GUARDS_RULELOG": str(self.log)}
        self.run_main(self.hook("Bash", {"command": "gh pr diff 1"}), env)
        self.run_main(self.hook("Read", {"file_path": self.file("shot.png", 1)}), env)
        self.assertEqual([(row["rule"], row["tool"]) for row in self.rows()], [("diff", "Bash"), ("image", "Read")])

    def test_pair_a_call_that_passes_writes_no_row(self):
        self.run_main(self.hook("Bash", {"command": "gh pr diff 1 --name-only"}), {"BF_GUARDS_RULELOG": str(self.log)})
        self.assertFalse(self.log.exists())

    def test_unset_or_empty_it_writes_nothing_and_says_nothing(self):
        for env in ({}, {"BF_GUARDS_RULELOG": ""}):
            with self.subTest(env=env):
                out, err = self.run_main(self.hook("Bash", {"command": "gh pr diff 1"}), env)
                self.assertIn('"deny"', out)
                self.assertEqual(err, "")
                self.assertEqual(sorted(path.name for path in self.tmp.iterdir()), [])

    def test_a_log_that_cannot_be_written_leaves_the_answer_as_it_is(self):
        call = self.hook("Bash", {"command": "gh pr diff 1"})
        good, _ = self.run_main(call)
        out, err = self.run_main(call, {"BF_GUARDS_RULELOG": str(self.tmp / "gone" / "refusals.jsonl")})
        self.assertEqual(out, good)
        self.assertIn("context guard: the refusal was not logged", err)
        self.assertEqual(err.count("\n"), 1)


class TheConfig(InAFolder):
    """`.claude/guards.json`, section `context_guard`, read from `$CLAUDE_PROJECT_DIR`.
    ⚠️ **It can only tighten the guard**: a lower limit moves its rule's threshold,
    but a raise is ignored, as a value the guard cannot use is, and so is an
    exemption: only the caller of refusal() exempts a folder. One file write, the
    agent's own too, must not loosen the guard."""

    def setUp(self):
        super().setUp()
        (self.tmp / ".claude").mkdir()
        self.home = self.tmp / "home"
        self.home.mkdir()

    def write_config(self, text: str | bytes) -> None:
        path = self.tmp / ".claude" / "guards.json"
        if isinstance(text, bytes):
            path.write_bytes(text)
        else:
            path.write_text(text, encoding="utf-8")

    def configure(self, **section) -> None:
        self.write_config(json.dumps({"context_guard": section}))

    def loaded(self, environ: dict | None = None) -> dict:
        with mock.patch.dict(os.environ, {"HOME": str(self.home), **(environ or {})}):
            return g.load_config(str(self.tmp))

    def call(self, kind: str, what: str) -> dict:
        if kind == "Bash":
            return self.hook("Bash", {"command": what})
        count = int(re.sub(r"\D", "", what))
        return self.hook("Read", {"file_path": self.file(what, count)})

    def test_no_file_is_the_defaults(self):
        self.assertEqual(self.loaded(), g.LIMITS)

    def test_the_defaults(self):
        self.assertEqual(g.LIMITS, {"max_lines": 300, "max_source": 60, "max_program": 600, "max_text": 5,
                                    "max_scratch": 60, "max_memory": 20, "max_edit": 20})

    # (key, a lower value, a call refused under it, a call it lets pass)
    LOWERS = [
        ("max_source", 10, ("Read", "s11.py"), ("Read", "s10.py")),
        ("max_lines", 50, ("Read", "t51.txt"), ("Read", "t50.txt")),
        ("max_program", 100, ("Bash", f'python3 -c "{inline(101)}"'), ("Bash", f'python3 -c "{inline(100)}"')),
        ("max_text", 2, ("Bash", heredoc("cat > x.md", 3)), ("Bash", heredoc("cat > x.md", 2))),
    ]

    def test_a_lower_limit_moves_its_rule(self):
        for key, value, refused, passes in self.LOWERS:
            with self.subTest(key=key, value=value):
                self.configure(**{key: value})
                settings = self.loaded()
                self.assertIsNotNone(g.refusal(self.call(*refused), settings), f"{refused} passed")
                self.assertIsNone(g.refusal(self.call(*passes), settings), f"{passes} was refused")

    # (key, a raised value, a call the default refuses)
    RAISES = [
        ("max_source", 120, ("Read", "s61.py")),
        ("max_lines", 1000, ("Read", "t301.txt")),
        ("max_program", 1000, ("Bash", f'python3 -c "{inline(601)}"')),
        ("max_text", 30, ("Bash", heredoc("cat > x.md", 6))),
    ]

    def test_a_raised_limit_changes_nothing(self):
        for key, value, refused in self.RAISES:
            with self.subTest(key=key, value=value):
                self.configure(**{key: value})
                settings = self.loaded()
                self.assertEqual(settings, g.LIMITS)
                self.assertIsNotNone(g.refusal(self.call(*refused), settings), f"{refused} passed")

    def test_pair_one_over_a_default_is_ignored_and_one_under_it_applies(self):
        for key, default in g.LIMITS.items():
            with self.subTest(key=key):
                self.configure(**{key: default + 1})
                self.assertEqual(self.loaded()[key], default)
                self.configure(**{key: default - 1})
                self.assertEqual(self.loaded()[key], default - 1)

    def test_a_raise_does_not_cost_a_lower_one(self):
        self.configure(max_source=500, max_lines=50)
        self.assertEqual(self.loaded(), {**g.LIMITS, "max_lines": 50})

    def test_the_moved_limit_is_the_one_the_refusal_names(self):
        self.configure(max_source=10)
        found = g.refusal(self.hook("Read", {"file_path": self.file("s11.py", 11)}), self.loaded())
        self.assertIn("over 10 lines", found[1])

    def test_the_write_sizes_move_down_in_the_folders_a_caller_exempts(self):
        self.configure(max_scratch=5, max_memory=3, max_edit=2)
        settings = self.loaded()
        folders = {"scratchpads": (str(self.tmp / "claude-1"),), "memories": (str(self.tmp / "projects"),)}
        scratch = self.tmp / "claude-1" / "p" / "s1" / "scratchpad"
        memory = self.tmp / "projects" / "p" / "memory"
        cases = [("Write", {"file_path": str(scratch / "a.md"), "content": lines_of(5)}, None),
                 ("Write", {"file_path": str(scratch / "a.md"), "content": lines_of(6)}, "write"),
                 ("Write", {"file_path": str(memory / "a.md"), "content": lines_of(3)}, None),
                 ("Write", {"file_path": str(memory / "a.md"), "content": lines_of(4)}, "write"),
                 ("Edit", {"file_path": str(scratch / "a.md"), "old_string": "a\n", "new_string": "b\n"}, None),
                 ("Edit", {"file_path": str(memory / "a.md"), "old_string": "a\n", "new_string": "b\nc\n"}, "write")]
        for tool, tool_input, rule in cases:
            with self.subTest(tool=tool, tool_input=tool_input):
                found = g.refusal(self.hook(tool, tool_input), settings, **folders)
                self.assertEqual(found and found[0], rule)

    def test_an_exemption_in_the_config_changes_nothing(self):
        """⚠️ Through the hook: "scratchpad": true and "memory": true exempt no folder,
        so a short Write in the session's own scratchpad, or a new memory file, is refused."""
        self.configure(scratchpad=True, memory=True)
        self.assertEqual(self.loaded(), g.LIMITS)
        environ = {"CLAUDE_CODE_TMPDIR": str(self.tmp / "t"), "HOME": str(self.home)}
        scratch = Path(claude_tmp.own_root(environ)) / "p" / "s1" / "scratchpad"
        memory = self.home / ".claude" / "projects" / "p" / "memory"
        for path in (scratch / "a.md", memory / "a.md"):
            with self.subTest(path=path):
                out, _ = self.run_main(self.hook("Write", {"file_path": str(path), "content": "x\n"}), environ)
                self.assertIn('"deny"', out)

    UNUSABLE = {
        "an empty file": "",
        "an empty object": "{}",
        "broken JSON": '{"context_guard": {"max_source": 10',
        "JSON that is not an object": "[10]",
        "null": "null",
        "a section that is not an object": '{"context_guard": [10]}',
        "a limit given as a string": '{"context_guard": {"max_source": "10"}}',
        "a limit given as a fraction": '{"context_guard": {"max_source": 10.5}}',
        "a limit given as true": '{"context_guard": {"max_source": true}}',
        "a negative limit": '{"context_guard": {"max_source": -1}}',
        "the limit in another guard's section": '{"push_guard": {"max_source": 10}}',
        "Latin-1 bytes": b'{"context_guard": {"max_source": 10, "x": "\xe6\xf8\xe5"}}',
        "nesting too deep to parse": "[" * 100_000 + "]" * 100_000,
    }

    def test_a_config_it_cannot_use_keeps_the_default(self):
        for label, text in self.UNUSABLE.items():
            with self.subTest(config=label):
                self.write_config(text)
                self.assertEqual(self.loaded(), g.LIMITS)

    def test_a_bad_value_does_not_cost_the_good_one(self):
        self.configure(max_source="10", max_lines=50)
        self.assertEqual(self.loaded(), {**g.LIMITS, "max_lines": 50})

    def test_pair_zero_is_a_limit(self):
        self.configure(max_text=0)
        settings = self.loaded()
        self.assertEqual(settings["max_text"], 0)
        self.assertIsNotNone(g.refusal(self.hook("Bash", {"command": heredoc("cat > x.md", 1)}), settings))

    def test_a_config_saved_as_utf16_or_utf32_is_read(self):
        for encoding in ("utf-16", "utf-32"):
            with self.subTest(encoding=encoding):
                self.write_config(json.dumps({"context_guard": {"max_source": 10}}).encode(encoding))
                self.assertEqual(self.loaded()["max_source"], 10)


class WhereTheConfigIsRead(InAFolder):
    """Through the hook as the harness runs it: from `$CLAUDE_PROJECT_DIR`, else the hook's own folder."""

    def setUp(self):
        super().setUp()
        self.project = self.tmp / "a project"
        (self.project / ".claude").mkdir(parents=True)
        (self.project / ".claude" / "guards.json").write_text(json.dumps({"context_guard": {"max_lines": 10}}),
                                                              encoding="utf-8")
        self.elsewhere = self.tmp / "elsewhere"
        self.elsewhere.mkdir()
        self.file("eleven.txt", 11)

    def decide(self, process_cwd: Path, project: Path | None) -> dict | None:
        payload = self.hook("Read", {"file_path": str(self.tmp / "eleven.txt")})
        return answer_of(run_guard(payload, guard=GUARD, cwd=process_cwd, project=project))

    def test_from_the_project_the_harness_names(self):
        self.assertIsNotNone(self.decide(self.elsewhere, self.project))

    def test_from_the_hook_s_own_folder_when_the_harness_names_none(self):
        self.assertIsNotNone(self.decide(self.project, None))
        self.assertIsNone(self.decide(self.elsewhere, None))


class AsTheHarnessRunsIt(InAFolder):
    """The script by path, from another folder, with its readers beside it or not."""

    def setUp(self):
        super().setUp()
        self.elsewhere = self.tmp / "elsewhere"
        self.elsewhere.mkdir()
        self.payload = self.hook("Bash", {"command": "gh pr diff 1"})

    def test_it_refuses_end_to_end(self):
        answer = answer_of(run_guard(self.payload, guard=GUARD, cwd=self.elsewhere, project=self.elsewhere))
        self.assertEqual(answer and answer["permissionDecision"], "deny")

    def test_under_isolated_python_it_still_finds_its_readers(self):
        """`python3 -I` puts no script folder on the path; the guard finds its readers beside itself."""
        answer = answer_of(run_guard(self.payload, guard=GUARD, cwd=self.elsewhere, project=self.elsewhere,
                                     flags=("-I",)))
        self.assertEqual(answer and answer["permissionDecision"], "deny")

    def copied(self, *names: str) -> Path:
        """A folder holding copies of these guards/ files, as an install puts them."""
        folder = self.tmp / "hooks"
        folder.mkdir()
        for name in names:
            shutil.copy(GUARD.parent / name, folder / name)
        return folder / "context_guard.py"

    def test_without_its_reader_beside_it_it_allows_and_says_so(self):
        """⚠️ A guard copied without shellparse.py must not block every call."""
        done = run_guard(self.payload, guard=self.copied("context_guard.py"), cwd=self.elsewhere,
                         project=self.elsewhere)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)
        self.assertIn("shellparse.py", done.stderr)

    def test_pair_with_its_reader_and_nothing_else_it_refuses(self):
        """The hook needs only shellparse.py: claude_tmp.py is for a caller that exempts a scratchpad."""
        answer = answer_of(run_guard(self.payload, guard=self.copied("context_guard.py", "shellparse.py"),
                                     cwd=self.elsewhere, project=self.elsewhere))
        self.assertEqual(answer and answer["permissionDecision"], "deny")

    def test_a_named_pipe_is_not_read(self):
        """⚠️ Opening a named pipe waits for a writer, and a device such as /dev/zero never
        ends: only a regular file is counted, so neither can hang the hook (self-review).
        Through the hook process, so a regression fails at the time limit, not forever."""
        for name in ("pipe.txt", "pipe.py"):
            os.mkfifo(self.tmp / name)
        for tool, tool_input in (("Bash", {"command": "cat pipe.txt"}), ("Bash", {"command": "sed -n 1,500p pipe.py"}),
                                 ("Read", {"file_path": str(self.tmp / "pipe.py")})):
            with self.subTest(tool=tool, tool_input=tool_input):
                done = run_guard(self.hook(tool, tool_input), guard=GUARD, cwd=self.elsewhere, project=self.elsewhere)
                self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)

    def test_the_rule_log_end_to_end(self):
        log = self.tmp / "refusals.jsonl"
        done = run_guard(self.payload, guard=GUARD, cwd=self.elsewhere, project=self.elsewhere,
                         env={"BF_GUARDS_RULELOG": str(log)})
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        row = json.loads(log.read_text(encoding="utf-8"))
        self.assertRegex(row.pop("ts"), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$")
        self.assertEqual(row, {"guard": "context_guard", "rule": "diff", "tool": "Bash"})


class TheModule(unittest.TestCase):
    def test_it_has_a_version(self):
        self.assertRegex(getattr(g, "__version__", ""), r"^\d+\.\d+\.\d+$")

    @unittest.skipUnless(hasattr(sys, "stdlib_module_names"), "Python 3.10 or newer names the standard library")
    def test_it_imports_only_the_standard_library_and_its_reader(self):
        tree = ast.parse(GUARD.read_text(encoding="utf-8"))
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split(".")[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom) and node.module and node.level == 0}
        self.assertIn("shellparse", imported)
        self.assertEqual(sorted(imported - set(sys.stdlib_module_names) - {"__future__", "shellparse"}), [])

    def test_it_carries_no_rule_id(self):
        self.assertIsNone(re.search(r"\[r:", GUARD.read_text(encoding="utf-8")))


def context_guard_section() -> str:
    """The guard's page, which holds what the README's context_guard section held."""
    return PAGE.read_text(encoding="utf-8")


def listing(section: str, intro: str) -> str:
    """The list after `intro` on the page, up to its first blank line after it."""
    if intro + "\n" not in section:
        raise AssertionError(f"the section has no {intro!r} list")
    return section.split(intro + "\n", 1)[1].lstrip("\n").split("\n\n", 1)[0]


def commands_in(text: str) -> list[str]:
    """Each `code span` that reads as a Bash call: two words or more, the first a lower-case program name."""
    spans = [" ".join(span.split()) for span in re.findall(r"`([^`]+)`", text)]
    return [span for span in spans if len(span.split()) > 1 and re.fullmatch(r"[a-z][\w.-]*", span.split()[0])]


def blocks(text: str, language: str) -> list[str]:
    return re.findall(rf"```{language}\n(.*?)```", text, re.DOTALL)


TOOLS = ("Bash", "Read", "Write", "Edit", "MultiEdit", "NotebookEdit")

# Each known limit the review of the move found: (what the page's "These are allowed
# today" says, a call that shows it, allowed today; None for one no Bash call shows). The
# folder holds app.py (120 lines).
GAPS = {
    "`gh api repos/OWNER/REPO/pulls/5 -H'Accept: application/vnd.github.diff'`":
        "gh api repos/OWNER/REPO/pulls/5 -H'Accept: application/vnd.github.diff'",
    "`gh api repos/OWNER/REPO/commits/abc --jq .files`": "gh api repos/OWNER/REPO/commits/abc --jq .files",
    "`bash -o pipefail -c '...'`": f"bash -o pipefail -c '{'x' * 700}'",
    "`tail -qn 500 app.py`": "tail -qn 500 app.py",
    "`head -vn 500 app.py`": "head -vn 500 app.py",
    "a `BF_GUARDS_RULELOG` that is a named pipe": None,
    "`node -p '...'`": f"node -p '{'x' * 700}'",
    "`node --print '...'`": f"node --print '{'x' * 700}'",
    "`gh api repos/OWNER/REPO/compare/a...b --jq .files`": "gh api repos/OWNER/REPO/compare/a...b --jq .files",
}


class ThePage(InAFolder):
    """⚠️ The guard's page is how a stranger installs it by hand, so its snippets are run here
    as written, and each command its lists name is answered as the list says.
    The folder holds the files those commands name."""

    FILES = {"app.py": 120, "big.log": 1000}

    def setUp(self):
        super().setUp()
        self.project = self.tmp / "a project"
        (self.project / ".claude").mkdir(parents=True)
        self.elsewhere = self.tmp / "elsewhere"
        self.elsewhere.mkdir()

    def hook_entry(self) -> tuple[str, dict]:
        for block in blocks(context_guard_section(), "json"):
            data = json.loads(block)
            for group in data.get("hooks", {}).get("PreToolUse", []):
                for hook in group.get("hooks", []):
                    if "context_guard.py" in hook.get("command", ""):
                        return group.get("matcher", ""), hook
        self.fail("docs/context_guard.md has no ```json block with a PreToolUse hook running "
                  "context_guard.py")

    def install_as_the_page_says(self) -> None:
        """Copy each guards/ file the install steps name into .claude/hooks/."""
        steps = context_guard_section().split("\n## Install by hand\n", 1)[1].split("\n## ", 1)[0]
        named = sorted(set(re.findall(r"`guards/([\w.]+\.py)`", steps)))
        self.assertEqual(named, ["context_guard.py", "shellparse.py"])
        target = self.project / ".claude" / "hooks"
        target.mkdir(parents=True, exist_ok=True)
        for name in named:
            shutil.copy(GUARD.parent / name, target / name)

    def run_entry(self, command: str) -> subprocess.CompletedProcess:
        _, hook = self.hook_entry()
        env = {key: value for key, value in os.environ.items() if key != "BF_GUARDS_RULELOG"}
        env["CLAUDE_PROJECT_DIR"] = str(self.project)
        payload = self.hook("Bash", {"command": command})
        return subprocess.run(["bash", "-c", hook["command"]], input=json.dumps(payload), cwd=self.elsewhere,
                              env=env, capture_output=True, text=True, timeout=LIMIT, check=False)

    def test_the_hook_entry_fires_on_each_tool_it_guards_with_a_timeout(self):
        matcher, hook = self.hook_entry()
        for tool in TOOLS:
            self.assertTrue(re.fullmatch(matcher, tool), f"matcher {matcher!r} does not match {tool}")
        self.assertFalse(re.fullmatch(matcher, "Grep"), f"matcher {matcher!r} matches Grep, which it never refuses")
        self.assertGreater(hook.get("timeout", 0), 0, "the harness needs a timeout to stop a stuck hook")

    def test_the_hook_entry_pasted_as_written_refuses(self):
        self.install_as_the_page_says()
        answer = answer_of(self.run_entry("gh pr diff 5"))
        self.assertEqual(answer and answer["permissionDecision"], "deny")
        self.assertIsNone(answer_of(self.run_entry("gh pr diff 5 --name-only")))

    def test_a_missing_copy_never_blocks_every_call(self):
        """⚠️ Exit 2 from a PreToolUse hook blocks the call, and `python3` exits
        2 on a missing script: with the file moved, every call would stop."""
        done = self.run_entry("ls")
        self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)

    def test_each_command_it_says_it_allows_is_allowed(self):
        """⚠️ Both lists are claims about the code: what it allows on purpose, and
        what it does not catch yet. A change to a rule fails here until the page says so."""
        section = context_guard_section()
        for intro in ("It allows:", "These are allowed today:"):
            commands = commands_in(listing(section, intro))
            self.assertTrue(commands, f"the page lists no command after {intro!r}")
            for command in commands:
                with self.subTest(intro=intro, command=command):
                    self.assertPasses("Bash", {"command": command})

    def test_the_near_misses_are_named(self):
        """A full diff's near miss, a short source read, and a path that only holds the word patch."""
        allowed = commands_in(listing(context_guard_section(), "It allows:"))
        self.assertIn("gh pr diff 5 --name-only", allowed)
        self.assertIn("sed -n 1,40p app.py", allowed)
        self.assertIn("gh api repos/OWNER/REPO/contents/docs/patch-notes.md", allowed)

    def test_the_config_example_is_one_the_guard_reads(self):
        examples = [block for block in blocks(context_guard_section(), "json") if '"context_guard"' in block]
        self.assertEqual(len(examples), 1, "the context_guard section should hold one guards.json example")
        section = json.loads(examples[0])["context_guard"]
        self.assertTrue(section, "the example sets nothing")
        (self.project / ".claude" / "guards.json").write_text(examples[0], encoding="utf-8")
        settings = g.load_config(str(self.project))
        for key, value in section.items():
            with self.subTest(key=key):
                self.assertIn(key, g.LIMITS, "the example sets a key the guard does not read")
                self.assertLess(value, g.LIMITS[key], "the example raises a limit, which the guard ignores")
                self.assertEqual(settings[key], value)

    def test_each_limit_and_the_rule_log_are_named(self):
        section = context_guard_section()
        for key in (*g.LIMITS, "BF_GUARDS_RULELOG"):
            self.assertIn(f"`{key}`", section)

    def test_a_caller_s_exemption_is_named_and_the_config_s_is_not(self):
        section = context_guard_section()
        for name in ("refusal(", "scratchpads", "memories", "claude_tmp"):
            self.assertIn(name, section)
        for name in ('"scratchpad"', '"memory"'):
            self.assertNotIn(name, section)

    def test_each_known_limit_of_the_review_is_named_and_allowed_through_the_hook(self):
        """⚠️ What the review of the move found the guard misses, the guard it was moved from
        too. Each must be named before the repo goes public, and each is still allowed: a fix
        fails here until the page drops it. Through main(), as the harness runs it."""
        named = " ".join(listing(context_guard_section(), "These are allowed today:").split())
        for phrase, command in GAPS.items():
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, named, "the page's list does not name this gap")
                if command is not None:
                    out, _ = self.run_main(self.hook("Bash", {"command": command}))
                    self.assertEqual(out, "", f"{command!r} is refused: drop it from the page's list")


if __name__ == "__main__":
    unittest.main()
