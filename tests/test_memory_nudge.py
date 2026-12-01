"""guards/memory_nudge.py: the first write of a memory file in a session is
denied once, to ask whether a gate in code could do the memory's job instead.
The second write of that file passes, and so does a write whose text holds the
marker line. It never blocks work because of its own trouble.

    python3 -m unittest discover -s tests

⚠️ **Both directions, because either alone is a nudge that does not nudge.** A
hook that never denies asks nothing. A hook that denies every write, or the
same file twice, gets switched off, and then it asks nothing either.

A temp home, a temp state file and a temp project; nothing under the real
`~/.claude` is read or written. Stdlib only, like the guard.
"""

from __future__ import annotations

import ast
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "guards" / "memory_nudge.py"
README = ROOT / "README.md"

sys.path.insert(0, str(GUARD.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))  # support.py
import memory_nudge as m  # noqa: E402
from support import LIMIT, UNSET, answer_of, run_guard  # noqa: E402

NOW = datetime(2026, 1, 2, 12, 0, 0, 123456, tzinfo=timezone.utc)
DEFAULT = "Deterministic:"


class Nudged(unittest.TestCase):
    """main() on one hook input, with a temp home, a temp state file and a temp
    project (its folder name holds a space). No rule log unless a test names one."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.tmp = Path(scratch.name)
        self.home = self.tmp / "home"
        self.state = self.tmp / "memory-nudge.json"
        self.project = self.tmp / "a project"
        (self.project / ".claude").mkdir(parents=True)
        self.memory = self.home / ".claude" / "projects" / "-home-x-repo" / "memory"
        self.log = self.tmp / "refusals.jsonl"

    def configure(self, text) -> None:
        """The project's .claude/guards.json: a dict is written as JSON, a str as it is."""
        if not isinstance(text, str):
            text = json.dumps(text)
        (self.project / ".claude" / "guards.json").write_text(text, encoding="utf-8")

    def run_raw(self, text: str, env: dict | None = None) -> tuple[str, str]:
        """(stdout, stderr) of main() on one input."""
        stdout, stderr = io.StringIO(), io.StringIO()
        environ = {key: value for key, value in os.environ.items() if key not in UNSET}
        environ["CLAUDE_PROJECT_DIR"] = str(self.project)
        environ.update(env or {})
        with mock.patch.dict(os.environ, environ, clear=True):
            code = m.main(io.StringIO(text), stdout, stderr, home=self.home, state=self.state, now=lambda: NOW)
        self.assertEqual(code, 0, "a hook that exits non-zero is an error to the harness")
        return stdout.getvalue(), stderr.getvalue()

    def payload(self, tool: str, tool_input: dict, session: str = "s1") -> dict:
        return {"session_id": session, "transcript_path": str(self.tmp / "t.jsonl"), "cwd": str(self.tmp),
                "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input}

    def call(self, tool: str, tool_input: dict, session: str = "s1", env: dict | None = None) -> tuple[str, str]:
        return self.run_raw(json.dumps(self.payload(tool, tool_input, session)), env)

    def write(self, name: str, content: str = "a fact\n", session: str = "s1", env: dict | None = None):
        return self.call("Write", {"file_path": str(self.memory / name), "content": content}, session, env)

    def edit(self, name: str, new: str = "b", session: str = "s1"):
        return self.call("Edit", {"file_path": str(self.memory / name), "old_string": "a", "new_string": new}, session)

    def bash(self, command: str, session: str = "s1"):
        return self.call("Bash", {"command": command}, session)

    def on_disk(self, name: str, text: str) -> None:
        self.memory.mkdir(parents=True, exist_ok=True)
        (self.memory / name).write_text(text, encoding="utf-8")

    def reason(self, result: tuple[str, str]) -> str:
        self.assertNotEqual(result[0], "", f"no denial to read a reason from; stderr: {result[1]!r}")
        return json.loads(result[0])["hookSpecificOutput"]["permissionDecisionReason"]

    def assertDenied(self, result: tuple[str, str], what: str) -> None:
        out, err = result
        self.assertNotEqual(out, "", f"expected a denial of {what}; stderr: {err!r}")
        answer = json.loads(out)["hookSpecificOutput"]
        self.assertEqual((answer["hookEventName"], answer["permissionDecision"]), ("PreToolUse", "deny"), what)
        self.assertEqual(err, "", f"a denial writes nothing on stderr: {what}")

    def assertPassed(self, result: tuple[str, str], what: str) -> None:
        out, err = result
        self.assertEqual(out, "", f"expected {what} to pass, got {out!r}")
        self.assertEqual(err, "", f"{what} passed but said something on stderr")


class FirstWrite(Nudged):
    """The core: one denial per file and session, then the write goes through."""

    def test_pair_the_first_write_is_denied_the_second_passes(self):
        self.assertDenied(self.write("lesson.md"), "the first write of lesson.md")
        self.assertPassed(self.write("lesson.md"), "the second write of the same file")

    def test_a_third_write_passes_too(self):
        self.write("lesson.md")
        self.write("lesson.md")
        self.assertPassed(self.write("lesson.md"), "the third write of the same file")

    def test_another_file_in_the_same_session_is_denied(self):
        self.write("lesson.md")
        self.assertDenied(self.write("other.md"), "a second memory file")

    def test_the_same_file_in_another_session_is_denied(self):
        self.write("lesson.md", session="s1")
        self.assertDenied(self.write("lesson.md", session="s2"), "the same file in a new session")

    def test_pair_an_edit_is_denied_once(self):
        self.assertDenied(self.edit("lesson.md"), "the first edit")
        self.assertPassed(self.edit("lesson.md"), "the second edit")

    def test_a_write_then_an_edit_of_the_same_file_passes(self):
        self.write("lesson.md")
        self.assertPassed(self.edit("lesson.md"), "an edit after a denied write of the same file")

    def test_a_unicode_name_is_a_memory_too(self):
        self.assertDenied(self.write("læring-ü.md"), "a memory with a unicode name")
        self.assertPassed(self.write("læring-ü.md"), "its second write")


class TheReason(Nudged):
    """What the denial says: the question, the marker, and how to turn it off."""

    def test_it_asks_for_a_gate_in_code_and_names_the_marker(self):
        reason = self.reason(self.write("lesson.md"))
        self.assertTrue(reason.startswith("memory nudge: "), reason)
        self.assertIn("gate in code", reason)
        self.assertIn(f"{DEFAULT} no (", reason)
        self.assertNotIn("\n", reason)

    def test_it_says_how_to_turn_it_off(self):
        reason = self.reason(self.write("lesson.md"))
        self.assertIn("turn", reason)
        self.assertIn("/hooks", reason)


class TheMarker(Nudged):
    """A write passes at once when its new text holds a line that starts with the marker."""

    def test_pair_a_marker_line_passes_at_once_mid_line_is_denied(self):
        self.assertPassed(self.write("a.md", f"---\nname: x\n---\n\nA fact.\n\n{DEFAULT} no (a one-off)\n"),
                          "a write with a marker line")
        self.assertDenied(self.write("b.md", f"A fact. See the {DEFAULT} idea.\n"),
                          "a write that only names the marker mid-line")

    def test_a_bold_or_listed_marker_line_passes(self):
        for name, text in (("bold.md", f"A fact.\n**{DEFAULT}** a check\n"),
                           ("list.md", f"A fact.\n- {DEFAULT} a check\n"),
                           ("quote.md", f"A fact.\n> {DEFAULT} a check\n")):
            with self.subTest(text=text):
                self.assertPassed(self.write(name, text), f"a write with {text!r}")

    def test_an_edit_whose_new_text_has_the_line_passes(self):
        self.assertPassed(self.edit("lesson.md", f"a\n\n{DEFAULT} a check\n"), "an edit adding a marker line")

    def test_pair_an_edit_passes_on_the_marker_on_disk_and_is_denied_without(self):
        self.on_disk("has.md", f"A fact.\n\n{DEFAULT} no (a one-off)\n")
        self.on_disk("lacks.md", "A fact.\n")
        self.assertPassed(self.edit("has.md"), "an edit of a memory that has a marker line")
        self.assertDenied(self.edit("lacks.md"), "an edit of a memory with no marker line")

    def test_a_marker_in_a_file_that_is_not_utf_8_is_found(self):
        self.memory.mkdir(parents=True)
        (self.memory / "latin.md").write_bytes(f"Caf\xe9 fact.\n{DEFAULT} a check\n".encode("latin-1"))
        self.assertPassed(self.edit("latin.md"), "an edit of a Latin-1 memory that has a marker line")

    def test_an_edit_of_a_file_that_is_no_memory_does_not_read_it(self):
        """Only a memory file is read: an Edit elsewhere never opens its file."""
        path = self.tmp / "big.md"
        path.write_text("x\n")
        with mock.patch.object(Path, "read_text", side_effect=AssertionError("read a file that is no memory")):
            self.assertPassed(self.call("Edit", {"file_path": str(path), "old_string": "x", "new_string": "y"}),
                              "an edit of a file that is no memory")

    def test_an_edit_that_removes_the_marker_line_is_denied(self):
        """The file as it will be is what counts, not the file as it was."""
        self.on_disk("lesson.md", f"A fact.\n{DEFAULT} no (a one-off)\n")
        edit = {"file_path": str(self.memory / "lesson.md"), "old_string": f"{DEFAULT} no (a one-off)\n",
                "new_string": ""}
        self.assertDenied(self.call("Edit", edit), "an edit that drops the marker line")

    def test_an_edit_of_every_marker_line_is_read_as_it_will_be(self):
        self.on_disk("lesson.md", f"{DEFAULT} a\nA fact.\n{DEFAULT} a\n")
        edit = {"file_path": str(self.memory / "lesson.md"), "old_string": f"{DEFAULT} a\n", "new_string": "",
                "replace_all": True}
        self.assertDenied(self.call("Edit", edit), "an edit that drops every marker line")

    def test_a_write_over_a_file_that_has_the_line_is_denied(self):
        self.on_disk("lesson.md", f"{DEFAULT} a check\n")
        self.assertDenied(self.write("lesson.md", "a new text\n"), "a Write that replaces the marker line")

    def test_a_named_pipe_is_not_read(self):
        """⚠️ Opening a named pipe waits for a writer. Through the hook process, so a
        regression fails at the time limit, not forever."""
        self.memory.mkdir(parents=True)
        os.mkfifo(self.memory / "pipe.md")
        payload = self.payload("Edit", {"file_path": str(self.memory / "pipe.md"), "old_string": "a",
                                        "new_string": "b"})
        done = run_guard(payload, guard=GUARD, cwd=self.tmp, project=self.project,
                         env={"HOME": str(self.home), "TMPDIR": str(self.tmp)})
        self.assertEqual(done.returncode, 0, done.stderr)


class NotMemory(Nudged):
    """Only ~/.claude/projects/<one folder>/memory/<name>.md, not the index."""

    def test_the_index_passes(self):
        self.assertPassed(self.write("MEMORY.md"), "the index MEMORY.md")

    def test_a_file_beside_memory_passes(self):
        path = self.home / ".claude" / "projects" / "-home-x-repo" / "notes.md"
        self.assertPassed(self.call("Write", {"file_path": str(path), "content": "x"}), "a project file")

    def test_a_file_in_another_folder_of_a_project_passes(self):
        path = self.home / ".claude" / "projects" / "-home-x-repo" / "notes" / "a.md"
        self.assertPassed(self.call("Write", {"file_path": str(path), "content": "x"}), "projects/x/notes/a.md")

    def test_a_non_md_file_in_memory_passes(self):
        self.assertPassed(self.write("lesson.txt"), "a .txt file in the memory folder")

    def test_a_memory_folder_outside_claude_projects_passes(self):
        path = self.tmp / "repo" / "memory" / "a.md"
        self.assertPassed(self.call("Write", {"file_path": str(path), "content": "x"}), "repo/memory/a.md")

    def test_a_subfolder_of_memory_passes(self):
        self.assertPassed(self.write("old/lesson.md"), "a file in a subfolder of memory")

    def test_a_read_passes(self):
        self.assertPassed(self.call("Read", {"file_path": str(self.memory / "lesson.md")}), "a Read")


class Bash(Nudged):
    """A redirect or a tee that writes a memory file; the same file as a Write of it."""

    def test_pair_a_heredoc_into_a_memory_file_is_denied_once(self):
        command = f"cat > {self.memory}/lesson.md <<'EOF'\na fact\nEOF"
        self.assertDenied(self.bash(command), "a heredoc into a memory file")
        self.assertPassed(self.bash(command), "the same heredoc again")

    def test_tee_with_its_flags_is_denied(self):
        for flags in ("", "-a ", "-ai ", "--append "):
            with self.subTest(flags=flags):
                command = f"echo x | tee {flags}~/.claude/projects/-home-x-repo/memory/lesson.md"
                self.assertDenied(self.bash(command, session=f"tee {flags}"), command)

    def test_each_spelling_of_home_is_expanded(self):
        for home in ("~", "$HOME", "${HOME}"):
            with self.subTest(home=home):
                command = f'echo x > "{home}/.claude/projects/-home-x-repo/memory/lesson.md"'
                self.assertDenied(self.bash(command, session=home), command)

    def test_a_tilde_path_is_the_same_file_as_the_write(self):
        self.write("lesson.md")
        self.assertPassed(self.bash("echo x >> ~/.claude/projects/-home-x-repo/memory/lesson.md"),
                          "an append by ~ path after a denied Write of the same file")

    def test_two_spellings_of_one_file_are_one_file(self):
        self.call("Write", {"file_path": str(self.memory) + "//lesson.md", "content": "x"})
        self.assertPassed(self.bash(f"echo x >> {self.memory}/./lesson.md"),
                          "a Bash write of the same file, spelled another way")

    def test_a_read_of_a_memory_file_passes(self):
        self.assertPassed(self.bash("cat ~/.claude/projects/-home-x-repo/memory/lesson.md"), "a cat that only reads")

    def test_a_redirect_into_the_index_passes(self):
        self.assertPassed(self.bash("echo '- [x](x.md)' >> ~/.claude/projects/-home-x-repo/memory/MEMORY.md"),
                          "an append to MEMORY.md")

    def test_a_heredoc_with_a_marker_line_passes(self):
        command = f"cat > {self.memory}/lesson.md <<'EOF'\na fact\n{DEFAULT} a check\nEOF"
        self.assertPassed(self.bash(command), "a heredoc with a marker line")

    def test_pair_tee_as_a_word_is_no_write_tee_as_the_program_is(self):
        self.assertPassed(self.bash("grep tee ~/.claude/projects/-home-x-repo/memory/lesson.md"),
                          "a grep for the word tee in a memory")
        self.assertDenied(self.bash("grep x a.txt | tee ~/.claude/projects/-home-x-repo/memory/lesson.md"),
                          "a grep piped into tee")

    def test_a_heredoc_body_that_names_a_write_is_text(self):
        command = f"cat > {self.tmp}/save.sh <<'EOF'\necho x > ~/.claude/projects/-home-x-repo/memory/lesson.md\nEOF"
        self.assertPassed(self.bash(command), "a script that only mentions a memory write, saved elsewhere")

    def test_a_redirect_in_quoted_text_is_no_write(self):
        self.assertPassed(self.bash('echo "x > ~/.claude/projects/-home-x-repo/memory/lesson.md"'),
                          "a > inside a quoted string")

    def test_tee_behind_sudo_a_shell_word_or_by_its_path_is_a_write(self):
        for command in ("echo x | sudo tee -a ~/.claude/projects/-home-x-repo/memory/lesson.md",
                        "echo x | { tee ~/.claude/projects/-home-x-repo/memory/lesson.md; }",
                        "echo x | /usr/bin/tee ~/.claude/projects/-home-x-repo/memory/lesson.md"):
            with self.subTest(command=command):
                self.assertDenied(self.bash(command, session=command), command)

    def test_a_quoted_path_with_a_space_is_a_write(self):
        self.assertDenied(self.bash('echo x > "$HOME/.claude/projects/-home-x-repo/memory/my note.md"'),
                          "a redirect to a quoted memory path with a space")

    def test_each_redirect_into_a_file_is_a_write(self):
        for op in (">", ">>", ">|", "&>", "1>"):
            with self.subTest(op=op):
                command = f"echo x {op} ~/.claude/projects/-home-x-repo/memory/lesson.md"
                self.assertDenied(self.bash(command, session=op), command)

    def test_a_bad_quote_passes_silently(self):
        """bash refuses such a call, so nothing is written."""
        self.assertPassed(self.bash("echo 'x > ~/.claude/projects/-home-x-repo/memory/lesson.md"), "a bad quote")

    def test_pair_a_dot_dot_path_is_the_memory_it_names(self):
        self.assertDenied(self.call("Write", {"file_path": f"{self.memory}/../memory/lesson.md", "content": "x"}),
                          "a Write through memory/../memory/")
        self.assertPassed(self.bash("echo x >> ~/.claude/projects/-home-x-repo/../-home-x-repo/memory/lesson.md"),
                          "a Bash write of the same file through another ..")


class TheConfig(Nudged):
    """The `memory_nudge` section of .claude/guards.json names the marker. A value it
    cannot use keeps the default; nothing in it turns the nudge off."""

    def test_pair_a_configured_marker_passes_and_the_default_then_does_not(self):
        self.configure({"memory_nudge": {"marker": "Gate:"}})
        self.assertPassed(self.write("a.md", "A fact.\nGate: a check\n"), "a write with the configured marker")
        self.assertDenied(self.write("b.md", f"A fact.\n{DEFAULT} a check\n"),
                          "a write with the default marker when another is configured")

    def test_the_refusal_names_the_configured_marker(self):
        self.configure({"memory_nudge": {"marker": "Gate:"}})
        reason = self.reason(self.write("a.md"))
        self.assertIn("Gate: no (", reason)
        self.assertNotIn(DEFAULT, reason)

    def test_pair_a_marker_is_text_not_a_pattern(self):
        self.configure({"memory_nudge": {"marker": "G.te:"}})
        self.assertPassed(self.write("a.md", "A fact.\nG.te: a check\n"), "a line with the marker as written")
        self.assertDenied(self.write("b.md", "A fact.\nGate: a check\n"), "a line the marker matches only as a pattern")

    def test_a_marker_it_cannot_use_keeps_the_default(self):
        for marker in ("", "   ", "-", "**", "> -", 7, None, True, ["Gate:"], {"text": "Gate:"}):
            with self.subTest(marker=marker):
                self.configure({"memory_nudge": {"marker": marker}})
                self.assertEqual(m.load_config(str(self.project)), DEFAULT)

    def test_a_file_it_cannot_use_keeps_the_default(self):
        for text in ("{not json", "[]", '"memory_nudge"', '{"memory_nudge": "Gate:"}', '{"memory_nudge": []}', "",
                     '{"other_guard": {"marker": "Gate:"}}'):
            with self.subTest(text=text):
                self.configure(text)
                self.assertEqual(m.load_config(str(self.project)), DEFAULT)

    def test_no_file_keeps_the_default(self):
        self.assertEqual(m.load_config(str(self.tmp / "no project")), DEFAULT)

    def test_a_bad_marker_still_denies_through_the_hook(self):
        for text in ('{"memory_nudge": {"marker": ""}}', "{not json",
                     '{"memory_nudge": {"enabled": false, "off": true, "marker": "-"}}'):
            with self.subTest(text=text):
                self.configure(text)
                result = self.write("lesson.md", "a fact\n- an item\n", session=text)
                self.assertDenied(result, f"a first write under {text}")
                self.assertIn(f"{DEFAULT} no (", self.reason(result))

    def test_the_marker_is_read_from_utf_16_too(self):
        (self.project / ".claude" / "guards.json").write_bytes(
            json.dumps({"memory_nudge": {"marker": "Gate:"}}).encode("utf-16"))
        self.assertEqual(m.load_config(str(self.project)), "Gate:")


class FailOpen(Nudged):
    """Its own trouble lets the write through, with one line on stderr."""

    def assertOpen(self, result: tuple[str, str], what: str) -> None:
        out, err = result
        self.assertEqual(out, "", f"{what} must let the write through")
        self.assertTrue(err.startswith("memory nudge: "), f"{what}: {err!r}")
        self.assertEqual(err.count("\n"), 1, f"{what}: one line on stderr, got {err!r}")

    def test_broken_input_passes_with_one_line_on_stderr(self):
        for text in ("{not json", "", "[]", "null", json.dumps({"session_id": "s1", "tool_name": "Write"}),
                     json.dumps({"session_id": "s1", "tool_name": "Write", "tool_input": "x"})):
            with self.subTest(text=text):
                self.assertOpen(self.run_raw(text), f"input {text!r}")

    def test_an_unwritable_state_lets_the_write_through(self):
        (self.tmp / "a-file").write_text("")
        self.state = self.tmp / "a-file" / "memory-nudge.json"  # its folder is a file: no write
        self.assertOpen(self.write("lesson.md", env={"BF_GUARDS_RULELOG": str(self.log)}),
                        "a denial that cannot be remembered, which would deny forever")
        self.assertFalse(self.log.exists(), "no denial, no row")

    def test_a_broken_state_file_starts_over(self):
        self.state.write_text("{broken")
        self.assertDenied(self.write("lesson.md"), "the first write with a broken state file")
        self.assertPassed(self.write("lesson.md"), "the second write after the state was rewritten")

    def test_a_state_that_is_no_object_starts_over(self):
        self.state.write_text("[1, 2]")
        self.assertDenied(self.write("lesson.md"), "the first write with a list for a state")
        self.assertPassed(self.write("lesson.md"), "the second write")

    def test_a_failed_state_write_leaves_no_part_file(self):
        with mock.patch.object(os, "replace", side_effect=OSError("disk full")):
            self.assertOpen(self.write("lesson.md"), "a state write that fails")
        self.assertEqual([path.name for path in self.tmp.iterdir() if path.name.endswith(".part")], [])

    def test_a_planted_part_file_is_not_followed(self):
        target = self.tmp / "target"
        target.write_text("keep")
        for pid in range(os.getpid() - 2, os.getpid() + 3):
            Path(f"{self.state}.{pid}.part").symlink_to(target)
        self.assertDenied(self.write("lesson.md"), "a first write with planted links")
        self.assertEqual(target.read_text(), "keep", "the state write followed a planted link")

    def test_the_default_state_is_per_user_in_the_temp_folder(self):
        self.assertEqual(m.STATE, Path(tempfile.gettempdir()) / f"memory-nudge-{os.getuid()}.json")

    def test_its_own_error_lets_the_write_through(self):
        with mock.patch.object(m, "targets", side_effect=RuntimeError("a bug of its own")):
            result = self.write("lesson.md")
        self.assertOpen(result, "an error of its own")
        self.assertIn("a bug of its own", result[1])


class TheRuleLog(Nudged):
    """BF_GUARDS_RULELOG names a file: each denial appends one JSON row to it.
    Unset, nothing is written. A row that cannot be written never changes the answer."""

    def rows(self) -> list[dict]:
        """The log's rows; none when it was never written."""
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def test_a_denial_appends_one_row(self):
        self.assertDenied(self.write("lesson.md", env={"BF_GUARDS_RULELOG": str(self.log)}), "the first write")
        self.assertEqual(self.rows(), [{"ts": "2026-01-02T12:00:00+00:00", "guard": "memory_nudge", "rule": "memory",
                                        "tool": "Write"}])

    def test_pair_each_denial_adds_a_row_a_pass_none(self):
        env = {"BF_GUARDS_RULELOG": str(self.log)}
        self.write("lesson.md", env=env)
        self.write("lesson.md", env=env)
        self.call("Bash", {"command": "echo x > ~/.claude/projects/-home-x-repo/memory/b.md"}, env=env)
        self.assertEqual([row["tool"] for row in self.rows()], ["Write", "Bash"])

    def test_a_marker_line_writes_no_row(self):
        self.write("lesson.md", f"a fact\n{DEFAULT} a check\n", env={"BF_GUARDS_RULELOG": str(self.log)})
        self.assertFalse(self.log.exists())

    def test_unset_or_empty_it_writes_nothing_and_says_nothing(self):
        for value in (None, ""):
            with self.subTest(value=value):
                env = {} if value is None else {"BF_GUARDS_RULELOG": value}
                self.assertDenied(self.write("lesson.md", session=repr(value), env=env), "a first write")
                self.assertEqual(sorted(path.name for path in self.tmp.iterdir()),
                                 ["a project", "memory-nudge.json"])

    def test_the_answer_is_flushed_before_the_log_is_opened(self):
        """⚠️ A log that blocks (a named pipe, a slow mount) gets the hook killed at its
        timeout: an answer still in stdout's buffer then never reaches the harness."""

        class Buffered(io.StringIO):
            flushed = False

            def flush(self):
                self.flushed = True

        stdout = Buffered()
        seen = []
        with mock.patch.dict(os.environ, {"BF_GUARDS_RULELOG": str(self.log), "CLAUDE_PROJECT_DIR": str(self.project)}), \
                mock.patch.object(m, "log_refusal", side_effect=lambda *a: seen.append(stdout.flushed)):
            m.main(io.StringIO(json.dumps(self.payload("Write", {"file_path": str(self.memory / "a.md"),
                                                                  "content": "x"}))),
                   stdout, io.StringIO(), home=self.home, state=self.state, now=lambda: NOW)
        self.assertIn('"deny"', stdout.getvalue())
        self.assertEqual(seen, [True], "the log was opened before the answer was flushed")

    def test_a_log_that_cannot_be_written_leaves_the_answer_as_it_is(self):
        good = self.write("lesson.md", session="s1")
        out, err = self.write("lesson.md", session="s2", env={"BF_GUARDS_RULELOG": str(self.tmp / "gone" / "r.jsonl")})
        self.assertEqual(out, good[0])
        self.assertTrue(err.startswith("memory nudge: the refusal was not logged"), err)
        self.assertEqual(err.count("\n"), 1)


class AsTheHarnessRunsIt(Nudged):
    """The script by path, from another folder, with a temp HOME and TMPDIR."""

    def setUp(self):
        super().setUp()
        self.temp = self.tmp / "t"
        self.temp.mkdir()
        self.elsewhere = self.tmp / "elsewhere"
        self.elsewhere.mkdir()

    def run_script(self, payload, guard: Path = GUARD, flags: tuple[str, ...] = (), env: dict | None = None):
        return run_guard(payload, guard=guard, cwd=self.elsewhere, project=self.project, flags=flags,
                         env={"HOME": str(self.home), "TMPDIR": str(self.temp), **(env or {})})

    def first_write(self) -> dict:
        return self.payload("Write", {"file_path": str(self.memory / "lesson.md"), "content": "x"})

    def test_pair_run_by_path_it_denies_once(self):
        self.assertEqual((answer_of(self.run_script(self.first_write())) or {}).get("permissionDecision"), "deny")
        self.assertIsNone(answer_of(self.run_script(self.first_write())))
        self.assertTrue((self.temp / m.STATE.name).exists(), "the state goes to TMPDIR")

    def test_under_isolated_python_it_denies(self):
        answer = answer_of(self.run_script(self.first_write(), flags=("-I",)))
        self.assertEqual(answer and answer["permissionDecision"], "deny")

    def copied(self, *names: str) -> Path:
        """A folder holding copies of these guards/ files, as an install puts them."""
        folder = self.tmp / "hooks"
        folder.mkdir()
        for name in names:
            shutil.copy(GUARD.parent / name, folder / name)
        return folder / GUARD.name

    def test_without_its_reader_beside_it_it_allows_and_says_so(self):
        """⚠️ A nudge copied without shellparse.py must not block every call."""
        done = self.run_script(self.first_write(), guard=self.copied("memory_nudge.py"))
        self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)
        self.assertIn("shellparse.py", done.stderr)
        self.assertEqual(done.stderr.count("\n"), 1, done.stderr)

    def test_pair_with_its_reader_and_nothing_else_it_denies(self):
        answer = answer_of(self.run_script(self.first_write(), guard=self.copied("memory_nudge.py", "shellparse.py")))
        self.assertEqual(answer and answer["permissionDecision"], "deny")

    def test_the_config_comes_from_the_project_the_harness_names(self):
        self.configure({"memory_nudge": {"marker": "Gate:"}})
        payload = self.payload("Write", {"file_path": str(self.memory / "a.md"), "content": "x\nGate: a check\n"})
        self.assertIsNone(answer_of(self.run_script(payload)))

    def test_the_rule_log_end_to_end(self):
        done = self.run_script(self.first_write(), env={"BF_GUARDS_RULELOG": str(self.log)})
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertTrue(self.log.exists(), "the denial wrote no row")
        row = json.loads(self.log.read_text(encoding="utf-8"))
        self.assertRegex(row.pop("ts"), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$")
        self.assertEqual(row, {"guard": "memory_nudge", "rule": "memory", "tool": "Write"})


class TheModule(unittest.TestCase):
    def test_it_has_a_version(self):
        self.assertRegex(getattr(m, "__version__", ""), r"^\d+\.\d+\.\d+$")

    @unittest.skipUnless(hasattr(sys, "stdlib_module_names"), "Python 3.10 or newer names the standard library")
    def test_it_imports_only_the_standard_library_and_its_reader(self):
        tree = ast.parse(GUARD.read_text(encoding="utf-8"))
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split(".")[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom) and node.module and node.level == 0}
        self.assertIn("shellparse", imported)
        self.assertEqual(sorted(imported - set(sys.stdlib_module_names) - {"__future__", "shellparse"}), [])

    def test_it_carries_no_rule_id_or_ticket_number(self):
        text = GUARD.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"\[r:|\b[\w-]+#\d+", text))


# ---- the README


def section() -> str:
    """The README's memory_nudge section, up to the next `## ` heading."""
    text = README.read_text(encoding="utf-8")
    parts = text.split("\n## memory_nudge\n", 1)
    if len(parts) < 2:
        raise AssertionError("README.md has no `## memory_nudge` section")
    return parts[1].split("\n## ", 1)[0]


def listing(text: str, intro: str) -> str:
    """The list after `intro` in a README section, up to its first blank line after it."""
    if intro + "\n" not in text:
        raise AssertionError(f"the section has no {intro!r} list")
    return text.split(intro + "\n", 1)[1].lstrip("\n").split("\n\n", 1)[0]


def commands_in(text: str) -> list[str]:
    """Each `code span` that reads as a Bash call: two words or more, the first a lower-case program name."""
    spans = [" ".join(span.split()) for span in re.findall(r"`([^`]+)`", text)]
    return [span for span in spans if len(span.split()) > 1 and re.fullmatch(r"[a-z][\w.-]*", span.split()[0])]


def blocks(text: str, language: str) -> list[str]:
    return re.findall(rf"```{language}\n(.*?)```", text, re.DOTALL)


# Each gap the README's "These are allowed today" names: (its phrase, a call that shows it,
# allowed today as the first write of a session; None for one no single call shows).
GAPS = {
    "`cp draft.md ~/.claude/projects/p/memory/a.md`":
        ("Bash", {"command": "cp draft.md ~/.claude/projects/p/memory/a.md"}),
    "`python3 -c '...'`":
        ("Bash", {"command": "python3 -c \"import pathlib; "
                             "pathlib.Path('~/.claude/projects/p/memory/a.md').expanduser().write_text('x')\""}),
    "`cd ~/.claude/projects/p/memory && echo x > a.md`":
        ("Bash", {"command": "cd ~/.claude/projects/p/memory && echo x > a.md"}),
    "`bash -c 'echo x > ~/.claude/projects/p/memory/a.md'`":
        ("Bash", {"command": "bash -c 'echo x > ~/.claude/projects/p/memory/a.md'"}),
    "`ls 2> ~/.claude/projects/p/memory/a.md`": ("Bash", {"command": "ls 2> ~/.claude/projects/p/memory/a.md"}),
    "`MultiEdit`": ("MultiEdit", {"file_path": "~/.claude/projects/p/memory/a.md", "edits": []}),
    "`NotebookEdit`": ("NotebookEdit", {"notebook_path": "~/.claude/projects/p/memory/a.md", "new_source": "x"}),
    "`CLAUDE_CONFIG_DIR`": None,
    "a `.claude/guards.json` that is a named pipe": None,
    "a `BF_GUARDS_RULELOG` that is a named pipe": None,
    "writes you make yourself": None,
}


class TheReadme(Nudged):
    """⚠️ The README is how a stranger installs this, so its snippets are run here
    as written, and each command its lists name is answered as the list says."""

    def test_the_table_names_it(self):
        table = README.read_text(encoding="utf-8").split("\n\n## ", 1)[0]
        self.assertIn("| [`memory_nudge`](guards/memory_nudge.py) |", table)

    def hook_entry(self) -> tuple[str, dict]:
        for block in blocks(section(), "json"):
            data = json.loads(block)
            for group in data.get("hooks", {}).get("PreToolUse", []):
                for hook in group.get("hooks", []):
                    if "memory_nudge.py" in hook.get("command", ""):
                        return group.get("matcher", ""), hook
        self.fail("README.md's memory_nudge section has no ```json block with a PreToolUse hook running "
                  "memory_nudge.py")

    def install_as_the_readme_says(self) -> None:
        """Copy each guards/ file the install steps name into the project's .claude/hooks/."""
        steps = section().split("### Install by hand", 1)[1].split("\n### ", 1)[0]
        named = sorted(set(re.findall(r"`guards/([\w.]+\.py)`", steps)))
        self.assertEqual(named, ["memory_nudge.py", "shellparse.py"])
        target = self.project / ".claude" / "hooks"
        target.mkdir(parents=True, exist_ok=True)
        for name in named:
            shutil.copy(GUARD.parent / name, target / name)

    def run_entry(self, payload: dict) -> subprocess.CompletedProcess:
        _, hook = self.hook_entry()
        env = {key: value for key, value in os.environ.items() if key not in UNSET}
        env.update({"CLAUDE_PROJECT_DIR": str(self.project), "HOME": str(self.home), "TMPDIR": str(self.tmp)})
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir(exist_ok=True)
        return subprocess.run(["bash", "-c", hook["command"]], input=json.dumps(payload), cwd=elsewhere,
                              env=env, capture_output=True, text=True, timeout=LIMIT, check=False)

    def test_the_hook_entry_fires_on_each_tool_it_reads_with_a_timeout(self):
        matcher, hook = self.hook_entry()
        for tool in ("Write", "Edit", "Bash"):
            self.assertTrue(re.fullmatch(matcher, tool), f"matcher {matcher!r} does not match {tool}")
        self.assertFalse(re.fullmatch(matcher, "Read"), f"matcher {matcher!r} matches Read, which never writes")
        self.assertGreater(hook.get("timeout", 0), 0, "the harness needs a timeout to stop a stuck hook")

    def test_pair_the_hook_entry_pasted_as_written_denies_once(self):
        self.install_as_the_readme_says()
        payload = self.payload("Write", {"file_path": str(self.memory / "lesson.md"), "content": "x"})
        answer = answer_of(self.run_entry(payload))
        self.assertEqual(answer and answer["permissionDecision"], "deny")
        self.assertIsNone(answer_of(self.run_entry(payload)))

    def test_pair_the_user_level_command_runs_as_written(self):
        """The README's command for every project at once, from ~/.claude/hooks/."""
        steps = section().split("### Install by hand", 1)[1].split("\n### ", 1)[0]
        commands = [" ".join(span.split()) for span in re.findall(r"`([^`]*~/\.claude/hooks/memory_nudge\.py[^`]*)`",
                                                                   steps)]
        self.assertEqual(len(commands), 1, f"one user-level command, got {commands}")
        target = self.home / ".claude" / "hooks"
        target.mkdir(parents=True)
        self.install_as_the_readme_says()
        for name in ("memory_nudge.py", "shellparse.py"):
            shutil.copy(self.project / ".claude" / "hooks" / name, target / name)
        env = {key: value for key, value in os.environ.items() if key not in UNSET}
        env.update({"CLAUDE_PROJECT_DIR": str(self.project), "HOME": str(self.home), "TMPDIR": str(self.tmp)})
        payload = json.dumps(self.payload("Write", {"file_path": str(self.memory / "lesson.md"), "content": "x"}))
        answers = [answer_of(subprocess.run(["bash", "-c", commands[0]], input=payload, cwd=self.tmp, env=env,
                                            capture_output=True, text=True, timeout=LIMIT, check=False))
                   for _ in range(2)]
        self.assertEqual([answer and answer["permissionDecision"] for answer in answers], ["deny", None])

    def test_a_missing_copy_never_blocks_a_write(self):
        """⚠️ Exit 2 from a PreToolUse hook blocks the call, and `python3` exits 2 on a
        missing script: with the file moved, every write would stop."""
        done = self.run_entry(self.payload("Write", {"file_path": str(self.memory / "a.md"), "content": "x"}))
        self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)

    def test_each_command_it_says_it_allows_is_allowed(self):
        """⚠️ Both lists are claims about the code: what it allows on purpose, and what it
        does not catch yet. Each as the first write of a session of its own."""
        for intro in ("It allows:", "These are allowed today:"):
            commands = commands_in(listing(section(), intro))
            self.assertTrue(commands, f"the README lists no command after {intro!r}")
            for command in commands:
                with self.subTest(intro=intro, command=command):
                    self.assertPassed(self.bash(command, session=command), command)

    def test_the_near_misses_are_named(self):
        allowed = commands_in(listing(section(), "It allows:"))
        self.assertIn("cat ~/.claude/projects/p/memory/a.md", allowed)
        self.assertIn("echo '- [A](a.md)' >> ~/.claude/projects/p/memory/MEMORY.md", allowed)

    def test_each_gap_is_named_and_allowed_through_the_hook(self):
        """A fix fails here until the README drops the gap."""
        named = " ".join(listing(section(), "These are allowed today:").split())
        for phrase, call in GAPS.items():
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, named, "the README's list does not name this gap")
                if call is not None:
                    tool, tool_input = call
                    if tool != "Bash":  # a file tool's path is absolute: ~ stands for the test's home
                        tool_input = {key: value.replace("~", str(self.home), 1) if isinstance(value, str) else value
                                      for key, value in tool_input.items()}
                    self.assertPassed(self.call(tool, tool_input, session=phrase), phrase)

    def test_the_config_example_is_one_the_guard_reads(self):
        examples = [block for block in blocks(section(), "json") if '"memory_nudge"' in block]
        self.assertEqual(len(examples), 1, "the memory_nudge section should hold one guards.json example")
        marker = json.loads(examples[0])["memory_nudge"]["marker"]
        self.assertNotEqual(marker, DEFAULT, "the example sets the default")
        self.configure(examples[0])
        self.assertEqual(m.load_config(str(self.project)), marker)

    def test_the_marker_the_rule_log_and_turning_it_off_are_named(self):
        text = section()
        for name in ("`marker`", f"`{DEFAULT}`", "`BF_GUARDS_RULELOG`", "### Turn it off", "/hooks"):
            self.assertIn(name, text)


if __name__ == "__main__":
    unittest.main()
