"""guards/claude_tmp.py: where Claude Code keeps a session's temp folders, so
context_guard can tell the session's own scratchpad.

    python3 -m unittest discover -s tests

Fake environments, and a temp folder for a link; nothing real is read or
written. Stdlib only, like the module.
"""

from __future__ import annotations

import ast
import os
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "guards" / "claude_tmp.py"

sys.path.insert(0, str(MODULE.parent))
import claude_tmp as t  # noqa: E402

UID = os.getuid()


def at(base: str) -> str:
    return f"{base}/claude-{UID}"


class OwnRoot(unittest.TestCase):
    """The folder a session with this environment makes its own folders in."""

    def test_claude_code_tmpdir_names_the_folder_before_tmpdir(self):
        self.assertEqual(t.own_root({"CLAUDE_CODE_TMPDIR": "/x", "TMPDIR": "/y"}), at("/x"))

    def test_tmpdir_alone_names_it(self):
        self.assertEqual(t.own_root({"TMPDIR": "/y"}), at("/y"))

    def test_neither_is_tmp(self):
        self.assertEqual(t.own_root({}), at("/tmp"))

    def test_boundary_an_empty_or_relative_value_is_passed_over_an_absolute_one_taken(self):
        """A relative value would name a folder under whatever the cwd is."""
        self.assertEqual(t.own_root({"CLAUDE_CODE_TMPDIR": "", "TMPDIR": "/y"}), at("/y"))
        self.assertEqual(t.own_root({"CLAUDE_CODE_TMPDIR": "x", "TMPDIR": "tmp"}), at("/tmp"))
        self.assertEqual(t.own_root({"CLAUDE_CODE_TMPDIR": "/x", "TMPDIR": "tmp"}), at("/x"))

    def test_a_folder_named_with_a_doubled_or_trailing_slash_is_the_same_folder(self):
        self.assertEqual(t.own_root({"CLAUDE_CODE_TMPDIR": "/x//y/"}), at("/x/y"))

    def test_another_user_s_uid(self):
        self.assertEqual(t.own_root({"CLAUDE_CODE_TMPDIR": "/x"}, uid=99999), "/x/claude-99999")

    def test_this_process_s_environment_by_default(self):
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_TMPDIR": "/x"}):
            self.assertEqual(t.own_root(), at("/x"))


class OwnRoots(unittest.TestCase):
    """Where a session's own hook finds its scratchpad: its own root, and /tmp's
    still, since a Claude Code that ignores the variables keeps its folder there."""

    def test_its_own_folder_and_tmp_s_still(self):
        self.assertEqual(t.own_roots({"CLAUDE_CODE_TMPDIR": "/x"}), (at("/x"), at("/tmp")))

    def test_without_the_variables_tmp_s_alone(self):
        self.assertEqual(t.own_roots({}), (at("/tmp"),))

    def test_a_folder_named_twice_is_one(self):
        self.assertEqual(t.own_roots({"TMPDIR": "/tmp/"}), (at("/tmp"),))

    def test_one_folder_by_two_names_is_one(self):
        """A link to /tmp names the same folder as /tmp: it is kept once, under its first name."""
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        (folder / "link").symlink_to("/tmp")
        self.assertEqual(t.own_roots({"CLAUDE_CODE_TMPDIR": str(folder / "link")}), (at(str(folder / "link")),))

    def test_this_process_s_environment_by_default(self):
        with mock.patch.dict(os.environ, {"CLAUDE_CODE_TMPDIR": "/x"}):
            self.assertEqual(t.own_roots(), (at("/x"), at("/tmp")))


class TheModule(unittest.TestCase):
    def test_it_has_a_version(self):
        self.assertRegex(getattr(t, "__version__", ""), r"^\d+\.\d+\.\d+$")

    @unittest.skipUnless(hasattr(sys, "stdlib_module_names"), "Python 3.10 or newer names the standard library")
    def test_it_imports_only_the_standard_library(self):
        tree = ast.parse(MODULE.read_text(encoding="utf-8"))
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split(".")[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom) and node.module and node.level == 0}
        self.assertTrue(imported, "no import found, so this checks nothing")
        self.assertEqual(sorted(imported - set(sys.stdlib_module_names) - {"__future__"}), [])

    def test_it_says_nothing_of_a_rule_log(self):
        self.assertIsNone(re.search(r"\[r:", MODULE.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
