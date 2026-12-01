"""guards/shellparse.py: how a guard reads one Bash call as simple commands.

    python3 -m unittest discover -s tests

⚠️ **A guard is only as good as its reader.** A reader that misses the
command after `&&`, behind `timeout`, or on the next line lets that command
through every guard built on it; a reader that takes a heredoc's text or a
comment for a command makes them refuse text that runs nothing.

Stdlib only, like the reader: a stranger runs these with nothing installed.
"""

from __future__ import annotations

import ast
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
READER = ROOT / "guards" / "shellparse.py"

sys.path.insert(0, str(READER.parent))
import shellparse  # noqa: E402
from shellparse import after_keywords, plain, runs, split, unwrapped  # noqa: E402

MARK = shellparse.MARK


def words_of(command: str) -> list[list[str]]:
    """The words of each simple command, as a guard reads them."""
    return [words for words, *_ in split(plain(command))]


class Split(unittest.TestCase):
    """split(): each simple command as (words, inputs, outputs, piped, heredoc)."""

    def test_each_command_of_a_chain_is_its_own(self):
        self.assertEqual(words_of("git add . && git push origin main; ls || true"),
                         [["git", "add", "."], ["git", "push", "origin", "main"], ["ls"], ["true"]])

    def test_each_line_is_its_own_command(self):
        self.assertEqual(words_of("git status\ngit push origin main"),
                         [["git", "status"], ["git", "push", "origin", "main"]])

    def test_a_quoted_string_is_one_word(self):
        self.assertEqual(words_of("git commit -m 'git push origin main && x'"),
                         [["git", "commit", "-m", "git push origin main && x"]])

    def test_a_pipe_marks_the_command_before_it(self):
        self.assertEqual([(words, piped) for words, _, _, piped, _ in split(plain("ls | grep x |& cat"))],
                         [(["ls"], True), (["grep", "x"], True), (["cat"], False)])

    def test_redirections_are_files_not_words(self):
        self.assertEqual(split(plain("sort < in.txt > out.txt 2> err.txt")),
                         [(["sort"], ["in.txt"], ["out.txt"], False, False)])

    def test_pair_fd_1_writes_a_file_and_a_terminal_is_none(self):
        self.assertEqual([outputs for _, _, outputs, _, _ in split(plain("echo a 1> f; echo b > /dev/stderr"))],
                         [["f"], []])

    def test_a_heredoc_is_marked_on_the_command_it_feeds(self):
        self.assertEqual([(words, heredoc) for words, _, _, _, heredoc in split(plain("cat <<EOF\nbody\nEOF\nls"))],
                         [(["cat"], True), (["ls"], False)])

    def test_a_bad_quote_raises_value_error(self):
        with self.assertRaises(ValueError):
            split(plain("git push origin 'main"))

    def test_an_empty_call_has_no_commands(self):
        self.assertEqual(split(plain("")), [])
        self.assertEqual(split(plain(" ;\n&& ")), [])


class Plain(unittest.TestCase):
    """plain(): the call as shlex should read it."""

    def test_a_comment_is_cut_to_its_line_end(self):
        self.assertEqual(words_of("git status # then git push origin main\nls"), [["git", "status"], ["ls"]])

    def test_pair_a_hash_inside_a_word_is_no_comment(self):
        self.assertEqual(words_of("echo a#b"), [["echo", "a#b"]])

    def test_a_heredoc_body_is_text_not_commands(self):
        self.assertEqual(words_of("cat > notes.md <<'EOF'\ngit push origin main\nEOF\nls"), [["cat"], ["ls"]])

    def test_pair_a_heredoc_fed_to_a_shell_is_commands(self):
        self.assertIn(["git", "push", "origin", "main"], words_of("bash <<EOF\ngit push origin main\nEOF"))

    def test_a_quoted_end_word_ends_at_the_word_unquoted(self):
        """bash ends the body of <<\\EOF, <<'EOF', <<"EOF" and <<E'OF' at a line that is EOF."""
        for opener in ("<<\\EOF", "<<'EOF'", '<<"EOF"', "<<E'OF'", '<<E"O"F'):
            with self.subTest(opener=opener):
                self.assertEqual(words_of(f"cat {opener}\nhello\nEOF\ngit push origin main"),
                                 [["cat"], ["git", "push", "origin", "main"]])

    def test_a_backslash_in_a_quoted_end_word_is_kept_as_bash_keeps_it(self):
        """In '...' the end word keeps every character; in "..." a backslash
        goes only before $ ` " and \\."""
        for opener, end in (("<<'E\\OF'", "E\\OF"), ('<<"E\\OF"', "E\\OF"), ('<<"E\\$F"', "E$F"),
                            ('<<"E\\`F"', "E`F"), ('<<"E\\"F"', 'E"F'), ('<<"E\\\\F"', "E\\F")):
            with self.subTest(opener=opener, end=end):
                self.assertEqual(words_of(f"cat {opener}\nhello\n{end}\ngit push origin main"),
                                 [["cat"], ["git", "push", "origin", "main"]])

    def test_a_heredoc_fed_to_a_wrapped_shell_is_commands(self):
        for line in ("sudo bash <<EOF", "timeout 60 sh <<EOF", "if bash <<EOF", "zsh <<EOF", "/bin/dash <<EOF",
                     "ksh <<EOF"):
            with self.subTest(line=line):
                self.assertIn(["git", "push", "origin", "main"], words_of(f"{line}\ngit push origin main\nEOF"))

    def test_a_backslash_newline_joins_the_lines(self):
        self.assertEqual(words_of("git \\\npush origin main"), [["git", "push", "origin", "main"]])
        self.assertEqual(words_of("git push \\\n  origin issue-42"), [["git", "push", "origin", "issue-42"]])

    def test_pair_a_backslash_newline_in_single_quotes_is_kept(self):
        self.assertEqual(words_of("echo 'a\\\nb'"), [["echo", "a\\\nb"]])

    def test_a_tab_indented_body_ends_at_its_word_for_dash(self):
        self.assertEqual(words_of("cat <<-EOF\n\tgit push origin main\n\tEOF\nls"), [["cat"], ["ls"]])

    def test_a_here_string_starts_no_heredoc(self):
        self.assertEqual(words_of("cat <<< x\ngit push origin main"), [["cat"], ["git", "push", "origin", "main"]])

    def test_a_double_angle_in_quotes_starts_no_heredoc(self):
        self.assertEqual(words_of('echo "a <<EOF"\ngit push origin main'),
                         [["echo", "a <<EOF"], ["git", "push", "origin", "main"]])

    def test_a_shift_in_arithmetic_starts_no_heredoc(self):
        self.assertIn(["git", "push", "origin", "main"], words_of("(( x << 2 ))\ngit push origin main"))

    def test_a_line_ending_in_a_pipe_goes_on_to_the_next(self):
        self.assertEqual([(words, piped) for words, _, _, piped, _ in split(plain("ls |\ngrep x"))],
                         [(["ls"], True), (["grep", "x"], False)])

    def test_the_fd_of_a_redirection_is_marked(self):
        self.assertEqual(plain("ls 2> err"), f"ls {MARK}2> err")

    def test_bodies_gets_each_heredoc_line_and_its_length(self):
        bodies = []
        plain("cat <<EOF\na\nb\nEOF\nls", bodies)
        self.assertEqual(bodies, [("cat <<EOF", 2)])


class Runs(unittest.TestCase):
    def test_pair_the_words_in_a_row_and_not_in_a_row(self):
        self.assertTrue(runs(["timeout", "5", "gh", "pr", "diff", "7"], ["gh", "pr", "diff"]))
        self.assertFalse(runs(["gh", "pr", "view", "diff"], ["gh", "pr", "diff"]))


class Unwrapped(unittest.TestCase):
    """unwrapped(): the program a command runs, behind VAR=val and the WRAPPERS."""

    def test_assignments_and_wrappers_with_their_values_are_skipped(self):
        self.assertEqual(unwrapped(["A=1", "sudo", "-u", "root", "timeout", "-s", "KILL", "60", "git", "push"]),
                         ["git", "push"])

    def test_a_wrapper_by_its_full_path_is_skipped(self):
        self.assertEqual(unwrapped(["/usr/bin/env", "git", "push"]), ["git", "push"])

    def test_nohup_setsid_and_stdbuf_are_skipped(self):
        for words in (["nohup", "git", "push"], ["setsid", "git", "push"], ["stdbuf", "-o", "L", "git", "push"]):
            with self.subTest(words=words):
                self.assertEqual(unwrapped(words), ["git", "push"])

    def test_uv_run_is_skipped_with_its_options(self):
        self.assertEqual(unwrapped(["uv", "run", "--with", "x", "python", "a.py"]), ["python", "a.py"])

    def test_pair_a_program_that_is_no_wrapper_is_the_program(self):
        self.assertEqual(unwrapped(["git", "-C", "dir", "push"]), ["git", "-C", "dir", "push"])
        self.assertEqual(unwrapped(["doas", "git", "push"]), ["doas", "git", "push"])


class AfterKeywords(unittest.TestCase):
    def test_the_shell_words_before_a_command_are_skipped(self):
        for words in (["if", "!", "git", "push"], ["then", "{", "git", "push"], ["time", "-p", "git", "push"]):
            with self.subTest(words=words):
                self.assertEqual(after_keywords(words), ["git", "push"])

    def test_pair_a_keyword_after_the_program_is_its_word(self):
        self.assertEqual(after_keywords(["git", "push", "if"]), ["git", "push", "if"])


class GitVerb(unittest.TestCase):
    """git_verb(): the words from git's verb on, past git's own options; one table for every guard."""

    def test_each_option_that_takes_a_value_is_skipped_with_it(self):
        for start in (["-C", "dir"], ["-c", "a=b"], ["--git-dir", "x"], ["--work-tree", "x"], ["--namespace", "x"],
                      ["--config-env", "a=B"], ["--attr-source", "x"]):
            with self.subTest(start=start):
                self.assertEqual(shellparse.git_verb([*start, "push", "origin"]), ["push", "origin"])

    def test_pair_an_option_with_no_value_or_a_joined_one_is_skipped_alone(self):
        self.assertEqual(shellparse.git_verb(["--no-pager", "show", "x"]), ["show", "x"])
        self.assertEqual(shellparse.git_verb(["--git-dir=/x", "show"]), ["show"])

    def test_options_with_no_verb_after_them_are_no_verb(self):
        self.assertEqual(shellparse.git_verb(["-C"]), [])
        self.assertEqual(shellparse.git_verb([]), [])


class TheModule(unittest.TestCase):
    def test_it_has_a_version(self):
        self.assertRegex(getattr(shellparse, "__version__", ""), r"^\d+\.\d+\.\d+$")

    @unittest.skipUnless(hasattr(sys, "stdlib_module_names"), "Python 3.10 or newer names the standard library")
    def test_it_imports_only_the_standard_library(self):
        tree = ast.parse(READER.read_text(encoding="utf-8"))
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split(".")[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom) and node.module and node.level == 0}
        self.assertTrue(imported, "no import found, so this checks nothing")
        self.assertEqual(sorted(imported - set(sys.stdlib_module_names) - {"__future__"}), [])

    def test_it_says_nothing_of_a_rule_log(self):
        self.assertIsNone(re.search(r"\[r:", READER.read_text(encoding="utf-8")))


if __name__ == "__main__":
    unittest.main()
