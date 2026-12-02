"""What a stranger meets when the repo goes public: no name of ours in any file, and
pages whose links open.

    python3 -m unittest discover -s tests

⚠️ **The checks look for shapes, never for our names.** A list of names here would
publish them. So a file fails on an e-mail address, an IP address, a home folder, a
repo of this repo's owner other than this one, a role of the maintainers' own way of
working, or a ticket number; a page fails, too, on a link to an issue, a link off
this repo, or a link that does not open. Stdlib only, like the guards.

This file holds the shapes, so it is the one file the scan skips.
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
THIS = Path(__file__).resolve()
README = ROOT / "README.md"
DOCS = ROOT / "docs"
PLUGIN_JSON = ROOT / ".claude-plugin" / "plugin.json"
MARKETPLACE_JSON = ROOT / ".claude-plugin" / "marketplace.json"

REPOSITORY = json.loads(PLUGIN_JSON.read_text(encoding="utf-8"))["repository"]
OWNER, REPO = re.fullmatch(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?", REPOSITORY).groups()


# Each shape a file of ours must not hold, in code and prose alike.
EVERY_FILE = tuple((rule, re.compile(rx, re.I)) for rule, rx in (
    ("an e-mail address", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b"),
    ("an IP address", r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"),
    ("a home folder", r"(?<![\w.~])/(?:home|Users)/[\w.-]+|(?<![\w.~])/root/"),
    ("another repo of this repo's owner",
     rf"(?<![\w.-]){re.escape(OWNER)}/(?!{re.escape(REPO)}(?:\.git)?(?![\w.-]))[\w.-]+"),
    ("a role of ours", r"\bexecutives?\b|\w*workers?\b"),
    ("a ticket of ours", r"\b[\w-]{2,}#\d+|\bdecision \d+|\bcard \d+"),
))


def names_in(text: str) -> list[tuple[str, str]]:
    """(rule, what matched) for each name of ours in any file's text."""
    return [(rule, m.group(0)) for rule, rx in EVERY_FILE for m in rx.finditer(text)]


def prose(text: str) -> str:
    """The text a reader follows: fenced blocks and code spans, which show commands, are cut."""
    text = re.sub(r"^[ \t]*```.*?^[ \t]*```", "", text, flags=re.S | re.M)
    return re.sub(r"`[^`]*`", "", text)


def slugs(path: Path) -> set[str]:
    """The anchors GitHub gives the headings of a Markdown file."""
    text = re.sub(r"^[ \t]*```.*?^[ \t]*```", "", path.read_text(encoding="utf-8"), flags=re.S | re.M)
    return {re.sub(r"[^\w\- ]", "", h.strip().lower()).replace(" ", "-")
            for h in re.findall(r"^#{1,6}[ \t]+(.+?)[ \t#]*$", text, re.M)}


def page_findings(text: str, where: Path) -> list[tuple[str, str]]:
    """(rule, what matched) for what a stranger cannot open in a page at `where`."""
    text = prose(text)
    found = [("an issue or pull request", m.group(0))
             for m in re.finditer(r"(?<![\w&#/])#\d+\b|https?://\S*?/(?:issues|pull)/\d+", text)]
    for url in re.findall(r"https?://[^\s)>\]\"']+", text):
        if not re.match(rf"{re.escape(REPOSITORY)}(?:\.git)?(?:[/#]|$)", url):
            found.append(("a link off this repo", url))
    for target in re.findall(r"\[[^\]]*\]\(([^)\s]+)\)", text):
        if re.match(r"[a-z][\w+.-]*:", target, re.I):
            continue  # a URL: the rule above reads it
        path, _, anchor = target.partition("#")
        file = (where.parent / path).resolve() if path else where
        if not (file.exists() and file.is_relative_to(ROOT)):
            found.append(("a link that does not open", target))
        elif anchor and file.suffix == ".md" and anchor not in slugs(file):
            found.append(("a link that does not open", target))
    return found


class EveryFileRule(unittest.TestCase):
    """Each rule as a pair: the shape it finds, and the nearest text it leaves alone."""

    def assertFinds(self, text: str, rule: str):
        self.assertIn(rule, [r for r, _ in names_in(text)], f"{text!r} names nothing of ours")

    def assertLeaves(self, text: str):
        self.assertEqual(names_in(text), [], f"{text!r}")

    def test_an_e_mail_address(self):
        self.assertFinds("Author: someone <someone@example.com>", "an e-mail address")

    def test_the_plugin_s_id_is_no_e_mail_address(self):
        self.assertLeaves("/plugin install buildforge-guards@buildforge-guards")

    def test_an_ip_address(self):
        self.assertFinds("ssh 10.0.0.5", "an IP address")

    def test_a_version_is_no_ip_address(self):
        self.assertLeaves("version 0.6.0, python3 3.9, tag v1.2.3")

    def test_a_home_folder(self):
        for text in ("python3 /home/alice/hooks/x.py", "open /Users/alice/x", "cat /root/.claude/x"):
            with self.subTest(text=text):
                self.assertFinds(text, "a home folder")

    def test_a_tilde_path_is_no_home_folder(self):
        self.assertLeaves("python3 ~/.claude/hooks/compose_guard.py, a file in /tmp")

    def test_another_repo_of_this_repo_s_owner(self):
        self.assertFinds(f"see {OWNER}/another-repo", "another repo of this repo's owner")

    def test_this_repo_is_no_other_repo(self):
        self.assertLeaves(f"/plugin marketplace add {OWNER}/{REPO}, git clone https://github.com/{OWNER}/{REPO}.git")

    def test_a_role_of_the_maintainers_way_of_working(self):
        for text in ("the executive merges it", "a worker opens the PR", "the workers"):
            with self.subTest(text=text):
                self.assertFinds(text, "a role of ours")

    def test_work_is_no_role(self):
        self.assertLeaves("the work a session hands to subagents, and a working tree")

    def test_a_ticket_of_ours(self):
        for text in ("see other-repo#12", "decision 12", "Card 34"):
            with self.subTest(text=text):
                self.assertFinds(text, "a ticket of ours")

    def test_a_number_is_no_ticket(self):
        self.assertLeaves("over 60 lines, PR 5, issue-42")

    def test_a_hash_in_a_one_letter_shell_word_is_no_ticket(self):
        self.assertLeaves("echo x#1; gh pr diff 1")


class PageRule(unittest.TestCase):
    """The rules for a page a stranger reads, each as a pair."""

    WHERE = DOCS / "memory_nudge.md"

    def rules(self, text: str) -> list[str]:
        return [r for r, _ in page_findings(text, self.WHERE)]

    def test_an_issue_number_in_the_prose(self):
        self.assertIn("an issue or pull request", self.rules("Fixed in #12."))

    def test_a_link_to_an_issue(self):
        self.assertIn("an issue or pull request",
                      self.rules(f"[the issue](https://github.com/{OWNER}/{REPO}/issues/12)"))

    def test_an_anchor_and_a_command_are_no_issue(self):
        text = ("as [`compose_guard`'s page](compose_guard.md#fails-open) says, or "
                "`gh api -X PATCH repos/OWNER/REPO/issues/5 -f state=closed`")
        self.assertEqual(self.rules(text), [])

    def test_a_link_off_this_repo(self):
        self.assertIn("a link off this repo", self.rules("[a host](https://example.com/x)"))
        self.assertIn("a link off this repo", self.rules("see https://example.com/x"))

    def test_this_repo_and_a_url_in_code_are_no_link_off_it(self):
        self.assertEqual(self.rules(f"[the repo]({REPOSITORY}), or `gh api https://HOST/api/graphql`"), [])

    def test_a_link_to_a_file_that_is_not_there(self):
        self.assertIn("a link that does not open", self.rules("[x](no_such_guard.md)"))

    def test_a_link_out_of_the_repo(self):
        self.assertIn("a link that does not open", self.rules("[the folder above](../..)"))

    def test_a_link_to_a_heading_that_is_not_there(self):
        self.assertIn("a link that does not open", self.rules("[x](compose_guard.md#no-such-heading)"))

    def test_a_link_that_opens_and_a_link_in_code(self):
        text = ("[x](compose_guard.md#install-with-the-plugin), [y](../guards/shellparse.py), "
                "[z](#what-it-stops), and `echo '- [A](a.md)' >> MEMORY.md`")
        self.assertEqual(self.rules(text), [])


def repo_files(root: Path = ROOT) -> list[Path]:
    """Every file the repo publishes: each top-level entry but the dot ones git and
    Claude Code keep, a cache or a virtual env. This file holds the shapes, so it is left out."""
    out = []
    for top in sorted(root.iterdir()):
        if top.name.startswith(".") and top.name not in (".github", ".claude-plugin", ".gitignore"):
            continue
        for path in sorted([top] if top.is_file() else top.rglob("*")):
            rel = path.relative_to(root)
            if not path.is_file() or path == THIS or "__pycache__" in rel.parts:
                continue
            if any((root / Path(*rel.parts[:i]) / "pyvenv.cfg").exists() for i in range(1, len(rel.parts))):
                continue
            out.append(path)
    return out


def pages() -> list[Path]:
    """What a stranger reads: the README, each page in docs/ but the log, the plugin's JSON."""
    return [README, *sorted(p for p in DOCS.glob("*.md") if p.name != "ENGINEERING_LOG.md"),
            PLUGIN_JSON, MARKETPLACE_JSON]


class TheRepo(unittest.TestCase):
    def test_the_scan_skips_what_git_claude_code_and_python_keep(self):
        kept = {"README.md", "docs/a.md", ".github/workflows/t.yml", ".claude-plugin/p.json", ".gitignore"}
        skipped = {".git/config", ".claude/settings.local.json", "guards/__pycache__/x.pyc",
                   "venv/pyvenv.cfg", "venv/lib/site.py"}
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in kept | skipped:
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("x", encoding="utf-8")
            self.assertEqual({p.relative_to(root).as_posix() for p in repo_files(root)}, kept)

    def test_the_scan_sees_the_files_a_stranger_gets(self):
        rel = {str(p.relative_to(ROOT)) for p in repo_files()}
        for name in ("README.md", "LICENSE", "CLAUDE.md", ".claude-plugin/plugin.json",
                     ".github/workflows/test.yml", "guards/compose_guard.py", "docs/ENGINEERING_LOG.md",
                     "strategy/STRATEGY.md", "tests/support.py"):
            with self.subTest(file=name):
                self.assertIn(name, rel)

    def test_no_file_names_one_of_ours(self):
        for path in repo_files():
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue  # not text: an image, say
            with self.subTest(file=str(path.relative_to(ROOT))):
                self.assertEqual(names_in(text), [])

    def test_no_page_holds_a_link_a_stranger_cannot_open(self):
        for path in pages():
            with self.subTest(file=str(path.relative_to(ROOT))):
                self.assertEqual(page_findings(path.read_text(encoding="utf-8"), path), [])


if __name__ == "__main__":
    unittest.main()
