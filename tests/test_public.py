"""What a stranger meets when the repo goes public: no name of ours in any file, and
pages whose links open.

    python3 -m unittest discover -s tests

⚠️ **The checks look for shapes, never for our names.** A list of names here would
publish them. So a file fails on an e-mail address, an IP address, a home folder, a
repo of this repo's owner other than this one, a role of the maintainers' own way of
working, or a ticket number; a page fails, too, on a link to an issue, a link off
this repo, or a link that does not open. Stdlib only, like the guards. One link off
this repo is allowed, in the README only: `KIT`, the page of the kit the pack is
one part of.

This file holds the shapes, so it is the one file the scan skips. A shape can find
what is no name of ours: the role rule finds any worker, a service worker or Web
Workers too. A page that needs one narrows the rule, with a pair test, rather than
the page. This repo's own issue numbers, as in the log's headings, are no ticket
of ours: they open once the repo is public.
"""

from __future__ import annotations

import codecs
import json
import re
import subprocess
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
_THIS_REPO = re.fullmatch(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?", REPOSITORY)
if _THIS_REPO is None:
    raise AssertionError(f"plugin.json's repository is no GitHub address, so the scan cannot tell "
                         f"this repo from another: {REPOSITORY!r}")
OWNER, REPO = _THIS_REPO.groups()
KIT = "https://buildforge.cloud/kit"  # the one link off this repo a page holds: the README's


# Each shape a file of ours must not hold, in code and prose alike.
EVERY_FILE = tuple((rule, re.compile(rx, re.I)) for rule, rx in (
    ("an e-mail address", r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b(?!:)"),  # not git@host:path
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


BOMS = ((codecs.BOM_UTF32_LE, "utf-32-le"), (codecs.BOM_UTF32_BE, "utf-32-be"),  # before UTF-16's
        (codecs.BOM_UTF8, "utf-8"), (codecs.BOM_UTF16_LE, "utf-16-le"), (codecs.BOM_UTF16_BE, "utf-16-be"))
NOT_TEXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf"}


def findings_in_file(path: Path) -> list[tuple[str, str]]:
    """names_in() of a file's text: UTF-8, or UTF-16 or UTF-32 with its byte order mark.
    A file that is none of those is a finding of its own, unless it is an image or a PDF:
    a file the scan cannot read is never passed as one that names nothing."""
    data = path.read_bytes()
    codec, start = next(((c, len(bom)) for bom, c in BOMS if data.startswith(bom)), ("utf-8", 0))
    try:
        return names_in(data[start:].decode(codec))
    except UnicodeDecodeError:
        return [] if path.suffix.lower() in NOT_TEXT else [("a file that is not UTF-8 text", path.name)]


def prose(text: str) -> str:
    """The text a reader follows: fenced blocks and code spans, which show commands, are cut.
    A code span ends at a run of as many backticks as it opened with."""
    text = re.sub(r"^[ \t]*```.*?^[ \t]*```", "", text, flags=re.S | re.M)
    return re.sub(r"(?<!`)(`+)(?!`).*?(?<!`)\1(?!`)", "", text, flags=re.S)


def slugs(path: Path) -> set[str]:
    """The anchors GitHub gives the headings of a Markdown file: a link keeps its text,
    and a repeated heading gets -1, -2 and so on."""
    text = re.sub(r"^[ \t]*```.*?^[ \t]*```", "", path.read_text(encoding="utf-8"), flags=re.S | re.M)
    found: set[str] = set()
    for heading in re.findall(r"^#{1,6}[ \t]+(.+?)[ \t#]*$", text, re.M):
        heading = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
        slug = re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")
        n, unique = 0, slug
        while unique in found:
            n += 1
            unique = f"{slug}-{n}"
        found.add(unique)
    return found


def page_findings(text: str, where: Path) -> list[tuple[str, str]]:
    """(rule, what matched) for what a stranger cannot open in a page at `where`."""
    text = prose(text)
    found = [("an issue or pull request", m.group(0))
             for m in re.finditer(r"(?<![\w&#/])#\d+\b|https?://\S*?/(?:issues|pull)/\d+", text)]
    for url in re.findall(r"https?://[^\s)>\]\"']+", text):
        url = url.rstrip(".,;:!?")  # the end of a sentence
        if where == README and url == KIT:
            continue
        if not re.match(rf"{re.escape(REPOSITORY)}(?:\.git)?(?:[/#]|$)", url):
            found.append(("a link off this repo", url))
    inline = re.findall(r"\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+[\"'(][^)]*)?\)", text)  # an optional title
    defined = re.findall(r"^[ \t]{0,3}\[[^\]]+\]:[ \t]*<?([^\s>]+)>?", text, re.M)  # [ref]: target
    for target in inline + defined:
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

    def test_an_ssh_clone_address_is_no_e_mail_address(self):
        self.assertLeaves(f"git clone git@github.com:{OWNER}/{REPO}.git")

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

    def test_this_repo_at_the_end_of_a_sentence_is_no_link_off_it(self):
        self.assertEqual(self.rules(f"See {REPOSITORY}. Or {REPOSITORY}/issues, then {REPOSITORY}; done"), [])

    def test_a_link_to_a_file_that_is_not_there(self):
        self.assertIn("a link that does not open", self.rules("[x](no_such_guard.md)"))

    def test_a_link_with_a_title_to_a_file_that_is_not_there(self):
        self.assertIn("a link that does not open", self.rules('[x](no_such_guard.md "the guard")'))
        self.assertEqual(self.rules('[x](compose_guard.md "the guard")'), [])

    def test_a_reference_link_to_a_file_that_is_not_there(self):
        self.assertIn("a link that does not open", self.rules("[x][g]\n\n[g]: no_such_guard.md\n"))
        self.assertEqual(self.rules("[x][g]\n\n[g]: compose_guard.md#fails-open\n"), [])

    def test_a_link_after_a_double_backtick_code_span(self):
        self.assertIn("a link that does not open", self.rules("``a ` b`` and [x](no_such_guard.md), then `c`"))

    def test_a_link_out_of_the_repo(self):
        self.assertIn("a link that does not open", self.rules("[the folder above](../..)"))

    def test_a_link_to_a_heading_that_is_not_there(self):
        self.assertIn("a link that does not open", self.rules("[x](compose_guard.md#no-such-heading)"))

    def test_the_kit_link_in_the_readme_is_no_link_off_this_repo(self):
        self.assertEqual(page_findings(f"Part of the [Kit]({KIT}).", README), [])

    def test_the_kit_link_on_another_page_or_another_link_on_its_host_is(self):
        self.assertIn("a link off this repo", self.rules(f"Part of the [Kit]({KIT})."))
        host = KIT.rsplit("/", 1)[0]
        for url in (f"{host}/", f"{host}/pricing", f"{KIT}/x", f"{KIT}s"):
            with self.subTest(url=url):
                self.assertIn("a link off this repo", [r for r, _ in page_findings(f"see {url}", README)])

    def test_a_link_that_opens_and_a_link_in_code(self):
        text = ("[x](compose_guard.md#install-with-the-plugin), [y](../guards/shellparse.py), "
                "[z](#what-it-stops), and `echo '- [A](a.md)' >> MEMORY.md`")
        self.assertEqual(self.rules(text), [])


def repo_files(root: Path = ROOT) -> list[Path]:
    """Every file the repo publishes: in a git checkout, the files git tracks. With no git
    (a downloaded archive), each top-level entry but the dot ones git and Claude Code keep,
    a cache or a virtual env. This file holds the shapes, so it is left out."""
    if (root / ".git").exists():
        try:
            listed = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True,
                                    timeout=60, check=True).stdout.decode("utf-8", "surrogateescape")
        except (OSError, subprocess.SubprocessError):
            listed = None  # no git program, or git will not read this checkout: walk it
        if listed is not None:
            return [root / rel for rel in sorted(listed.split("\0"))
                    if rel and (root / rel).is_file() and (root / rel).resolve() != THIS]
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


class AFile(unittest.TestCase):
    """A file is read as git would show it: UTF-8, or UTF-16 or UTF-32 with its byte order
    mark. A file it cannot read as text is a finding, unless it is an image or a PDF."""

    def found(self, name: str, data: bytes) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_bytes(data)
            return [rule for rule, _ in findings_in_file(path)]

    def test_utf8(self):
        self.assertEqual(self.found("a.md", "café, someone@example.com".encode()), ["an e-mail address"])

    def test_utf16_and_utf32_with_a_byte_order_mark(self):
        for codec in ("utf-16", "utf-16-be", "utf-32", "utf-8-sig"):
            data = "someone@example.com".encode(codec)
            if codec == "utf-16-be":
                data = b"\xfe\xff" + data
            with self.subTest(codec=codec):
                self.assertEqual(self.found("a.md", data), ["an e-mail address"])

    def test_a_file_that_is_no_text_is_a_finding(self):
        self.assertEqual(self.found("notes.txt", "café".encode("latin-1")), ["a file that is not UTF-8 text"])

    def test_an_image_is_not_read(self):
        self.assertEqual(self.found("shot.png", b"\x89PNG\r\n\x1a\n\xff\xfe\xfd"), [])


class Anchors(unittest.TestCase):
    def test_github_s_anchors_for_a_repeated_heading_and_a_heading_with_a_link(self):
        with tempfile.TemporaryDirectory() as tmp:
            md = Path(tmp) / "p.md"
            md.write_text("# p\n\n## Turn it off\n\n## Turn it off\n\n## `x` and [the link](y.md)\n",
                          encoding="utf-8")
            self.assertEqual(slugs(md), {"p", "turn-it-off", "turn-it-off-1", "x-and-the-link"})


class TheReadme(unittest.TestCase):
    """What a stranger reads first: the pack is out, and it is one part of the Kit."""

    def test_it_is_no_private_draft(self):
        self.assertNotRegex(README.read_text(encoding="utf-8"), r"(?i)private draft|not released yet")

    def test_one_line_links_the_kit(self):
        lines = [line for line in README.read_text(encoding="utf-8").splitlines() if KIT in line]
        self.assertEqual(len(lines), 1, f"lines that link {KIT}: {lines}")
        self.assertIn("Buildforge Kit", lines[0])

    def test_it_names_the_kit_by_its_name_alone(self):
        self.assertNotRegex(README.read_text(encoding="utf-8"), r"(?i)buildforge\s+gulbrandsen")


class TheRepo(unittest.TestCase):
    def test_in_a_git_checkout_the_scan_reads_the_files_git_tracks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("README.md", ".claude/guards.json", "notes.txt"):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("x", encoding="utf-8")
            for args in (("init", "-q"), ("add", "README.md", ".claude/guards.json")):
                subprocess.run(["git", "-C", tmp, *args], check=True, capture_output=True, timeout=30)
            self.assertEqual({p.relative_to(root).as_posix() for p in repo_files(root)},
                             {"README.md", ".claude/guards.json"})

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
            with self.subTest(file=str(path.relative_to(ROOT))):
                self.assertEqual(findings_in_file(path), [])

    def test_no_page_holds_a_link_a_stranger_cannot_open(self):
        for path in pages():
            with self.subTest(file=str(path.relative_to(ROOT))):
                self.assertEqual(page_findings(path.read_text(encoding="utf-8"), path), [])


if __name__ == "__main__":
    unittest.main()
