"""The plugin files: `.claude-plugin/`, `hooks/hooks.json` and `examples/settings.json`,
checked as a clean machine would meet them.

    python3 -m unittest discover -s tests

⚠️ **Nothing is installed and nothing is published.** No `claude` binary is run or
needed, and no network is used: each hook command runs as a child process, with
`CLAUDE_PLUGIN_ROOT` set to a copy of this repo, a temp HOME, a temp project, and a
PATH that holds `python3` alone. Stdlib only, like the guards.

Each guard's docs page is checked here too, and the README's install lines, since the
plugin moved the guard text out of the README.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
README = ROOT / "README.md"
PLUGIN_JSON = ROOT / ".claude-plugin" / "plugin.json"
MARKETPLACE_JSON = ROOT / ".claude-plugin" / "marketplace.json"
HOOKS_JSON = ROOT / "hooks" / "hooks.json"
EXAMPLE_JSON = ROOT / "examples" / "settings.json"
DOCS = ROOT / "docs"

sys.path.insert(0, str(Path(__file__).resolve().parent))  # support.py
from support import LIMIT  # noqa: E402

# The guards the plugin wires. context_guard is not one: in a session that writes its
# own code it refuses every Write and Edit, and a plugin's hooks cannot be turned off
# one at a time. Its page says to install it by hand.
PLUGIN = ("compose_guard", "push_guard", "memory_nudge")
BY_HAND_ONLY = ("context_guard",)

# What each guard prints on stderr for a stdin it cannot read, as its page promises:
# the three Bash guards pass in silence, the nudge says why in one line.
BROKEN_STDIN_LINES = {"compose_guard": 0, "push_guard": 0, "memory_nudge": 1}

BROKEN = '{"tool_name": "Bash", "tool_input": '


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def wiring(settings: dict) -> dict[str, list[tuple[str, str, dict]]]:
    """{guard: [(event, matcher, hook)]} for each command hook that runs a guards/ file."""
    found: dict[str, list[tuple[str, str, dict]]] = {}
    for event, groups in settings.get("hooks", {}).items():
        for group in groups:
            for hook in group.get("hooks", []):
                name = re.search(r"/([\w]+)\.py\b", hook.get("command", ""))
                if name:
                    found.setdefault(name.group(1), []).append((event, group.get("matcher", ""), hook))
    return found


def page(guard: str) -> str:
    return (DOCS / f"{guard}.md").read_text(encoding="utf-8")


def part(text: str, heading: str) -> str:
    """The text under `## <heading>`, up to the next `## ` heading."""
    if f"\n## {heading}\n" not in text:
        raise AssertionError(f"no `## {heading}` heading")
    return text.split(f"\n## {heading}\n", 1)[1].split("\n## ", 1)[0]


def copy_in_snippet(guard: str) -> tuple[str, str]:
    """(event, matcher) of the hook entry in the page's install-by-hand snippet."""
    for block in re.findall(r"```json\n(.*?)```", part(page(guard), "Install by hand"), re.DOTALL):
        for (event, matcher, _) in wiring(json.loads(block)).get(guard, []):
            return event, matcher
    raise AssertionError(f"docs/{guard}.md has no install-by-hand snippet that runs {guard}.py")


def install_lines() -> tuple[str, str]:
    """The two lines that install the plugin, from the names in its JSON files."""
    market, manifest = load(MARKETPLACE_JSON), load(PLUGIN_JSON)
    repo = re.fullmatch(r"https://github\.com/([\w.-]+/[\w.-]+?)(?:\.git)?", manifest["repository"])
    if repo is None:
        raise AssertionError(f"the repository is no GitHub address: {manifest['repository']!r}")
    return f"/plugin marketplace add {repo.group(1)}", f"/plugin install {manifest['name']}@{market['name']}"


def table_guards() -> list[str]:
    table = README.read_text(encoding="utf-8").split("\n\n## ", 1)[0]
    return re.findall(r"^\| \[`(\w+)`\]", table, re.M)


class TheFiles(unittest.TestCase):
    def test_each_file_is_json(self):
        for path in (PLUGIN_JSON, MARKETPLACE_JSON, HOOKS_JSON, EXAMPLE_JSON):
            with self.subTest(file=str(path.relative_to(ROOT))):
                self.assertIsInstance(load(path), dict)

    def test_the_manifest_names_what_a_stranger_needs(self):
        manifest = load(PLUGIN_JSON)
        for key in ("name", "version", "description", "license", "repository"):
            with self.subTest(key=key):
                self.assertTrue(isinstance(manifest.get(key), str) and manifest[key].strip(), f"no {key}")
        self.assertRegex(manifest["version"], r"^\d+\.\d+\.\d+$")
        self.assertEqual(manifest["license"], "MIT", "the LICENSE file is MIT")
        holder = re.search(r"Copyright \(c\) \d{4} (.+)", (ROOT / "LICENSE").read_text(encoding="utf-8")).group(1)
        self.assertEqual(manifest.get("author"), {"name": holder}, "as LICENSE names them")

    def test_the_marketplace_lists_this_plugin_from_this_repo_at_the_same_version(self):
        manifest, market = load(PLUGIN_JSON), load(MARKETPLACE_JSON)
        self.assertTrue(isinstance(market.get("name"), str) and market["name"].strip(), "the marketplace has no name")
        self.assertTrue(market.get("owner", {}).get("name"), "the marketplace has no owner name")
        self.assertTrue(isinstance(market.get("description"), str) and market["description"].strip(),
                        "the marketplace has no description")
        self.assertEqual(len(market.get("plugins", [])), 1, "one entry: this plugin")
        entry = market["plugins"][0]
        self.assertEqual(entry.get("name"), manifest["name"])
        self.assertEqual(entry.get("source"), "./", "sourced from this repo's own root")
        self.assertEqual(entry.get("version"), manifest["version"], "the two versions disagree")


class TheWiring(unittest.TestCase):
    def test_every_command_runs_a_guard_file_that_exists(self):
        for path in (HOOKS_JSON, EXAMPLE_JSON):
            settings = load(path)
            commands = [hook.get("command", "") for groups in settings.get("hooks", {}).values()
                        for group in groups for hook in group.get("hooks", [])]
            self.assertTrue(commands, f"{path.name} wires nothing")
            for command in commands:
                with self.subTest(file=path.name, command=command):
                    name = re.search(r"/guards/(\w+\.py)\b|/\.claude/hooks/(\w+\.py)\b", command)
                    self.assertIsNotNone(name, "the command runs no guard file")
                    guard = ROOT / "guards" / (name.group(1) or name.group(2))
                    self.assertTrue(guard.is_file(), f"guards/{guard.name} does not exist")

    def test_the_plugin_and_the_example_wire_the_same_guards(self):
        self.assertEqual(sorted(wiring(load(HOOKS_JSON))), sorted(PLUGIN))
        self.assertEqual(sorted(wiring(load(EXAMPLE_JSON))), sorted(PLUGIN))

    def test_every_guard_in_the_table_is_wired_or_named_by_hand_only(self):
        self.assertEqual(sorted(table_guards()), sorted(PLUGIN + BY_HAND_ONLY))

    def test_each_guard_fires_where_its_copy_in_snippet_does_with_a_timeout(self):
        for path in (HOOKS_JSON, EXAMPLE_JSON):
            wired = wiring(load(path))
            for guard in PLUGIN:
                with self.subTest(file=path.name, guard=guard):
                    self.assertEqual(len(wired[guard]), 1, "wired once")
                    event, matcher, hook = wired[guard][0]
                    self.assertEqual((event, matcher), copy_in_snippet(guard))
                    self.assertEqual(hook.get("type"), "command")
                    self.assertGreater(hook.get("timeout", 0), 0, "the harness needs a timeout to stop a stuck hook")

    def test_the_plugin_runs_each_guard_from_its_own_root(self):
        """Every file each plugin command names lies in the plugin's own guards/ folder."""
        settings = load(HOOKS_JSON)
        for groups in settings.get("hooks", {}).values():
            for group in groups:
                for hook in group.get("hooks", []):
                    command = hook.get("command", "")
                    with self.subTest(command=command):
                        paths = re.findall(r"[^\s\"']*\.py\b", command)
                        self.assertTrue(paths, "the command runs no .py file")
                        for path in paths:
                            self.assertRegex(path, r"^\$\{CLAUDE_PLUGIN_ROOT\}/guards/\w+\.py$")


class ACleanMachine(unittest.TestCase):
    """Each command as the harness runs it: bash, a JSON payload on stdin, and only the
    environment named here. The plugin root is a copy of the repo at a path with a space."""

    @classmethod
    def setUpClass(cls):
        cls.base = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.base.cleanup)
        cls.root = Path(cls.base.name) / "plugin root"
        shutil.copytree(ROOT, cls.root, ignore=shutil.ignore_patterns(".git", ".claude", "__pycache__"))
        cls.bash = shutil.which("bash")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home = self.tmp / "home"
        self.project = self.tmp / "a project"
        (self.project / ".claude").mkdir(parents=True)
        self.home.mkdir()
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        wrapper = bin_dir / "python3"
        wrapper.write_text(f"#!/bin/sh\nexec {shlex.quote(sys.executable)} \"$@\"\n", encoding="utf-8")
        wrapper.chmod(0o755)
        self.env = {"HOME": str(self.home), "PATH": str(bin_dir), "TMPDIR": str(self.tmp),
                    "CLAUDE_PROJECT_DIR": str(self.project), "CLAUDE_PLUGIN_ROOT": str(self.root)}

    def samples(self, guard: str) -> tuple[dict, dict]:
        """(a call the guard refuses, a call it lets through)."""
        def call(tool: str, tool_input: dict) -> dict:
            return {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": tool,
                    "tool_input": tool_input, "cwd": str(self.project)}
        memory = self.home / ".claude" / "projects" / "p"
        return {
            "compose_guard": (call("Bash", {"command": "docker compose up -d"}),
                              call("Bash", {"command": "docker compose ps"})),
            "push_guard": (call("Bash", {"command": "git push origin main"}),
                           call("Bash", {"command": "git push -u origin issue-42"})),
            "memory_nudge": (call("Write", {"file_path": str(memory / "memory" / "lesson.md"), "content": "x"}),
                             call("Write", {"file_path": str(memory / "notes.md"), "content": "x"})),
        }[guard]

    def run_command(self, command: str, stdin: str) -> subprocess.CompletedProcess:
        return subprocess.run([self.bash, "-c", command], input=stdin, cwd=self.tmp, env=self.env,
                              capture_output=True, text=True, timeout=LIMIT, check=False)

    def command_of(self, path: Path, guard: str) -> str:
        return wiring(load(path))[guard][0][2]["command"]

    def assertRefused(self, done: subprocess.CompletedProcess) -> None:
        self.assertEqual(done.returncode, 0, done.stderr)
        answer = json.loads(done.stdout)["hookSpecificOutput"]
        self.assertEqual((answer["hookEventName"], answer["permissionDecision"]), ("PreToolUse", "deny"))
        self.assertTrue(answer["permissionDecisionReason"])

    def assertPassed(self, done: subprocess.CompletedProcess) -> None:
        self.assertEqual((done.returncode, done.stdout), (0, ""), done.stderr)

    def test_no_claude_binary_is_on_the_path(self):
        self.assertIsNone(shutil.which("claude", path=self.env["PATH"]))

    def test_pair_each_plugin_command_refuses_the_bad_call_and_passes_the_fine_one(self):
        for guard in PLUGIN:
            refused, fine = self.samples(guard)
            command = self.command_of(HOOKS_JSON, guard)
            with self.subTest(guard=guard, call="refused"):
                self.assertRefused(self.run_command(command, json.dumps(refused)))
            with self.subTest(guard=guard, call="fine"):
                self.assertPassed(self.run_command(command, json.dumps(fine)))

    def test_a_broken_stdin_passes_with_what_the_guard_says_on_stderr(self):
        for guard in PLUGIN:
            with self.subTest(guard=guard):
                done = self.run_command(self.command_of(HOOKS_JSON, guard), BROKEN)
                self.assertPassed(done)
                self.assertEqual(len(done.stderr.splitlines()), BROKEN_STDIN_LINES[guard], done.stderr)

    def test_a_guard_missing_from_the_plugin_never_blocks(self):
        """⚠️ Exit 2 from a PreToolUse hook blocks the call, and `python3` exits 2 on a missing
        script: with a file gone, every call the guard reads would stop."""
        empty = self.tmp / "empty root"
        empty.mkdir()
        self.env["CLAUDE_PLUGIN_ROOT"] = str(empty)
        for guard in PLUGIN:
            with self.subTest(guard=guard):
                self.assertPassed(self.run_command(self.command_of(HOOKS_JSON, guard),
                                                   json.dumps(self.samples(guard)[0])))

    def test_pair_each_example_command_runs_as_written_from_the_project(self):
        hooks = self.project / ".claude" / "hooks"
        hooks.mkdir()
        for name in ("shellparse.py", "compose_wrappers.py", "compose_rule.py", *(f"{guard}.py" for guard in PLUGIN)):
            shutil.copy(ROOT / "guards" / name, hooks / name)
        for guard in PLUGIN:
            refused, fine = self.samples(guard)
            command = self.command_of(EXAMPLE_JSON, guard)
            with self.subTest(guard=guard, call="refused"):
                self.assertRefused(self.run_command(command, json.dumps(refused)))
            with self.subTest(guard=guard, call="fine"):
                self.assertPassed(self.run_command(command, json.dumps(fine)))


class TheReadme(unittest.TestCase):
    """The README keeps the table, the install lines and a link per guard; the guard
    text lives on each guard's page, once."""

    def test_the_plugin_install_lines_name_this_marketplace_and_plugin(self):
        text = README.read_text(encoding="utf-8")
        for line in install_lines():
            with self.subTest(line=line):
                self.assertIn(line, text)

    def test_it_links_each_guard_s_page(self):
        text = README.read_text(encoding="utf-8")
        for guard in PLUGIN + BY_HAND_ONLY:
            with self.subTest(guard=guard):
                self.assertIn(f"](docs/{guard}.md)", text)

    def test_it_holds_no_guard_text(self):
        text = README.read_text(encoding="utf-8")
        for guard in PLUGIN + BY_HAND_ONLY:
            with self.subTest(guard=guard):
                self.assertNotIn(f"\n## {guard}\n", text)
        for intro in ("It allows:", "These are allowed today:", "### Configure", "### Turn it off"):
            with self.subTest(intro=intro):
                self.assertNotIn(intro, text)

    def test_the_by_hand_line_names_the_example(self):
        self.assertIn("examples/settings.json", README.read_text(encoding="utf-8"))


class EachPage(unittest.TestCase):
    HEADINGS = ("What it stops", "Install with the plugin", "Install by hand", "Configure", "Fails open",
                "Turn it off")

    def test_each_page_has_each_part_in_order(self):
        for guard in PLUGIN + BY_HAND_ONLY:
            with self.subTest(guard=guard):
                text = page(guard)
                self.assertTrue(text.startswith(f"# {guard}\n"), "the page opens with the guard's name")
                found = re.findall(r"^## (.+)$", text, re.M)
                self.assertEqual([h for h in found if h in self.HEADINGS], list(self.HEADINGS))

    def test_the_plugin_part_says_how_or_says_it_is_not_in_the_plugin(self):
        add, install = install_lines()
        for guard in PLUGIN:
            with self.subTest(guard=guard):
                text = part(page(guard), "Install with the plugin")
                self.assertIn(add, text)
                self.assertIn(install, text)
        for guard in BY_HAND_ONLY:
            with self.subTest(guard=guard):
                text = part(page(guard), "Install with the plugin")
                self.assertNotIn(install, text)
                self.assertIn("not in the plugin", text)

    def test_the_one_project_line_installs_this_plugin_at_project_scope(self):
        """The command run in a clean HOME: it turns the plugin on in that project's
        .claude/settings.json and nowhere else."""
        _, install = install_lines()
        command = "claude plugin" + install.removeprefix("/plugin") + " --scope project"
        self.assertIn(f"`{command}`", part(page("compose_guard"), "Install with the plugin"))

    def test_the_turn_off_part_names_the_plugin_and_the_hook_entry(self):
        for guard in PLUGIN:
            with self.subTest(guard=guard):
                text = part(page(guard), "Turn it off")
                self.assertIn("/plugin disable", text)
                self.assertIn("/hooks", text)

    def test_each_page_says_it_is_as_is(self):
        for guard in PLUGIN + BY_HAND_ONLY:
            with self.subTest(guard=guard):
                self.assertIn("as is", page(guard))

    def test_no_page_names_a_ticket_of_ours(self):
        files = [DOCS / f"{guard}.md" for guard in PLUGIN + BY_HAND_ONLY]
        for path in (*files, README, PLUGIN_JSON, MARKETPLACE_JSON, HOOKS_JSON, EXAMPLE_JSON):
            with self.subTest(file=str(path.relative_to(ROOT))):
                text = path.read_text(encoding="utf-8")
                self.assertIsNone(re.search(r"\b[\w-]+#\d+|\bdecision \d+|\bcard \d+", text))


if __name__ == "__main__":
    unittest.main()
