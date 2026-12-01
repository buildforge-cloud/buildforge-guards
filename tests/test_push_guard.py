"""guards/push_guard.py: it refuses a push to a protected branch and a merge,
it allows the push of a branch of one's own, and it never blocks work because
it could not read its own input, its config or its reader.

    python3 -m unittest discover -s tests

⚠️ **Both directions, because either alone is a guard that does not guard.**
A guard that misses `git push origin HEAD:main` refuses nothing that matters.
A guard that also refuses `git push -u origin issue-42` gets switched off, and
then it refuses nothing either.

Stdlib only, like the guard: a stranger runs these with nothing installed.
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
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "guards" / "push_guard.py"
README = ROOT / "README.md"

sys.path.insert(0, str(GUARD.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))  # support.py
import push_guard  # noqa: E402
from push_guard import refusal  # noqa: E402
from support import LIMIT, answer_of, run_guard as run_hook  # noqa: E402

GRAPHQL = "gh api graphql -f query='mutation {{ {name}(input: {{}}) {{ clientMutationId }} }}'"

# Refused with the default protected branches, main and master. Moved from the
# guard's first home, less the rules that home kept for its own agents.
REFUSED = {
    "a push to main": "git push origin main",
    "a push to master": "git push origin master",
    "HEAD to main": "git push origin HEAD:main",
    "HEAD to main's full ref": "git push origin HEAD:refs/heads/main",
    "HEAD to heads/main, which git reads as refs/heads/main": "git push origin HEAD:heads/main",
    "a branch forced onto main with +": "git push origin +issue-42:main",
    "+main, which is main": "git push origin +main",
    "--force to main": "git push --force origin main",
    "a delete of main": "git push origin :main",
    "--delete main": "git push origin --delete main",
    "--all, which names no branch": "git push --all origin",
    "--mirror": "git push --mirror origin",
    "--branches": "git push --branches origin",
    "a push that names nothing": "git push",
    "a push that names a remote and no branch": "git push origin",
    "HEAD alone, the current branch": "git push origin HEAD",
    "-o takes a value: origin is the remote and main the branch": "git push -o ci.skip origin main",
    "-o takes a value: no branch is named": "git push -o ci.skip origin",
    "git's own -C before push": "git -C /tmp/repo push origin main",
    "a push after &&": "git add . && git push origin main",
    "a push after ;": "git commit -m x; git push origin main",
    "a push on a later line": "git status\ngit push origin main",
    "a push behind a wrapper": "timeout 60 git push origin main",
    "a wildcard refspec": "git push origin 'refs/heads/*:refs/heads/*'",
    "a wildcard source alone": "git push --force origin 'refs/heads/*'",
    "gh pr merge": "gh pr merge 5 --squash",
    "gh pr merge with -R": "gh pr merge 5 -R owner/repo",
    "gh pr -R before merge": "gh pr -R owner/repo merge 5",
    "gh api PUT of a merge": "gh api -X PUT repos/owner/repo/pulls/5/merge",
    "gh api merge with a field and no method, which posts": "gh api repos/owner/repo/pulls/5/merge -f merge_method=squash",
    "gh api merge with a ?query": "gh api -X PUT 'repos/owner/repo/pulls/5/merge?merge_method=squash'",
    "gh api contents PUT, which commits to the default branch":
        "gh api -X PUT repos/owner/repo/contents/app.py -f message=x -f content=eA==",
    "gh api ref PATCH": "gh api -X PATCH repos/owner/repo/git/refs/heads/main -f sha=abc",
    "gh api merges": "gh api repos/owner/repo/merges -f base=main -f head=issue-5",
    "graphql mergePullRequest": GRAPHQL.format(name="mergePullRequest"),
    "graphql enablePullRequestAutoMerge": GRAPHQL.format(name="enablePullRequestAutoMerge"),
    "graphql mergeBranch": GRAPHQL.format(name="mergeBranch"),
    "graphql createCommitOnBranch": GRAPHQL.format(name="createCommitOnBranch"),
    "graphql updateRefs": GRAPHQL.format(name="updateRefs"),
    # Found by the self-review of the move into the pack:
    "a bare colon, which pushes every branch with a match": "git push origin :",
    "a forced bare colon": "git push origin +:",
    "a ref the shell fills in from a command": 'git push -u origin "$(git branch --show-current)"',
    "a ref the shell fills in from a variable": "git push origin $BRANCH",
    "a ref a loop fills in": "for b in main; do git push origin $b; done",
    "a ref in backticks": 'git push origin "`git branch --show-current`"',
    "git's --attr-source before push": "git --attr-source x push origin main",
    "a push behind nohup": "nohup git push origin main",
    "a push continued over two lines": "git \\\npush origin main",
    "a push after a heredoc whose end word is quoted": "cat <<\\EOF\nhello\nEOF\ngit push origin main",
    "a push in a heredoc fed to sudo bash": "sudo bash <<EOF\ngit push origin main\nEOF",
    "a push after a heredoc whose single-quoted end word keeps its backslash":
        "cat <<'E\\OF'\nhello\nE\\OF\ngit push origin main",
    "gh api with a full URL": "gh api -X PUT https://api.github.com/repos/o/r/pulls/5/merge",
    "gh api with a server's full URL": "gh api -X PUT https://git.example.com/api/v3/repos/o/r/pulls/5/merge",
    "gh api merge-upstream, which writes a fork's branch": "gh api -X POST repos/o/r/merge-upstream -f branch=main",
    "graphql enqueuePullRequest, which merges through the queue": GRAPHQL.format(name="enqueuePullRequest"),
    "graphql deleteRef": GRAPHQL.format(name="deleteRef"),
}

PASSES = {
    "a push to a branch of its own": "git push -u origin issue-42",
    "HEAD to a branch of its own": "git push origin HEAD:issue-42",
    "--force-with-lease to a branch of its own": "git push --force-with-lease origin issue-42",
    "-o takes a value: origin is the remote, issue-42 the branch": "git push -o ci.skip origin issue-42",
    "git's own -C, to a branch of its own": "git -C /tmp/repo push -u origin issue-42",
    "a tag": "git push origin refs/tags/v1.2",
    "a tag as the destination": "git push origin v1.2:refs/tags/v1.2",
    "a branch whose name only holds main": "git push origin main-fix",
    "staging, which no default lists": "git push origin staging",
    "other git": "git status && git log --oneline -3 main",
    "gh pr view": "gh pr view 5",
    "gh pr create": "gh pr create --draft --title x --body-file b.md",
    "gh api read of contents": "gh api repos/owner/repo/contents/app.py",
    "gh api GET of a merge, which only reads whether it merged": "gh api repos/owner/repo/pulls/5/merge",
    "gh api read of a pull": "gh api repos/owner/repo/pulls/5",
    "graphql read": "gh api graphql -f query='{ viewer { login } }'",
    "a bad quote, which bash refuses too": "git push origin 'main",
    "a commit message that names a push to main": "git commit -m 'git push origin main'",
    "a heredoc body that names one": "cat > notes.md <<'EOF'\ngit push origin main\nEOF",
    # Found by the self-review of the move into the pack:
    "--tags with no refspec, which pushes tags only": "git push origin --tags",
    "--tags with no remote either": "git push --tags",
    "a push of a branch of its own continued over two lines": "git push \\\n  origin issue-42",
    "gh api GET of a merge by its full URL": "gh api https://api.github.com/repos/o/r/pulls/5/merge",
}

# Each refusal's rule, by the name a wrapper can log it under.
RULES = [
    ("git push origin main", "default"),
    ("git push", "unnamed"),
    ("git push origin HEAD", "current"),
    ("git push origin 'refs/heads/*'", "wildcard"),
    ("git push origin :", "wildcard"),
    ("git push origin $BRANCH", "unnamed"),
    ("gh pr merge 5 --squash", "merge"),
    ("gh api -X PUT repos/o/r/pulls/5/merge", "api"),
    (GRAPHQL.format(name="mergePullRequest"), "graphql"),
]


class TheRules(unittest.TestCase):
    def test_each_is_refused(self):
        for label, command in REFUSED.items():
            with self.subTest(label, command=command):
                self.assertIsNotNone(refusal(command), f"{command!r} passed")

    def test_each_passes(self):
        for label, command in PASSES.items():
            with self.subTest(label, command=command):
                self.assertIsNone(refusal(command), f"{command!r} was refused")

    def test_each_refusal_names_its_rule(self):
        self.assertEqual([(command, (refusal(command) or ("none",))[0]) for command, _ in RULES], RULES)

    def test_a_push_to_main_says_main(self):
        self.assertIn("main", (refusal("git push origin main") or ("", ""))[1])

    def test_a_push_that_names_no_branch_says_to_name_it(self):
        self.assertIn("name the branch", (refusal("git push") or ("", ""))[1])

    def test_pair_a_listed_branch_is_refused_and_the_default_passes_it(self):
        listed = push_guard.DEFAULT_BRANCHES | {"staging"}
        self.assertIsNotNone(refusal("git push origin HEAD:refs/heads/staging", listed))
        self.assertIsNone(refusal("git push origin HEAD:refs/heads/staging"))


def run_guard(payload, *, cwd: Path, project: Path | None, guard: Path = GUARD,
              flags: tuple[str, ...] = ()) -> subprocess.CompletedProcess:
    return run_hook(payload, guard=guard, cwd=cwd, project=project, flags=flags)


class InAProject(unittest.TestCase):
    """A temporary project folder, with a space in its name on purpose, and a
    second folder that is neither the project nor the session's cwd."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.project = Path(scratch.name) / "a project"
        (self.project / ".claude").mkdir(parents=True)
        self.elsewhere = Path(scratch.name) / "elsewhere"
        self.elsewhere.mkdir()

    def write_config(self, text: str | bytes) -> None:
        path = self.project / ".claude" / "guards.json"
        if isinstance(text, bytes):
            path.write_bytes(text)
        else:
            path.write_text(text, encoding="utf-8")

    def configure(self, **push_guard_section) -> None:
        self.write_config(json.dumps({"push_guard": push_guard_section}))

    def decide(self, command: str, *, process_cwd: Path | None = None, project_env: bool = True) -> dict | None:
        payload = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(self.project)}
        return answer_of(run_guard(payload, cwd=process_cwd or self.elsewhere,
                                   project=self.project if project_env else None))

    def assertDenied(self, command: str, **kwargs) -> str:
        answer = self.decide(command, **kwargs)
        self.assertIsNotNone(answer, f"{command!r} was allowed")
        self.assertEqual(answer["permissionDecision"], "deny")
        return answer["permissionDecisionReason"]

    def assertAllowed(self, command: str, **kwargs) -> None:
        answer = self.decide(command, **kwargs)
        self.assertIsNone(answer, f"{command!r} was denied: {answer and answer['permissionDecisionReason']}")


class TheHookProcess(InAProject):
    def test_it_denies_and_says_what_works(self):
        """End to end through stdin/stdout, in the shape the harness uses."""
        reason = self.assertDenied("git push origin main")
        self.assertTrue(reason.startswith("push guard: "), reason)
        self.assertIn("git push -u origin <branch>", reason,
                      "the denial must hand back the command that WOULD work; a bare refusal "
                      "sends the reader looking for a way around it")

    def test_each_refused_call_is_refused_through_the_hook_too(self):
        """The hook reads a call only when it could hold a push or a merge:
        each refused call must get past that first look."""
        for label, command in REFUSED.items():
            with self.subTest(label, command=command):
                stdin = io.StringIO(json.dumps({"tool_input": {"command": command}}))
                stdout = io.StringIO()
                with mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": str(self.project)}):
                    self.assertEqual(push_guard.main(stdin, stdout, io.StringIO()), 0)
                self.assertIn('"permissionDecision": "deny"', stdout.getvalue(), f"{command!r} was allowed")

    def test_pair_a_push_of_a_branch_of_its_own_is_allowed(self):
        self.assertAllowed("git push -u origin issue-42")

    def test_a_malformed_payload_is_allowed_silently(self):
        for payload in ["not json at all", "[]", '{"tool_input": "git push origin main"}',
                        '{"tool_input": {"command": ["git", "push", "origin", "main"]}}', ""]:
            with self.subTest(payload=payload):
                done = run_guard(payload, cwd=self.elsewhere, project=self.project)
                self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)

    def test_its_own_error_allows_and_says_why(self):
        stdin = io.StringIO(json.dumps({"tool_input": {"command": "git push origin main"}}))
        stdout, stderr = io.StringIO(), io.StringIO()
        with mock.patch.object(push_guard, "refusal", side_effect=RuntimeError("a bug of its own")):
            self.assertEqual(push_guard.main(stdin, stdout, stderr), 0)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("a bug of its own", stderr.getvalue())

    def test_without_its_reader_beside_it_it_allows_and_says_why(self):
        """⚠️ A guard copied without shellparse.py must not block every call."""
        alone = self.elsewhere / "hooks" / "push_guard.py"
        alone.parent.mkdir()
        shutil.copy(GUARD, alone)
        payload = {"tool_name": "Bash", "tool_input": {"command": "git push origin main"}}
        done = run_guard(payload, cwd=self.elsewhere, project=self.project, guard=alone)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)
        self.assertIn("shellparse", done.stderr)

    def test_under_isolated_python_it_still_finds_its_reader(self):
        """`python3 -I` puts no script folder on the path, so that no file planted
        there runs; the guard finds shellparse.py beside itself."""
        payload = {"tool_name": "Bash", "tool_input": {"command": "git push origin main"}}
        answer = answer_of(run_guard(payload, cwd=self.elsewhere, project=self.project, flags=("-I",)))
        self.assertEqual(answer and answer["permissionDecision"], "deny")


class ProtectedBranches(InAProject):
    """`.claude/guards.json` adds protected branches to main and master, and
    never takes one away: a config can only add refusals."""

    def test_pair_staging_is_allowed_until_the_config_lists_it(self):
        self.assertAllowed("git push origin staging")
        self.configure(protected_branches=["staging"])
        self.assertDenied("git push origin staging")

    def test_a_listed_branch_is_read_through_its_full_ref(self):
        self.configure(protected_branches=["staging"])
        self.assertDenied("git push origin HEAD:refs/heads/staging")

    def test_the_list_adds_to_main_and_master_and_never_takes_them_away(self):
        self.configure(protected_branches=["staging"])
        self.assertDenied("git push origin main")
        self.assertDenied("git push origin master")
        self.assertAllowed("git push origin issue-42")

    def test_an_empty_list_keeps_main_and_master(self):
        self.configure(protected_branches=[])
        self.assertDenied("git push origin main")
        self.assertDenied("git push origin master")

    UNUSABLE = {
        "no file at all": None,
        "an empty file": "",
        "an empty object": "{}",
        "broken JSON": '{"push_guard": {"protected_branches": ["staging"',
        "JSON that is not an object": '["staging"]',
        "null": "null",
        "a section that is not an object": '{"push_guard": ["staging"]}',
        "a list given as a string": '{"push_guard": {"protected_branches": "staging"}}',
        "a list that is not all strings": '{"push_guard": {"protected_branches": ["staging", 1]}}',
        "the list in another guard's section": '{"compose_guard": {"protected_branches": ["staging"]}}',
        "Latin-1 bytes": b'{"push_guard": {"protected_branches": ["staging", "\xe6\xf8\xe5"]}}',
        # json raises RecursionError here, not ValueError.
        "nesting too deep to parse": "[" * 100_000 + "]" * 100_000,
    }

    def test_a_config_it_cannot_use_keeps_the_default(self):
        for label, text in self.UNUSABLE.items():
            with self.subTest(config=label):
                config = self.project / ".claude" / "guards.json"
                if text is None:
                    config.unlink(missing_ok=True)
                else:
                    self.write_config(text)
                self.assertDenied("git push origin main")
                self.assertAllowed("git push origin staging")

    def test_a_config_saved_as_utf16_is_read(self):
        """Some editors save JSON as UTF-16; JSON allows it, so the guard reads it."""
        text = json.dumps({"push_guard": {"protected_branches": ["staging"]}})
        for encoding in ("utf-16", "utf-32"):
            with self.subTest(encoding=encoding):
                self.write_config(text.encode(encoding))
                self.assertDenied("git push origin staging")

    def test_from_the_project_the_harness_names(self):
        self.configure(protected_branches=["staging"])
        self.assertDenied("git push origin staging", process_cwd=self.elsewhere)

    def test_from_the_hooks_own_folder_when_the_harness_names_none(self):
        self.configure(protected_branches=["staging"])
        self.assertDenied("git push origin staging", process_cwd=self.project, project_env=False)
        self.assertAllowed("git push origin staging", process_cwd=self.elsewhere, project_env=False)


class TheModule(unittest.TestCase):
    def test_it_has_a_version(self):
        self.assertRegex(getattr(push_guard, "__version__", ""), r"^\d+\.\d+\.\d+$")

    @unittest.skipUnless(hasattr(sys, "stdlib_module_names"), "Python 3.10 or newer names the standard library")
    def test_it_imports_only_the_standard_library_and_its_reader(self):
        tree = ast.parse(GUARD.read_text(encoding="utf-8"))
        imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                    for alias in node.names}
        imported |= {node.module.split(".")[0] for node in ast.walk(tree)
                     if isinstance(node, ast.ImportFrom) and node.module and node.level == 0}
        self.assertIn("shellparse", imported)
        self.assertEqual(sorted(imported - set(sys.stdlib_module_names) - {"__future__", "shellparse"}), [])

    def test_it_says_nothing_of_a_rule_log(self):
        self.assertIsNone(re.search(r"\[r:|rulelog", GUARD.read_text(encoding="utf-8")))

    def test_its_git_verb_is_the_reader_s_for_a_wrapper_that_calls_it(self):
        """A wrapper reads git's verb through this module: it stays, with the reader's one table."""
        self.assertEqual(push_guard.git_verb(["--namespace", "x", "-C", "d", "push", "origin"]), ["push", "origin"])
        self.assertNotIn("GIT_TAKES", vars(push_guard), "the table of git's options lives in shellparse.py only")


# Each gap the review of the move into the pack found: (what the README's
# "These are allowed today" says, a call that shows it). Each call pushes to
# main, or merges, and is allowed today.
MUTATION = "-f query='mutation { mergePullRequest(input: {}) { clientMutationId } }'"
GAPS = {
    "`gi''t push origin main`": "gi''t push origin main",
    "`true;>x git push origin main`": "true;>x git push origin main",
    "a heredoc on a line that ends in `|`": "cat <<EOF |\nEOF\ngit push origin main",
    "`git push origin {main,x}`": "git push origin {main,x}",
    "`git $'push' origin main`": "git $'push' origin main",
    "`gh api /graphql`": f"gh api /graphql {MUTATION}",
    "`gh api https://HOST/api/graphql`": f"gh api https://git.example.com/api/graphql {MUTATION}",
    "`gh -R OWNER/REPO pr merge 5`": "gh -R OWNER/REPO pr merge 5",
    "`gh repo sync`": "gh repo sync OWNER/REPO --branch main",
    "`eval 'git push origin main'`": "eval 'git push origin main'",
    "`coproc git push origin main`": "coproc git push origin main",
    "`source /dev/stdin <<EOF`": "source /dev/stdin <<EOF\ngit push origin main\nEOF",
    "`/usr/lib/git-core/git-push origin main`": "/usr/lib/git-core/git-push origin main",
    "a backslash and a new line inside double quotes": 'git push origin "ma\\\nin"',
    "`<<$'EOF'`": "cat <<$'EOF'\nhello\nEOF\ngit push origin main",
    '`<<$"EOF"`': 'cat <<$"EOF"\nhello\nEOF\ngit push origin main',
    "a bad quote in a heredoc fed to a shell": "bash <<EOF\nit's\nEOF\ngit push origin main",
}


def push_guard_section() -> str:
    """The README's push_guard section, up to the next `## ` heading."""
    text = README.read_text(encoding="utf-8")
    parts = text.split("\n## push_guard\n", 1)
    if len(parts) < 2:
        raise AssertionError("README.md has no `## push_guard` section")
    return parts[1].split("\n## ", 1)[0]


def blocks(text: str, language: str) -> list[str]:
    return re.findall(rf"```{language}\n(.*?)```", text, re.DOTALL)


class TheReadme(InAProject):
    """⚠️ The README is how a stranger installs this, so its snippets are run
    here as written: an install line that does not work is a guard that
    guards nothing, and nothing else fails to say so."""

    def hook_entry(self) -> tuple[str, dict]:
        for block in blocks(push_guard_section(), "json"):
            data = json.loads(block)
            for group in data.get("hooks", {}).get("PreToolUse", []):
                for hook in group.get("hooks", []):
                    if "push_guard.py" in hook.get("command", ""):
                        return group.get("matcher", ""), hook
        self.fail("README.md's push_guard section has no ```json block with a PreToolUse hook running push_guard.py")

    def install_as_the_readme_says(self) -> None:
        """Copy each guards/ file the install steps name into .claude/hooks/."""
        steps = push_guard_section().split("### Install by hand", 1)[1].split("\n### ", 1)[0]
        named = sorted(set(re.findall(r"`guards/([\w.]+\.py)`", steps)))
        self.assertIn("push_guard.py", named, "the install steps name no guards/push_guard.py")
        target = self.project / ".claude" / "hooks"
        target.mkdir(parents=True, exist_ok=True)
        for name in named:
            shutil.copy(GUARD.parent / name, target / name)

    def run_entry(self, command: str) -> subprocess.CompletedProcess:
        _, hook = self.hook_entry()
        env = {**os.environ, "CLAUDE_PROJECT_DIR": str(self.project)}
        payload = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(self.project)}
        return subprocess.run(
            ["bash", "-c", hook["command"]], input=json.dumps(payload), cwd=self.elsewhere,
            env=env, capture_output=True, text=True, timeout=LIMIT, check=False,
        )

    def test_the_hook_entry_fires_on_bash_with_a_timeout(self):
        matcher, hook = self.hook_entry()
        self.assertTrue(re.fullmatch(matcher, "Bash"), f"matcher {matcher!r} does not match Bash")
        self.assertGreater(hook.get("timeout", 0), 0, "the harness needs a timeout to stop a stuck hook")

    def test_the_hook_entry_pasted_as_written_denies(self):
        self.install_as_the_readme_says()
        answer = answer_of(self.run_entry("git push origin main"))
        self.assertEqual(answer and answer["permissionDecision"], "deny")
        self.assertIsNone(answer_of(self.run_entry("git push -u origin issue-42")))

    def test_a_missing_copy_never_blocks_every_bash_call(self):
        """⚠️ Exit 2 from a PreToolUse hook blocks the call, and `python3` exits
        2 on a missing script: with the file moved, every Bash call would stop."""
        done = self.run_entry("ls")
        self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)

    def test_each_git_or_gh_command_it_says_it_allows_is_allowed(self):
        """⚠️ Both lists are claims about the code: what it allows on purpose,
        and what it does not catch yet. Each git or gh command either names must
        be allowed, so a change to the rule fails here until the README says so."""
        section = push_guard_section()
        for intro in ("It allows:", "These are allowed today:"):
            self.assertIn(intro + "\n", section, f"the push_guard section has no {intro!r} list")
            listing = section.split(intro + "\n", 1)[1].lstrip("\n").split("\n\n", 1)[0]
            spans = [" ".join(span.split()) for span in re.findall(r"`([^`]+)`", listing)]
            commands = [span for span in spans if span.split()[:1] in (["git"], ["gh"])]
            self.assertTrue(commands, f"the README lists no git or gh command after {intro!r}")
            for command in commands:
                with self.subTest(command=command):
                    self.assertIsNone(refusal(command), f"the README says {command!r} is allowed; it is refused")

    def test_each_gap_it_names_is_allowed_through_the_hook(self):
        """⚠️ Each gap the review of the move into the pack found must be named
        before the repo goes public, and each is still allowed: a fix fails
        here until the README drops it. Through main(), whose first look at a
        call is where some of them slip by."""
        section = push_guard_section()
        intro = "These are allowed today:\n"
        named = " ".join(section.split(intro, 1)[1].lstrip("\n").split("\n\n", 1)[0].split())
        for phrase, command in GAPS.items():
            with self.subTest(phrase=phrase, command=command):
                self.assertIn(phrase, named, "the README's list does not name this gap")
                stdin = io.StringIO(json.dumps({"tool_input": {"command": command}}))
                stdout = io.StringIO()
                with mock.patch.dict(os.environ, {"CLAUDE_PROJECT_DIR": str(self.project)}):
                    self.assertEqual(push_guard.main(stdin, stdout, io.StringIO()), 0)
                self.assertEqual(stdout.getvalue(), "", f"{command!r} is refused: drop it from the README's list")

    def test_the_config_example_is_one_the_guard_reads(self):
        examples = [block for block in blocks(push_guard_section(), "json") if '"push_guard"' in block]
        self.assertEqual(len(examples), 1, "the push_guard section should hold one guards.json example")
        self.write_config(examples[0])
        branches = json.loads(examples[0])["push_guard"]["protected_branches"]
        added = [name for name in branches if name not in push_guard.DEFAULT_BRANCHES]
        self.assertTrue(added, "the example lists no branch beyond the default ones")
        self.assertDenied(f"git push origin {added[0]}")


if __name__ == "__main__":
    unittest.main()
