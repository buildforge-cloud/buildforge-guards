"""guards/compose_guard.py: it denies, it allows, and it never blocks work
because it could not read its own input or its own config.

    python3 -m unittest discover -s tests

⚠️ **Both directions, because either alone is a guard that does not guard.**
A guard that misses `docker compose up` denies nothing. A guard that also
blocks the scoped local stack, or a commit message that mentions the phrase,
gets switched off, and then it denies nothing either.

Stdlib only, like the guard: a stranger runs these with nothing installed.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "guards" / "compose_guard.py"
README = ROOT / "README.md"

sys.path.insert(0, str(GUARD.parent))
from compose_guard import verdict  # noqa: E402

# Every subprocess here ends inside this many seconds, or the test fails.
LIMIT = 30

DENIED = [
    "docker compose up -d",
    "docker compose up",
    "docker compose down",
    "docker compose restart api",
    "docker run -d --name x nginx",
    # A harmless first command must not smuggle the second one past.
    "cd /srv/shop && docker compose up -d",
    "echo hi; docker compose up -d",
    "ls && docker run nginx",
    # A prefix that is not the command.
    "sudo docker compose up -d",
    "DB_PASSWORD=x docker compose up -d",
    # -p ALONE is not enough: the real docker-compose.yml's container_name
    # keys are absolute and ignore the project name entirely.
    "docker compose -p shop-localtest up -d",
    # And neither is -f alone, if it names the real file.
    "docker compose -f docker-compose.yml up -d",
]

ALLOWED = [
    # The scoped local stack: BOTH flags, so the author thought about it.
    "docker compose -p shop-localtest -f docker-compose.local.yml up -d",
    # Read-only, which is what you should run first.
    "docker compose ps",
    "docker compose logs -f api",
    "docker compose config",
    "docker ps",
    "docker ps -a",
    "docker logs shop_api",
    "docker inspect proxy-1",
    "docker images",
    # Changes nothing about what is running.
    "docker exec shop_auth cat /etc/hostname",
    "docker cp shop_auth:/etc/hostname ./hostname",
    "docker build -t x-verify ./backend",
    # Not docker at all.
    "python3 -m unittest",
    "gh workflow run deploy.yml",
    "grep -rn 'docker compose up' docs/",
]

# ⚠️ **The first version of the guard denied the first two of these within
# ten minutes of being wired, while its own author was writing it.** Neither
# touches a container: one is a commit message explaining the hook, the other
# a script quoting the phrase. They are pinned here by name.
ALLOWED_REGRESSIONS = {
    "a commit message that explains this hook (heredoc body is data)": (
        'git commit -q -m "$(cat <<\'MSG\'\n'
        "Turn the host's worst footgun into a PreToolUse hook\n\n"
        "PHRASE from any project directory recreates the REAL live\n"
        "containers on this host.\n"
        'MSG\n)" && git log --oneline -5'
    ),
    "a python script that quotes the phrase (a quoted arg is ONE token)": (
        'python3 -c "\nmsg = \'PHRASE -d\'\nprint(msg)\n"'
    ),
    "grep over the docs for the phrase": "grep -rn 'PHRASE' docs/",
    "a heredoc writing a doc that mentions it": (
        "cat > /abs/notes.md <<'EOF'\nPHRASE recreates live containers.\nEOF"
    ),
}


# ⚠️ **An earlier version of the guard ALLOWED each of these**, found by a
# review of the move to this repo: the rule already denies the command, but
# the guard never looked at it. PHRASE is assembled as above.
HOLES = {
    "a command on the next line": "echo hi\nPHRASE -d",
    "a second compose on the next line": "docker compose ps\nPHRASE -d",
    "a line after a comment with an apostrophe": "echo hi # don't\nPHRASE -d",
    "a command joined by a backslash-newline": "docker compose \\\n  up -d",
    "a line after an escaped backslash at a line's end": "echo \\\\\nPHRASE -d",
    "a compose after a read-only compose": "docker compose ps && PHRASE -d",
    "a compose after a scoped stack": (
        "docker compose -p shop-localtest -f docker-compose.local.yml up -d; PHRASE -d"),
    "after if": "if PHRASE -d; then echo ok; fi",
    "after elif": "if false; then :; elif PHRASE -d; then :; fi",
    "after while": "while docker run x; do sleep 1; done",
    "after until": "until PHRASE -d; do :; done",
    "after !": "! PHRASE -d",
    "a line after a here-string": "cat <<< hi\nPHRASE -d",
    # The `;` put after each newline was read with a `(`, `|` or redirect
    # right after it as ONE token (`;(`), which separates nothing.
    "a later line that starts with (": "echo hi\n(PHRASE -d)",
    "a later line that starts with |": "echo hi\n| PHRASE -d",
    "a later line that starts with a redirect": "echo hi\n>log PHRASE -d",
}

# And what those fixes must leave alone.
NOT_HOLES = {
    "a scoped stack continued on the next line": (
        "docker compose \\\n  -p shop-localtest -f docker-compose.local.yml up -d"),
    "two read-only composes": "docker compose ps && docker compose logs api",
    "a comment line that mentions the phrase": "# never run PHRASE here\nls",
    "a quoted string over two lines that mentions it": "echo 'first line\nPHRASE'",
    "a quoted second line that starts with (": "echo 'first line\n(PHRASE -d)'",
}


class TheHolesAnEarlierVersionHad(unittest.TestCase):
    def test_each_is_denied(self):
        for label, template in HOLES.items():
            command = template.replace("PHRASE", "docker " + "compose up")
            with self.subTest(label=label):
                self.assertIsNotNone(verdict(command), f"{label}: was allowed\n{command}")

    def test_a_continued_line_is_named_as_one_command(self):
        reason = verdict("docker compose \\\n  up -d") or ""
        self.assertIn("`docker compose up`", reason)

    def test_what_the_fixes_leave_alone_is_allowed(self):
        for label, template in NOT_HOLES.items():
            command = template.replace("PHRASE", "docker " + "compose up")
            with self.subTest(label=label):
                self.assertIsNone(verdict(command), f"{label}: was denied\n{command}")


class TheRule(unittest.TestCase):
    """The rule with no config: what the guard refuses out of the box."""

    def test_it_denies_what_recreates_a_live_container(self):
        for command in DENIED:
            with self.subTest(command=command):
                self.assertIsNotNone(verdict(command), f"{command!r} was allowed")

    def test_it_allows_ordinary_work(self):
        for command in ALLOWED:
            with self.subTest(command=command):
                self.assertIsNone(
                    verdict(command),
                    f"{command!r} was denied. A guard that blocks correct work gets "
                    "switched off, and then it blocks nothing at all.",
                )

    def test_data_that_merely_mentions_the_phrase_is_allowed(self):
        for label, template in sorted(ALLOWED_REGRESSIONS.items()):
            # Assembled, so this file does not itself read as the command.
            command = template.replace("PHRASE", "docker " + "compose up")
            with self.subTest(label=label):
                self.assertIsNone(verdict(command), f"{label}: was denied\n{command}")

    def test_it_fails_open_on_junk(self):
        """⚠️ A guard that refuses work because it could not parse its input
        is worse than the collision it prevents, and this one can refuse work."""
        for junk in ["", "docker", "docker compose", "'unterminated", "docker run"]:
            with self.subTest(junk=junk):
                try:
                    verdict(junk)
                except Exception as exc:  # noqa: BLE001
                    self.fail(f"verdict({junk!r}) raised {exc!r} instead of answering")


def run_guard(payload, *, cwd: Path, project: Path | None) -> subprocess.CompletedProcess:
    """The guard as the harness runs it: a JSON payload on stdin.

    `project` is what `$CLAUDE_PROJECT_DIR` names; None leaves it unset. The
    caller's own `$CLAUDE_PROJECT_DIR` is never passed on, so a config in the
    checkout running these tests cannot change their answers."""
    env = {key: value for key, value in os.environ.items() if key != "CLAUDE_PROJECT_DIR"}
    if project is not None:
        env["CLAUDE_PROJECT_DIR"] = str(project)
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return subprocess.run(
        [sys.executable, str(GUARD)],
        input=text, capture_output=True, text=True, cwd=cwd, env=env,
        timeout=LIMIT, check=False,
    )


def answer_of(done: subprocess.CompletedProcess) -> dict | None:
    """The hook's decision, or None when it printed nothing (allowed)."""
    if done.returncode != 0:
        raise AssertionError(f"the guard exited {done.returncode}: {done.stderr}")
    if not done.stdout.strip():
        return None
    return json.loads(done.stdout)["hookSpecificOutput"]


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

    def configure(self, **compose_guard) -> None:
        self.write_config(json.dumps({"compose_guard": compose_guard}))

    def write_compose(self, name: str, text: str, folder: Path | None = None) -> None:
        path = (folder or self.project) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def decide(self, command: str, *, session_cwd: Path | None = None,
               process_cwd: Path | None = None, project_env: bool = True) -> dict | None:
        """Run the guard on `command` as the session in `session_cwd` (the
        project by default) would; the hook process itself runs elsewhere."""
        payload = {"tool_name": "Bash", "tool_input": {"command": command},
                   "cwd": str(session_cwd or self.project)}
        if session_cwd is False:
            del payload["cwd"]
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


SCOPED = "docker compose -p shop-localtest -f {file} up -d"


class TheHookProcess(InAProject):
    def test_it_denies_and_explains(self):
        """End to end through stdin/stdout, in the shape the harness uses."""
        reason = self.assertDenied("docker compose up -d")
        self.assertTrue(
            "localtest" in reason and "docker-compose.local.yml" in reason,
            "the denial must hand back the command that WOULD work; a bare refusal "
            "sends the reader looking for a way around it.\n" + reason,
        )

    def test_a_malformed_payload_is_allowed_silently(self):
        for payload in ["not json at all", "[]", '{"tool_input": "docker compose up"}',
                        '{"tool_input": {"command": ["docker", "compose", "up"]}}']:
            with self.subTest(payload=payload):
                done = run_guard(payload, cwd=self.elsewhere, project=self.project)
                self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)


class AConfigItCannotUse(InAProject):
    """⚠️ A config the guard cannot use is ignored, and the rule above still
    holds: a typo in an optional file must not switch the guard off, and must
    never make it block work by itself."""

    UNUSABLE = {
        "no file at all": None,
        "an empty file": "",
        "an empty object": "{}",
        "broken JSON": '{"compose_guard": {"protected_compose_files": [',
        "JSON that is not an object": "[]",
        "a string": '"docker-compose.local.yml"',
        "null": "null",
        "a section that is not an object": '{"compose_guard": ["docker-compose.local.yml"]}',
        "a list given as a string": '{"compose_guard": {"protected_compose_files": "docker-compose.local.yml"}}',
        "a list that is not all strings": '{"compose_guard": {"protected_compose_files": ["docker-compose.local.yml", 1]}}',
        "Latin-1 bytes": b'{"compose_guard": {"protected_compose_files": ["\xe6\xf8\xe5.yml"]}}',
        # json raises RecursionError here, not ValueError.
        "nesting too deep to parse": "[" * 100_000 + "]" * 100_000,
    }

    def test_it_keeps_the_default_rule(self):
        for label, text in self.UNUSABLE.items():
            with self.subTest(config=label):
                config = self.project / ".claude" / "guards.json"
                if text is None:
                    config.unlink(missing_ok=True)
                else:
                    self.write_config(text)
                self.assertDenied("docker compose up -d")
                self.assertAllowed(SCOPED.format(file="docker-compose.local.yml"))

    def test_a_bad_key_does_not_cost_the_good_one(self):
        self.write_config(json.dumps({"compose_guard": {
            "protected_compose_files": ["docker-compose.prod.yml"],
            "protected_containers": "shop_db",
        }}))
        self.assertDenied(SCOPED.format(file="docker-compose.prod.yml"))

    def test_a_config_saved_as_utf16_is_read(self):
        """Some editors save JSON as UTF-16; JSON allows it, so the guard reads it."""
        text = json.dumps({"compose_guard": {"protected_compose_files": ["docker-compose.prod.yml"]}})
        for encoding in ("utf-16", "utf-32"):
            with self.subTest(encoding=encoding):
                self.write_config(text.encode(encoding))
                self.assertDenied(SCOPED.format(file="docker-compose.prod.yml"))


class ProtectedComposeFiles(InAProject):
    """`-f <file>` scopes a stack only when the file is not one the config
    calls protected: a protected file starts the live containers, whatever
    project name `-p` gives them."""

    def setUp(self):
        super().setUp()
        self.configure(protected_compose_files=["docker-compose.prod.yml"])

    def test_a_protected_file_is_denied_and_an_unlisted_one_allowed(self):
        reason = self.assertDenied(SCOPED.format(file="docker-compose.prod.yml"))
        self.assertIn("docker-compose.prod.yml", reason, "the denial must name the file")
        self.assertAllowed(SCOPED.format(file="docker-compose.local.yml"))

    def test_it_matches_by_file_name_in_any_folder(self):
        for path in ("deploy/docker-compose.prod.yml", "./docker-compose.prod.yml",
                     "/srv/shop/docker-compose.prod.yml"):
            with self.subTest(path=path):
                self.assertDenied(SCOPED.format(file=path))

    def test_a_name_that_only_contains_a_protected_one_is_not_it(self):
        self.assertAllowed(SCOPED.format(file="docker-compose.prod.yml.example"))
        self.assertAllowed(SCOPED.format(file="old-docker-compose.prod.yml"))

    def test_any_one_of_several_files_is_enough(self):
        self.assertDenied("docker compose -p shop-localtest -f docker-compose.local.yml "
                          "-f docker-compose.prod.yml up -d")

    def test_the_long_flag_counts_too(self):
        self.assertDenied("docker compose --project-name shop-localtest "
                          "--file docker-compose.prod.yml up -d")

    def test_reading_a_protected_stack_is_still_allowed(self):
        for command in ("docker compose -f docker-compose.prod.yml ps",
                        "docker compose -f docker-compose.prod.yml logs -f api",
                        "docker compose -f docker-compose.prod.yml config"):
            with self.subTest(command=command):
                self.assertAllowed(command)


class ProtectedContainers(InAProject):
    """⚠️ `-p` renames a stack's containers only where the file gives them no
    `container_name:` of their own. A scoped file that fixes a protected name
    recreates that live container anyway."""

    LOCAL = "docker-compose.local.yml"

    def setUp(self):
        super().setUp()
        self.configure(protected_containers=["shop_db"])

    def scoped_file_says(self, line: str, folder: Path | None = None) -> None:
        self.write_compose(self.LOCAL, f"services:\n  db:\n    image: postgres\n    {line}\n", folder)

    def test_a_protected_name_is_denied_and_a_longer_one_allowed(self):
        self.scoped_file_says("container_name: shop_db")
        reason = self.assertDenied(SCOPED.format(file=self.LOCAL))
        self.assertIn("shop_db", reason, "the denial must name the container")
        self.scoped_file_says("container_name: shop_db_test")
        self.assertAllowed(SCOPED.format(file=self.LOCAL))

    def test_quotes_and_a_trailing_comment_are_not_part_of_the_name(self):
        for line in ('container_name: "shop_db"', "container_name: 'shop_db'",
                     "container_name: shop_db  # the live one", "container_name:   shop_db"):
            with self.subTest(line=line):
                self.scoped_file_says(line)
                self.assertDenied(SCOPED.format(file=self.LOCAL))

    def test_a_commented_out_name_is_not_a_name(self):
        self.scoped_file_says("# container_name: shop_db")
        self.assertAllowed(SCOPED.format(file=self.LOCAL))

    def test_the_file_is_read_where_the_session_is(self):
        """The command's `-f` is relative to the session's cwd (the payload's
        `cwd`), not to the folder the hook process happens to run in."""
        session = self.project / "sub dir"
        self.scoped_file_says("container_name: shop_db", folder=session)
        self.assertDenied(SCOPED.format(file=self.LOCAL), session_cwd=session)

    def test_with_no_cwd_in_the_payload_the_file_is_read_from_the_hooks_own(self):
        self.scoped_file_says("container_name: shop_db", folder=self.elsewhere)
        self.assertDenied(SCOPED.format(file=self.LOCAL), session_cwd=False)

    def test_a_stray_byte_that_is_not_utf8_does_not_hide_the_name(self):
        path = self.project / self.LOCAL
        path.write_bytes(b"# caf\xe9 stack\nservices:\n  db:\n    container_name: shop_db\n")
        self.assertDenied(SCOPED.format(file=self.LOCAL))

    def test_a_cwd_that_is_not_a_string_reads_from_the_hooks_own(self):
        self.scoped_file_says("container_name: shop_db", folder=self.elsewhere)
        payload = {"tool_name": "Bash", "cwd": 5,
                   "tool_input": {"command": SCOPED.format(file=self.LOCAL)}}
        answer = answer_of(run_guard(payload, cwd=self.elsewhere, project=self.project))
        self.assertEqual(answer and answer["permissionDecision"], "deny")

    @unittest.skipUnless(hasattr(os, "mkfifo"), "named pipes are POSIX")
    def test_a_named_pipe_is_not_read(self):
        """⚠️ Opening a pipe waits for a writer that never comes: the hook
        would hang until the harness kills it, on every such call."""
        os.mkfifo(self.project / "pipe.yml")
        self.assertAllowed(SCOPED.format(file="pipe.yml"))

    def test_a_file_it_cannot_read_is_allowed(self):
        """compose fails on a file it cannot read too, so nothing is recreated."""
        self.assertAllowed(SCOPED.format(file="no-such-file.yml"))

    def test_reading_the_stack_is_still_allowed(self):
        self.scoped_file_says("container_name: shop_db")
        self.assertAllowed(f"docker compose -p shop-localtest -f {self.LOCAL} ps")


class WhereTheConfigIsRead(InAProject):
    def test_from_the_project_the_harness_names(self):
        self.configure(protected_compose_files=["docker-compose.prod.yml"])
        self.assertDenied(SCOPED.format(file="docker-compose.prod.yml"),
                          session_cwd=self.elsewhere, process_cwd=self.elsewhere)

    def test_from_the_hooks_own_folder_when_the_harness_names_none(self):
        self.configure(protected_compose_files=["docker-compose.prod.yml"])
        self.assertDenied(SCOPED.format(file="docker-compose.prod.yml"),
                          process_cwd=self.project, project_env=False)
        self.assertAllowed(SCOPED.format(file="docker-compose.prod.yml"),
                           process_cwd=self.elsewhere, project_env=False)


def readme_blocks(language: str) -> list[str]:
    text = README.read_text(encoding="utf-8")
    return re.findall(rf"```{language}\n(.*?)```", text, re.DOTALL)


class TheReadme(InAProject):
    """⚠️ The README is how a stranger installs this, so its snippets are run
    here as written: an install line that does not work is a guard that
    guards nothing, and nothing else fails to say so."""

    def hook_entry(self) -> tuple[str, dict]:
        for block in readme_blocks("json"):
            data = json.loads(block)
            for group in data.get("hooks", {}).get("PreToolUse", []):
                for hook in group.get("hooks", []):
                    if "compose_guard.py" in hook.get("command", ""):
                        return group.get("matcher", ""), hook
        self.fail("README.md has no ```json block with a PreToolUse hook running compose_guard.py")

    def install_as_the_readme_says(self) -> None:
        target = self.project / ".claude" / "hooks" / "compose_guard.py"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(GUARD, target)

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
        answer = answer_of(self.run_entry("docker compose up -d"))
        self.assertEqual(answer and answer["permissionDecision"], "deny")
        self.assertIsNone(answer_of(self.run_entry("docker compose ps")))

    def test_a_missing_copy_never_blocks_every_bash_call(self):
        """⚠️ Exit 2 from a PreToolUse hook blocks the call, and `python3` exits
        2 on a missing script: with the file moved, every Bash call would stop."""
        done = self.run_entry("ls")
        self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)

    def test_the_config_example_is_one_the_guard_reads(self):
        examples = [block for block in readme_blocks("json") if '"compose_guard"' in block]
        self.assertEqual(len(examples), 1, "README.md should hold one guards.json example")
        self.write_config(examples[0])
        files = json.loads(examples[0])["compose_guard"]["protected_compose_files"]
        self.assertTrue(files, "the example lists no protected compose file")
        self.assertDenied(SCOPED.format(file=files[0]))


class TheCiWorkflow(unittest.TestCase):
    """Read as text: the tests stay stdlib only, so no YAML parser."""

    WORKFLOWS = ROOT / ".github" / "workflows"

    def test_no_workflow_runs_on_a_self_hosted_runner(self):
        """⚠️ This repo is meant to go public, where a pull request runs a
        stranger's branch: never on a machine of ours."""
        workflows = sorted(self.WORKFLOWS.glob("*.y*ml"))
        self.assertTrue(workflows, "no workflow found, so this checks nothing")
        for path in workflows:
            with self.subTest(workflow=path.name):
                self.assertNotIn("self-hosted", path.read_text(encoding="utf-8"))

    def test_a_job_named_test_runs_these_tests_on_every_pull_request(self):
        text = (self.WORKFLOWS / "test.yml").read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^on:\n  pull_request:\n")
        self.assertRegex(text, r"(?m)^permissions:\n  contents: read\n")
        self.assertRegex(text, r"(?m)^  test:\n    runs-on: ubuntu-latest\n")
        self.assertIn("run: python3 -m unittest discover -v -s tests\n", text)


if __name__ == "__main__":
    unittest.main()
