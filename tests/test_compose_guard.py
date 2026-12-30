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

import inspect
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "guards" / "compose_guard.py"
PAGE = ROOT / "docs" / "compose_guard.md"
# What it imports from its own folder.
HELPERS = ("compose_wrappers", "compose_rule")

sys.path.insert(0, str(GUARD.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))  # support.py
import compose_guard  # noqa: E402
from compose_guard import verdict  # noqa: E402
from support import LIMIT, answer_of, run_guard as run_hook  # noqa: E402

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


# ⚠️ **0.1.1 ALLOWED each of these, and listed them in the README as what it
# does not catch.** Each starts, stops or freezes a live container.
GAPS = {
    # The compose subcommands that change a running stack, besides up.
    "compose stop": "docker compose stop",
    "compose stop of one service": "docker compose stop api",
    "compose kill": "docker compose kill",
    "compose rm -s": "docker compose rm -s",
    "compose rm --stop": "docker compose rm --stop -f",
    "compose rm with s in a cluster": "docker compose rm -fsv",
    "compose run": "docker compose run --rm api ls",
    "compose pause": "docker compose pause",
    "compose scale": "docker compose scale api=2",
    "compose watch": "docker compose watch",
    # docker by another name.
    "the hyphenated docker-compose": "docker-compose up -d",
    "docker-compose by full path": "/usr/local/bin/docker-compose up -d",
    "docker by full path": "/usr/bin/docker compose up -d",
    "docker run by full path": "/usr/bin/docker run nginx",
    # A wrapper that runs the command after it, and the wrapper's own options.
    "sudo -E": "sudo -E docker compose up -d",
    "sudo VAR=1": "sudo DB_PASSWORD=x docker compose up -d",
    "sudo -u and its user": "sudo -u root docker compose up -d",
    "sudo -Eu and its user": "sudo -Eu root docker compose up -d",
    "sudo -uroot, the user attached": "sudo -uroot docker compose up -d",
    "sudo --": "sudo -- docker compose up -d",
    "sudo by full path": "/usr/bin/sudo docker compose up -d",
    "timeout and its duration": "timeout 600 docker compose up -d",
    "timeout with a signal": "timeout -s KILL 10m docker compose up -d",
    "nice": "nice docker compose up -d",
    "nice -n and its value": "nice -n 10 docker compose up -d",
    "command": "command docker compose up -d",
    "stdbuf with its mode attached": "stdbuf -oL docker compose up -d",
    "stdbuf with its mode apart": "stdbuf -o L docker compose up -d",
    "env -i": "env -i docker compose up -d",
    "wrappers stacked": "sudo -E timeout 600 nice -n 5 docker compose up -d",
    # docker's own options before the subcommand.
    "docker --context": "docker --context prod compose up -d",
    "docker --context=": "docker --context=prod compose up -d",
    "docker -H": "docker -H ssh://deploy@host compose up -d",
    "docker --log-level before run": "docker --log-level debug run nginx",
    "docker -D": "docker -D compose up -d",
    # The same command under its other name.
    "docker container run": "docker container run -d nginx",
    "docker container create": "docker container create nginx",
    "docker create": "docker create nginx",
    # A string that a shell or eval runs.
    "bash -c": "bash -c 'docker compose up -d'",
    "sh -c": 'sh -c "docker compose up -d"',
    "zsh -c": "zsh -c 'docker compose up -d'",
    "dash -c": "dash -c 'docker compose up -d'",
    "ksh -c": "ksh -c 'docker compose up -d'",
    "bash -lc": "bash -lc 'docker compose up -d'",
    "bash -o pipefail -c": "bash -o pipefail -c 'docker compose up -d'",
    "bash +o histexpand -c": "bash +o histexpand -c 'docker compose up -d'",
    "bash -O extglob -c": "bash -O extglob -c 'docker compose up -d'",
    "bash +O extglob -c": "bash +O extglob -c 'docker compose up -d'",
    "bash -euo pipefail -c, o last in a cluster": "bash -euo pipefail -c 'docker compose up -d'",
    "bash -eo pipefail -c": "bash -eo pipefail -c 'docker compose up -d'",
    "bash --rcfile file -c": "bash --rcfile /dev/null -c 'docker compose up -d'",
    "bash --init-file file -c": "bash --init-file /dev/null -c 'docker compose up -d'",
    # Found by the self-review of this change.
    "a redirect, with its fd number, before the command": "2>/dev/null docker compose up -d",
    "an empty project name": "docker compose -p '' -f docker-compose.local.yml up -d",
    "an empty file name": "docker compose -p shop-localtest --file= up -d",
    "an empty project name after a real one, the last one winning": (
        "docker compose -p shop-localtest -p '' -f docker-compose.local.yml up -d"),
    "compose rm --stop=true": "docker compose rm --stop=true",
    "bash by full path": "/bin/bash -c 'docker compose up -d'",
    "sudo bash -c, after a cd": "sudo bash -c 'cd /srv/shop && docker compose up -d'",
    "a -c string inside another": "bash -c \"sh -c 'docker compose up -d'\"",
    "eval of a string": "eval 'docker compose up -d'",
    "eval of words": "eval docker compose up -d",
    # ⚠️ After the subcommand, -p and -f mean other things: they scope nothing.
    "-p and -f after the subcommand": (
        "docker compose up -d -p shop-localtest -f docker-compose.local.yml"),
    "rm's -f is force, not a file": "docker compose -p shop rm -s -f",
    "run's -p is publish, not a project": (
        "docker compose -f docker-compose.local.yml run -p 80:80 api"),
}

# ⚠️ An option that takes a value, with the value as the next word: unless
# the guard knows the option takes one, it reads the VALUE as the command and
# never reaches docker. From each program's own manual.
OPTIONS_WITH_A_VALUE = {
    "sudo": ["-u root", "--user root", "-g staff", "--group staff", "-U root",
             "--other-user root", "-C 3", "--close-from 3", "-D /srv", "--chdir /srv",
             "-R /", "--chroot /", "-r role", "--role role", "-t type", "--type type",
             "-T 60", "--command-timeout 60", "-p pw:", "--prompt pw:", "-c class",
             "--login-class class", "-h localhost", "--host localhost", "-a type",
             "--auth-type type"],
    "env": ["-u HOME", "--unset HOME", "-C /srv", "--chdir /srv", "-a name", "--argv0 name"],
    "doas": ["-u deploy", "-a style"],  # not -C: doas then only checks its config
    "watch": ["-n 5", "--interval 5", "-q 3", "--equexit 3"],
    "timeout": ["-s KILL 60", "--signal KILL 60", "-k 5 60", "--kill-after 5 60"],
    "nice": ["-n 5", "--adjustment 5"],
    "stdbuf": ["-i 0", "--input 0", "-o L", "--output L", "-e 0", "--error 0"],
    "time": ["-f %e", "--format %e", "-o times.txt", "--output times.txt"],
    "exec": ["-a name"],
    "xargs": ["-a list.txt", "--arg-file list.txt", "-d ,", "--delimiter ,", "-E END",
              "-I X", "-L 1", "-n 1", "--max-args 1", "-P 4", "--max-procs 4", "-s 4096",
              "--max-chars 4096", "--process-slot-var SLOT"],
    "docker": ["-c prod", "--context prod", "--config /etc/docker", "-H tcp://host:2376",
               "--host tcp://host:2376", "-l debug", "--log-level debug",
               "--tlscacert ca.pem", "--tlscert cert.pem", "--tlskey key.pem"],
}


# 0.1.1 denied these too, and reading the subcommand properly must not lose
# them: an option before the subcommand whose value is not the subcommand.
KEPT = {
    "an --env-file before up": "docker compose --env-file .env.prod up -d",
    "a --profile before up": "docker compose --profile web up -d",
    "an option compose may add later, before up": "docker compose --new-option value up -d",
    # An empty value is a word too: dropped, `--profile` took `up` as its value.
    "an empty option value before up": "docker compose --profile '' up -d",
    # The wrappers 0.1.1 read through, now in the same table as the new ones.
    "nohup": "nohup docker compose up -d",
    "setsid": "setsid docker compose up -d",
    "time": "time docker compose up -d",
    "exec": "exec docker compose up -d",
    "xargs": "xargs docker compose up -d",
}

# And what closing those gaps must leave alone.
GAPS_LEFT_ALONE = {
    # The correct forms 0.1.1 denied.
    "--project-name= and --file=": (
        "docker compose --project-name=shop-localtest --file=docker-compose.local.yml up -d"),
    "-p and -f with the value attached": (
        "docker compose -pshop-localtest -fdocker-compose.local.yml up -d"),
    "-p= and -f=": "docker compose -p=shop-localtest -f=docker-compose.local.yml up -d",
    "a restart run inside a container": "docker compose exec web restart",
    # Starting an existing container recreates nothing, and a stop, restore,
    # start sequence must be able to finish.
    "docker start": "docker start shop_api",
    "docker container start": "docker container start shop_api",
    # Removing stopped containers stops nothing.
    "compose rm": "docker compose rm",
    "compose rm -f": "docker compose rm -f",
    "compose rm --volumes, an s in a long option": "docker compose rm --volumes",
    "compose rm --stop=false": "docker compose rm --stop=false",
    # The new subcommands, scoped.
    "a scoped stop": "docker compose -p shop-localtest -f docker-compose.local.yml stop",
    "a scoped run": "docker compose -p shop-localtest -f docker-compose.local.yml run --rm api ls",
    "a scoped docker-compose": "docker-compose -p shop-localtest -f docker-compose.local.yml up -d",
    # Read-only, behind each new way in.
    "docker-compose ps": "docker-compose ps",
    "sudo -E docker ps": "sudo -E docker ps",
    "timeout before compose ps": "timeout 10 docker compose ps",
    "command -v docker": "command -v docker",
    "docker --context before ps": "docker --context prod ps",
    "docker -H before compose ps": "docker -H ssh://deploy@host compose ps",
    "docker container ls": "docker container ls",
    "docker container inspect": "docker container inspect shop_api",
    "bash -c of a read-only command": "bash -c 'docker compose ps'",
    "bash -c that only echoes the phrase": "bash -c 'echo \"docker compose up\"'",
    "eval of a read-only command": "eval 'docker compose logs api'",
}


class TheGapsClosedIn020(unittest.TestCase):
    def test_each_is_denied(self):
        for label, command in GAPS.items():
            with self.subTest(label=label):
                self.assertIsNotNone(verdict(command), f"{label}: was allowed\n{command}")

    def test_an_option_and_its_value_are_skipped_before_the_command(self):
        for program, options in OPTIONS_WITH_A_VALUE.items():
            for option in options:
                if program == "docker":
                    command = f"docker {option} compose up -d"
                else:
                    command = f"{program} {option} docker compose up -d"
                with self.subTest(command=command):
                    self.assertIsNotNone(verdict(command), f"was allowed\n{command}")

    def test_a_compose_option_value_named_like_a_subcommand_hides_nothing(self):
        """⚠️ 0.1.1 denied `--profile build up`: a profile named `build` must
        not be read as the subcommand. compose's own options that take a
        value, from `docker compose --help` and docker-compose 1.x."""
        for option in ("--ansi", "--env-file", "--parallel", "--profile", "--progress",
                       "--project-directory", "--workdir", "-c", "--context", "-H", "--host",
                       "--log-level", "--tlscacert", "--tlscert", "--tlskey"):
            command = f"docker compose {option} build up -d"
            with self.subTest(command=command):
                self.assertIsNotNone(verdict(command), f"was allowed\n{command}")

    def test_an_assignment_before_the_command_is_one_word(self):
        """Nothing in a subscript, or in the `${...}` of an assignment, ends
        its word: every release up to 0.4.1 read the `2]=5` as the command."""
        for word in ("a[1<<2]=5", "a[1 << 2]=5", "a[1>2]=5", "a[1 + 2]=5", "a[1\n+2]=5", "b=$[1 + 2]", "b=1 a[1<<2]=5",
                     "2>f a[1<<2]=5", "b=${x:-a b}", "b=${x:-a;b}", "b=${x:-${y:-a b}}"):
            with self.subTest(word=word):
                self.assertIsNotNone(verdict(f"{word} docker compose up -d"), f"{word}: was allowed")

    def test_what_runs_inside_such_a_word_is_still_read(self):
        for word in ("a[$(docker compose up -d)]=5", "b=${x:-$(docker compose up -d)}", "b=$[ $(docker compose up -d) ]"):
            with self.subTest(word=word):
                self.assertIsNotNone(verdict(word), f"{word}: was allowed")

    def test_a_default_that_is_no_assignment_is_read_as_before(self):
        self.assertIsNotNone(verdict("eval ${x:-a; docker compose up -d}"), "eval runs it")
        for line in ("b=${x:-a b} docker compose ps", "a[1<<2]=5 docker ps", "b=${x:-docker compose up -d} ls"):
            with self.subTest(line=line):
                self.assertIsNone(verdict(line), f"was denied\n{line}")

    def test_what_was_denied_already_still_is(self):
        for label, command in KEPT.items():
            with self.subTest(label=label):
                self.assertIsNotNone(verdict(command), f"{label}: was allowed\n{command}")

    def test_what_closing_them_leaves_alone_is_allowed(self):
        for label, command in GAPS_LEFT_ALONE.items():
            with self.subTest(label=label):
                self.assertIsNone(verdict(command), f"{label}: was denied\n{command}")

    def test_scoping_after_the_subcommand_is_told_where_it_goes(self):
        reason = verdict("docker compose up -d -p shop-localtest -f docker-compose.local.yml") or ""
        self.assertIn("before", reason, "the denial must say -p and -f go before the subcommand")

    def test_rm_is_named_with_its_stop(self):
        self.assertIn("`docker compose rm -s`", verdict("docker compose rm -fs") or "")

    def test_a_string_nested_four_deep_is_still_read(self):
        nested = "docker compose up -d"
        for wrap in ("sh -c ", "eval ", "bash -c ", "sudo sh -c "):
            nested = wrap + shlex.quote(nested)
        self.assertIsNotNone(verdict(nested), f"was allowed\n{nested}")

    def test_a_command_nested_too_deep_is_answered_not_raised(self):
        """⚠️ Each `eval` or `-c` is read by reading its string again. A chain
        of them must end in an answer, never a RecursionError."""
        nested = "docker compose up -d"
        for _ in range(10):  # quoting triples the length at each level
            nested = "sh -c " + shlex.quote(nested)
        for command in ("eval " * 1000 + "docker compose up -d", nested,
                        "watch -x " * 1000 + "docker compose up -d",
                        "find . -exec " * 1000 + "docker compose up -d"):
            with self.subTest(command=command[:20]):
                try:
                    verdict(command)
                except Exception as exc:  # noqa: BLE001
                    self.fail(f"raised {exc!r} instead of answering")


# ⚠️ **0.3.1 ALLOWED each of these**: a program or a shell form that runs the
# command after it, which the guard did not read through. Each is a side door
# to the live stack. The first of each group is the shape the issue reported.
SIDE_DOORS = {
    # env -S splits its string into the words it runs, options and all.
    "env -S": "env -S 'docker compose up -d'",
    "env --split-string": "env --split-string 'docker compose up -d'",
    "env --split-string=": "env --split-string='docker compose up -d'",
    "env -S with the string attached": "env -S'docker compose up -d'",
    "env -iS, S last in a cluster": "env -iS 'docker compose up -d'",
    "env -S with env's own options in the string": "env -S '-u HOME docker compose up -d'",
    # su runs its -c string with the user's shell, whatever the order of its words.
    "su -c": "su -c 'docker compose up -d' deploy",
    "su --command=": "su --command='docker compose up -d' deploy",
    "su --session-command": "su --session-command 'docker compose up -d' deploy",
    "su -lc, c last in a cluster": "su -lc 'docker compose up -d' deploy",
    "su - user -c, the -c after the user": "su - deploy -c 'docker compose up -d'",
    "sudo su -c": "sudo su -c 'docker compose up -d'",
    # doas runs the command after it, like sudo.
    "doas": "doas docker compose up -d",
    "doas -u and its user": "doas -u deploy docker compose up -d",
    "doas -n": "doas -n docker compose up -d",
    # watch runs its words with `sh -c`, or with -x as they are.
    "watch": "watch docker compose up -d",
    "watch -n and its interval": "watch -n 5 docker compose up -d",
    "watch with the command as one string": "watch 'docker compose up -d'",
    "watch -x": "watch -x docker compose up -d",
    "watch -x bash -c": "watch -x bash -c 'docker compose up -d'",
    "watch --exec bash -c": "watch --exec bash -c 'docker compose up -d'",
    "watch -tx bash -c, x in a cluster": "watch -tx bash -c 'docker compose up -d'",
    "watch --": "watch -- docker compose up -d",
    # find runs the command after each -exec, -execdir, -ok and -okdir.
    "find -exec": "find . -exec docker compose up \\;",
    "find -execdir": "find . -execdir docker compose up \\;",
    "find -ok": "find . -ok docker compose up \\;",
    "find -okdir": "find . -okdir docker compose up \\;",
    "find -exec ending in {} +": "find . -name '*.yml' -exec docker compose up -d {} +",
    "a command after find's {} +": "find . -exec echo {} + -exec docker compose up \\;",
    "find's second -exec": "find . -exec echo {} \\; -exec docker compose up \\;",
    "find -exec sh -c": "find . -exec sh -c 'docker compose up -d' \\;",
    # shlex reads find's `!`, `\(`, `\)` and `\;` as the shell's, so the rest
    # of the find arrives as a command that starts with a predicate.
    "find's -exec after !": "find . ! -name x -exec docker compose up -d \\;",
    "find's -exec inside \\( \\)": "find . \\( -name x -exec docker compose up -d \\; \\)",
    "find's -exec after a predicate after \\;": (
        "find . -exec echo {} \\; -name x -exec docker compose up -d \\;"),
    # A shell reads a heredoc fed to it as commands, not as text.
    "a heredoc fed to a shell": "bash <<EOF\ndocker compose up -d\nEOF",
    "a heredoc with a quoted end word fed to a shell": "sh <<'EOF'\ndocker compose up -d\nEOF",
    "a heredoc fed to sudo bash": "sudo bash <<EOF\ndocker compose up -d\nEOF",
    "a heredoc with <<- fed to a shell": "bash <<-EOF\n\tdocker compose up -d\n\tEOF",
    "a heredoc piped into a shell": "cat <<EOF | bash\ndocker compose up -d\nEOF",
    # A body the guard cannot read (an open quote) must not cost the rest of the call.
    "a compose before a shell's heredoc with an open quote": (
        "docker compose up -d; bash <<EOF\necho don't\nEOF"),
    "a compose after a shell's heredoc with an open quote": (
        "bash <<EOF\necho don't\nEOF\ndocker compose up -d"),
    # |& pipes both streams: the command after it is a command.
    "|&": "echo x |& docker compose up -d",
    "|& with no spaces": "echo x|&docker compose up -d",
    # A redirect may stand anywhere in a command, and names a file, not a command.
    "&>> after the command": "docker compose up -d &>> /tmp/log",
    "&>> before the command": "&>> /tmp/log docker compose up -d",
    "&>> between docker and compose": "docker &>> /tmp/log compose up -d",
    ">| after the command": "docker compose up -d >| /tmp/log",
    ">| before the command": ">| /tmp/log docker compose up -d",
    ">| between a wrapper and docker": "sudo >| /tmp/log docker compose up -d",
    "<> before the command": "<> /tmp/x docker compose up -d",
    "<& between docker and compose": "docker 0<&3 compose up -d",
    # coproc runs the command after it in the background.
    "coproc": "coproc docker compose up -d",
    # A process substitution runs the command inside it.
    "<( )": "cat <(docker compose up -d)",
    ">( )": "tee >(docker compose up -d) < /dev/null",
    ">( ) as a redirect's target": "echo x > >(docker compose up -d)",
    # Found by the self-review of this change. shlex reads a run of operator
    # characters as ONE token: `)<(`, `)&&`, `|&(` were no separator.
    "<( ) right after another": "diff <(ls)<(docker compose up -d)",
    ">( ) right after another": "tee >(cat)>(docker compose up -d)",
    "|& glued to (": "x|&(docker compose up -d)",
    "&& glued to )": "(cd app)&&docker compose up -d",
    "| glued to )": "(echo hi)|docker compose up -d",
    # A program that starts a shell reads a heredoc as commands too.
    "a heredoc fed to su": "su - deploy <<EOF\ndocker compose up -d\nEOF",
    "a heredoc fed to sudo -i": "sudo -i <<EOF\ndocker compose up -d\nEOF",
    "a heredoc fed to sudo -s": "sudo -s <<EOF\ndocker compose up -d\nEOF",
    "a heredoc fed to doas -s": "doas -s <<EOF\ndocker compose up -d\nEOF",
    "a heredoc piped into sudo -i": "cat <<EOF | sudo -i\ndocker compose up -d\nEOF",
    # A here-string fed to a shell is a command line too.
    "a here-string fed to a shell": "bash <<< 'docker compose up -d'",
    "a here-string fed to sudo -i": "sudo -i <<< 'docker compose up -d'",
    # Each heredoc on a line has a body, and its own end word.
    "a second heredoc on a line, with an open quote": (
        "docker compose up -d\ncat <<A <<B\nx\nA\ndon't\nB"),
    "a quoted end word with a dash": "cat <<'EOF-1'\nx\nEOF-1\ndocker compose up -d",
    "an end word with a dash": "cat <<EOF-1\nx\nEOF-1\ndocker compose up -d",
    # bash reads the rest of the command after the body, here a pipe into a shell.
    "a pipe into a shell after the body": "cat <<'EOF' |\ndocker compose up -d\nEOF\nbash",
}

# And a harmless lookalike of each: reading through must not refuse it.
SIDE_DOOR_LOOKALIKES = {
    "env -S of another command": "env -S 'echo hi'",
    "env -S of a read-only compose": "env -S 'docker compose ps'",
    # -C takes the S as its folder, so the string is a program's name, no -S.
    "env -CS: S is -C's folder": "env -CS 'docker compose up -d'",
    "su -c of another command": "su -c 'ls'",
    "su -c of a read-only compose": "su -c 'docker compose ps' deploy",
    "su with no -c": "su - deploy",
    "doas of another command": "doas ls",
    "doas of a read-only compose": "doas docker compose ps",
    "watch of another command": "watch date",
    "watch of a read-only compose": "watch -n 2 docker compose ps",
    "watch -x of another command": "watch -x date",
    "find -exec of another command": "find . -exec echo {} \\;",
    "find -exec grep for the phrase": "find . -name '*.md' -exec grep -l 'docker compose up' {} +",
    "find with no -exec": "find . -name docker-compose.yml",
    "find's -exec grep after !": "find . ! -name x -exec grep -l 'docker compose up' {} +",
    "a here-string fed to another program": "cat <<< 'docker compose up -d'",
    "a here-string fed to a shell, with no compose command": "bash <<< 'echo hi'",
    "a shell's output to a file named like the command": "bash -c 'echo hi' > 'docker compose up -d'",
    "a heredoc fed to a shell with no compose command": "bash <<EOF\necho hi\nEOF",
    "a heredoc fed to a shell with a read-only compose": "bash <<EOF\ndocker compose ps\nEOF",
    "|& into another command": "echo x |& cat",
    "&>> after another command": "ls &>> /tmp/log",
    ">| after another command": "echo x >| /tmp/log",
    "<> before another command": "<> /tmp/x cat",
    "coproc of another command": "coproc date",
    "<( ) of another command": "diff <(ls a) <(ls b)",
    ">( ) of another command": "echo x > >(cat)",
    # Found by the self-review of this change.
    "a redirect into a file named like a keyword": "echo x > do docker compose up -d",
    "doas -C, which only checks its config": "doas -C /etc/doas.conf docker compose up -d",
    "doas -nC, C in a cluster": "doas -nC /etc/doas.conf docker compose up -d",
    "glued operators around read-only commands": "(cd app)&&docker compose ps",
    "a heredoc fed to su -c's command": "su -c cat deploy <<EOF\ndocker compose up -d\nEOF",
    "a pipe into another program after the body": "cat <<'EOF' |\ndocker compose up -d\nEOF\ngrep up",
    "&& after the body: the shell reads none of it": "cat <<'EOF' &&\ndocker compose up -d\nEOF\nbash",
    "|| after the body: the shell reads none of it": "cat <<'EOF' ||\ndocker compose up -d\nEOF\nbash",
    "a body that mentions it, its end word double-quoted": 'cat <<"EOF-1"\ndocker compose up -d\nEOF-1',
    "a body that mentions it, its end word after a backslash": "cat <<\\EOF\ndocker compose up -d\nEOF",
}


class TheSideDoorsClosedIn040(unittest.TestCase):
    def test_each_is_denied(self):
        for label, command in SIDE_DOORS.items():
            with self.subTest(label=label):
                self.assertIsNotNone(verdict(command), f"{label}: was allowed\n{command}")

    def test_a_harmless_lookalike_of_each_is_allowed(self):
        for label, command in SIDE_DOOR_LOOKALIKES.items():
            with self.subTest(label=label):
                self.assertIsNone(verdict(command), f"{label}: was denied\n{command}")


# ⚠️ **0.4.0 ALLOWED each of these, and 0.3.1 refused the first seven**: a
# `<<`, `<>` or `>|` that is quoted, in a comment or in `$((...))` was read as
# a heredoc or a redirect, and the live command after it went unread. PHRASE
# is assembled as above; the lookalike is the same text with `ls` for it.
MISREAD = {
    "a shift in $(( )) on a heredoc's line": "cat <<A; echo $((1<<n))\nhi\nA\nPHRASE -d",
    "a << in a comment on a heredoc's line": "cat <<A # like <<B\nhi\nA\nPHRASE -d",
    "a quoted <>": "grep '<>' && PHRASE -d",
    "a quoted >|": "echo '>|' ; PHRASE -d",
    "a quoted << before a double-quoted word": "grep -n 'cout<<\"\\n\"' a.cpp\nPHRASE -d",
    "a quoted << before a backslash": "printf 'a <<\\n'\nPHRASE -d",
    "a double-quoted << before a single-quoted word": "grep -n \"<<'%s'\" a\nPHRASE -d",
    # The same reading, found while fixing those.
    "a quoted >| with a backslash in it": "echo '>\\|' ; PHRASE -d",
    "an escaped >": "echo \\> ; PHRASE -d",
    "a shift in (( ))": "((x = 1<<n))\nPHRASE -d",
    "a shift in $(( )) inside double quotes": "echo \"$((1<<n))\"\nPHRASE -d",
    "a << in ${ }": "echo ${x:-<<A}\nPHRASE -d",
    "a # inside a word": "echo a#b && PHRASE -d",
    "a $'...' with an escaped quote": "echo $'it\\'s' ; PHRASE -d",
    "an end word quoted in part": "cat <<E'OF'\nhi\nEOF\nPHRASE -d",
    "an end word that is a number": "cat <<1\ndon't\n1\nPHRASE -d",
    "a heredoc's line continued by a backslash": "cat <<A \\\n | cat\nhi\nA\nPHRASE -d",
    "a newline in quotes on a heredoc's line": "cat <<A - 'a\nb'\nhi\nA\nPHRASE -d",
    "a program's name split by a backslash-newline": "PHR\\\nASE -d",
    "a backslash that ends the call": "PHRASE -d \\",
    "a double-quoted <>": "echo \"<>\" && PHRASE -d",
    "a # right after a quoted string": "echo 'a'#b && PHRASE -d",
    "a later line in ( ( ), which is no arithmetic": "((ls) && ls x\nPHRASE -d)",
    "a shift after ( ) in $(( ))": "echo $(( (1)+(2) <<n ))\nPHRASE -d",
    # Only sh and zsh run these two: to bash the apostrophe opens a string.
    "a line between two apostrophes in \"${ }\"": (
        "echo \"${x:-it's}\"\nPHRASE -d\necho \"${y:-it's}\""),
    "a line after an apostrophe in \"${ }\"": "echo \"${x:-it's}\"\nPHRASE -d",
    # A $( ) or a backtick in double quotes reads commands, so a heredoc in
    # it is one, and the open quote in its body is text.
    # Found by the self-review: 0.4.0 refused these, the first scan() did not.
    "a shift in an array's subscript": "a[1<<2]=5\nPHRASE -d",
    "a shift in $[ ]": "echo $[1<<2]\nPHRASE -d",
    "a comment in ( ( ), which is no arithmetic": "((ls) # don't\nPHRASE -d)",
    "a heredoc in ( ( ), which is no arithmetic": "((ls); cat <<A\ndon't\nA\n); PHRASE -d",
    "a comment that ends at its backtick": "echo \"`ls # x`\"\nPHRASE -d",
    "a heredoc in a case in \"$( )\"": (
        "x=\"$(case a in a) cat <<'A'\ndon't \"\nA\n;; esac)\"; PHRASE -d"),
    "a line after a case in \"$( )\"": "echo \"$(case a in a) ls;; esac)\"\nPHRASE -d",
    "a later line in $( ( ), which is no arithmetic": "echo $((ls); ls x\nPHRASE -d)",
    "a shift after a subscript in a subscript": "a[b[1]<<2]=5\nPHRASE -d",
    # Found by the second review, each refused by 0.4.0 too.
    "the word case as an argument in \"$( )\"": "echo \"$(echo fix in case it is in main)\"\nPHRASE -d",
    "the words `case x in` as arguments in \"$( )\"": "echo \"$(echo case x in y)\"\nPHRASE -d",
    "a shift in an array literal's subscript": "a=([1<<2]=5)\nPHRASE -d",
    "a comment right after its backtick": "echo a `# don't`\nPHRASE -d",
    "a case whose subject is a \"$( )\" with a ;": (
        "x=\"$(case \"$(true; true)\" in '') cat <<A\ndon't \"\nA\n;; esac)\"; PHRASE -d"),
    "a case whose subject is a $( ) with a space": (
        "x=\"$(case $(echo a b) in *) cat <<A\ndon't \"\nA\n;; esac)\"; PHRASE -d"),
    # And by the third.
    "a case that starts a branch of a case in \"$( )\"": (
        "x=\"$(case c in a) case b in b) ls;; esac;; c) cat <<'A'\ndon't \"\nA\n;; esac)\"; PHRASE -d"),
    "the word esac as an argument in \"$( )\"": (
        "x=\"$(case b in a) echo esac ;; b) cat <<'A'\ndon't \"\nA\n;; esac)\"; PHRASE -d"),
    "a string after $$ that ends in a backslash": "echo $$'a\\' ; PHRASE -d ; echo 'b'",
    # The guard cannot find the end of these: it then reads line by line.
    "an end word with an escape in $' '": "cat <<$'\\x41'\nhi\nA\nPHRASE -d",
    "an escaped end word, then a quote over lines": (
        "cat <<$'\\x41'\nhi\nA\necho \"a\nb\" && PHRASE -d"),
    "an escaped quote in an end word, then a quote over lines": (
        "cat <<$'A\\'B'\nhi\nA'B\necho \"a\nb\" && PHRASE -d"),
    "an end word with a quote in $' '": "cat <<$'A\\'B'\nhi\nA'B\nPHRASE -d",
    "an end word with a $( )": "cat <<$(x)\nhi\n$(x)\nPHRASE -d",
    "a shift in a very long $(( ))": "echo $(( " + "1 + " * 400 + "(1<<2) ))\nPHRASE -d",
    "a shift in a very long subscript": "a[" + "1 + " * 100 + "(1<<2)]=5\nPHRASE -d",
    "a line before a quote that never ends": "PHRASE -d\necho 'x",
    "the end of a quote over lines, before one that never ends": "echo 'a\nb' && PHRASE -d\necho 'x",
    "two joined lines after an end word it cannot read": "cat <<$(x)\nhi\n$(x)\nPHR\\\nASE -d",
    # bash reads the body of a heredoc in a $( ) that goes on for lines first.
    "a heredoc whose line holds one in \"$( )\"": (
        "cat <<A \"$(cat <<B\nq 'r\nB\n)\"\ndon't\nA\nPHRASE -d"),
    "a heredoc whose line holds one in a backtick": (
        "cat <<A \"`cat <<B\nq 'r\nB\n`\"\ndon't\nA\nPHRASE -d"),
    "a heredoc whose line holds one in <( )": (
        "cat <<A - <(cat <<B\nq 'r\nB\n)\ndon't\nA\nPHRASE -d"),
    "an end word in $' '": "cat <<$'A'\nhi\nA\nPHRASE -d",
    "an end word in $\" \"": "cat <<$\"A\"\nhi\nA\nPHRASE -d",
    "after a heredoc in \"$( )\"": "echo \"$(cat <<A\na \"b\nA\n)\" && PHRASE -d",
    "after a heredoc in a quoted backtick": "echo \"`cat <<A\na \"b\nA\n`\" && PHRASE -d",
    "after a heredoc behind a ( ) in \"$( )\"": "echo \"$( (ls); cat <<A\na \"b\nA\n)\" && PHRASE -d",
    # 0.4.1 allowed each of these, and 0.4.0 refused it, but for those marked.
    # LOST is a call the guard loses its place in, so each line is judged alone:
    # bash prints its end word anew, with no blank after the `(`.
    "an escaped backslash after an end word with a $( )": "cat <<$(x)\nhi\n$(x)\necho C:\\\\\nPHRASE -d",
    # Each `[a]` was looked at to the line's end, which left no look for the shifts.
    "shifts after many `[` in an array literal": "a=(" + "[a] " * 1000 + ")\necho $((1<<2))\nb[1<<2]=5\nPHRASE -d",
    "a shift in a subscript of over 1,000 characters": "a[" + "1+" * 600 + "1<<2]=5\nPHRASE -d",
    "a line after an escaped backslash": "LOSTecho C:\\\\\nPHRASE -d",
    "a line after two escaped backslashes": "LOSTecho C:\\\\\\\\\nPHRASE -d",
    "a line after a comment that ends in a backslash": "LOSTls # C:\\\nPHRASE -d",  # no release refused it
    "two joined lines after a call it cannot read": "LOSTPHR\\\nASE -d",
    "a quoted ]= after a [": "echo [ 'a]='\nPHRASE -d",
    "a double-quoted ]= after a [": "echo [ \"a]=\"\nPHRASE -d",
    "an escaped ] before a =, after a [": "echo [ a\\]=\nPHRASE -d",
    "a ]= in quotes in \"$( )\", after a [": "echo [ \"$(echo \"a]=\")\"\nPHRASE -d",
    "a comment with a ]= after a [": "echo [ # don't a]=\nPHRASE -d",
    "a heredoc after a [, before a ]=": "echo [ <<A ]=\ndon't\nA\nPHRASE -d",
    "a quoted ]= after a name and a [": "echo a[ 'b]='\nPHRASE -d",
    "a quoted ]= in an argument like a subscript": "echo a['b]='\nPHRASE -d",
    "a ]= in quotes in \"$( )\", after a name and a [": "echo a[ \"$(echo \"b]=\")\"\nPHRASE -d",
    "a ]= in quotes in \"$( )\", after an = and a name and a [": (
        "echo b=1 a[ \"$(echo \"b]=\")\"\nPHRASE -d"),
    "a heredoc after the command [, before a ]=": "[ <<A ]=\ndon't\nA\nPHRASE -d",
    # Only sh runs the next line: to bash the `[` opens a subscript.
    "a quoted ]= after a command that ends in a [": "a[ 'b]='\nPHRASE -d",
    "a quoted ]= in a subscript": "a['x]=']=5\nPHRASE -d",
    "a quoted ]= in an array literal's subscript": "a=(['x]=']=5)\nPHRASE -d",
    "a shift in a subscript after an assignment": "b=1 a[1<<2]=5\nPHRASE -d",
    "a shift in a subscript after a $( )": "b=$(ls) a[1<<2]=5\nPHRASE -d",
    "a shift in a subscript after an array literal": "b=(1) a[1<<2]=5\nPHRASE -d",
    "a shift in a subscript after a redirect": ">f a[1<<2]=5\nPHRASE -d",
    "a shift in a subscript after a numbered redirect": "2>/dev/null a[1<<2]=5\nPHRASE -d",
    "a shift in a subscript after a named redirect": "{fd}>/dev/null a[1<<2]=5\nPHRASE -d",
    "a shift in an array literal's later line": "a=(\n[1<<2]=5\n)\nPHRASE -d",
    "the word esac after the word in, as arguments": (
        "x=\"$(case b in a) echo in esac ;; b) cat <<'A'\ndon't \"\nA\n;; esac)\"; PHRASE -d"),
    "the word esac after the word do, as arguments": (
        "x=\"$(case b in a) echo do esac ;; b) cat <<'A'\ndon't \"\nA\n;; esac)\"; PHRASE -d"),
    **{f"a case after `{start}` in \"$( )\"": (
        f"x=\"$({start} case a in a) cat <<'A'\ndon't \"\nA\n;; esac{end})\"; PHRASE -d")
       for start, end in {
           "f()": "", "time": "", "coproc": "", "!": "", "f() {": "; }", "function f {": "; }", "coproc c {": "; }",
           "time -p": "", "time --": "", "[[ a < b ]] &&": "", "coproc c": "", "function f": "", "if true; then\\\n": "; fi",
           "for i \\\ndo": "; done", "for i\ndo": "\ndone", "coproc": "", "time !": "",
           "ls\n": "", "select i do": "; done", "if false; then ls; elif": "; then ls; fi",
           "until": "; do break; done",
           "for i do": "; done", "for i in 1; do": "; done", "for ((;;)) do": "; done",
           "if true; then": "; fi", "if (true) then": "; fi", "if ((1)) then": "; fi",
           "if [[ a ]] then": "; fi", "if false; then ls; else": "; fi", "ls | ": "", "ls &": "",
           "ls;": "", "ls &&": "", "for i in 1; do\n" + " " * 40: "\ndone", "x=1;": "",
           "while": "; do break; done", "if ! ": "; then ls; fi", "select i in a; do": "; done",
       }.items()},
    **{f"a case on {subject} in \"$( )\"": (
        f"x=\"$(case {subject} a) ls;; *) cat <<'A'\ndon't \"\nA\n;; esac)\"; PHRASE -d")
       for subject in ("$((1+1)) in", "$(echo b case x in y) in", "$(echo $(echo b)) in", "\"$(echo \"b c\")\" in", "${x:-b c} in", "`echo b c` in",
                       "'b c' in", "b\\ c in", "b\nin", "b \\\nin", "b in\\\n", "in in")},
    "an empty case with its `in` on the next line": (
        "echo \"$(case a\nin esac; ls)\"\nPHRASE -d"),
    "a case in a $( ) in a [[ ]]": (
        "[[ -n \"$(case a in a) cat <<'A'\ndon't \"\nA\n;; esac)\" ]]; PHRASE -d"),
    "the words `]] case x in` as arguments in \"$( )\"": "echo \"$(echo ]] case x in y)\"\nPHRASE -d",
    "shifts in $(( )) nested very deep": "echo " + "$((1<<2+" * 700 + "1" + "))" * 700 + "\nPHRASE -d",
    "a case in a <( ) in \"$( )\"": (
        "x=\"$(cat <(case a in a) ls;; esac); cat <<'A'\ndon't \"\nA\n)\"; PHRASE -d"),
    "a comment right after a function's ( )": "f()#don't\n{ ls; }\nPHRASE -d",
    **{f"an esac right after `{end}`": f"echo \"$(case a in a) {end} esac)\"\nPHRASE -d"
       for end in ("{ ls; }", "if ls; then ls; fi", "while false; do ls; done", "case b in b) ls;; esac")},
    "a case with no branch": "x=\"$(case a in esac; cat <<'A'\ndon't \"\nA\n)\"; PHRASE -d",
    # No release refused these: a `#` right after a `)` that ends no command.
    "a # right after a $( )": "echo $(ls)#1 && PHRASE -d",
    "a # right after a $(( ))": "echo $((1))#1 && PHRASE -d",
    "a # right after a <( )": "cat <(ls)#1 ; PHRASE -d",
    "a # right after an array literal": "a=(b)#1 && PHRASE -d",
    "a # that starts a choice in a @( )": "[[ '#b' == @(a|#b) ]] && PHRASE -d",
    "a # that starts a choice in a [[ ]]": "[[ '#b' =~ (a|#b) ]] && PHRASE -d",
    "a heredoc in backticks with no line at all": "echo `cat <<A\n`\nPHRASE -d",
    "a comment that ends at a backtick after an escaped backslash": "echo `ls # C:\\\\` && PHRASE -d",
    "a heredoc that ends at a backtick after an escaped backslash": "echo `cat <<A\nx\\\\`\nPHRASE -d",
    "a # right after a @( )": "shopt -s extglob\necho @(a)#1 && PHRASE -d",
    # Nor these: the quote in the body stayed open, and hid what came after.
    "an end word with a blank in a $( )": "cat <<$(x y)\ndon't\n$(x y)\nPHRASE -d",
    "an end word with a $( ) in a $( )": "cat <<a$(x $(y))b\ndon't\na$(x $(y))b\nPHRASE -d",
    **{f"an end word of {word}": f"cat <<{word}\ndon't\n{word}\nPHRASE -d"
       for word in ("$[1 + 2]", "$(x $(y $(z)))", "$(((1)+((2)*3)))", "$(x 'y)')", "$(x \"y )\")", "$(x y\\))", "${x:-a ${y:-b c}}", "$(x " * 19 + "$(y)" + ")" * 19,
                    "${x:-'a }'}")},
    "an end word with a blank in a ${ }": "cat <<${x:-a b}\ndon't\n${x:-a b}\nPHRASE -d",
    "an end word with a blank in backticks": "cat <<`x y`\ndon't\n`x y`\nPHRASE -d",
    "a heredoc in backticks with no line of its own": "echo `cat <<A`\nPHRASE -d",
    "a heredoc in backticks before other backticks": "echo `cat <<A` \"`ls`\"\nPHRASE -d",
    "an escaped backtick in a heredoc in backticks": "echo `cat <<'A'\na\\`b \"\nA\n`\nPHRASE -d",
    "a line that starts with the end word, up to its )": "echo \"$(cat <<A\ndon't\nAlso)\"\nPHRASE -d",
    "a line after an end word glued to its )": "git commit -m \"$(cat <<'EOF'\ndon't\nEOF)\"\nPHRASE -d",
    "after an end word glued to its )": "git commit -m \"$(cat <<'EOF'\ndon't\nEOF)\" && PHRASE -d",
    "a line after an end word glued to its backtick": "echo \"`cat <<'EOF'\ndon't\nEOF`\"\nPHRASE -d",
    # ⚠️ Only bash ends a heredoc at `EOF)`: sh and zsh read on to its own line.
    "an EOF) that ends the heredoc in bash alone": "x=\"$(cat <<'EOF'\nEOF)\"\nEOF\n)\" ; PHRASE -d",
    "an EOF) after a blank, which ends none": "x=\"$(cat <<'EOF'\n EOF)\"\nEOF\n)\" ; PHRASE -d",
    "an EOF) after a tab, which ends none without <<-": (
        "x=\"$(cat <<'EOF'\n\tEOF)\"\nEOF\n)\" ; PHRASE -d"),
    # 0.4.2 allowed each of these, and 0.4.1 refused it. The first four are forms
    # its reviews found; two more are in test_the_forms_042_let_by.
    "a ( after a | in a @( )": "shopt -s extglob\necho [ 'a]='\necho @(a|b(c # don't\n)) x'))\nPHRASE -d\necho '",
    "a keyword cut by a backslash-newline": "if true; the\\\nn(ls # don't\n); fi\nPHRASE -d",
    "a ]] glued to the ) before it": "[[ (a)]]\n(ls # don't\n)\nPHRASE -d",
    "a comment glued to a ) in a [[ ]]": "[[ (a)# don't\n]]\nPHRASE -d",
    "a [[ glued to the ( after it": "[[(a) # don't\n]]\nPHRASE -d",
    "a $[ that never ends in a (( ))": "((ls $[c kill)) # don't\nPHRASE -d",
    "a ${ that never ends in a $(( ))": "echo $((1 + ${c )) # don't\nPHRASE -d",
    "a <( ) in a ${ }": "echo ${x:-<(ls # don't\n)}\nPHRASE -d",
    "a quote in a \"$( )\" in a $(( ))": "echo $((1 + \"$(echo \"(\" >f; echo 1)\" + (1<<2)))\nPHRASE -d",
    "a quote in a \"$( )\" in a (( ))": "((1 + \"$(echo \"(\" >f; echo 1)\" + (1<<2)))\nPHRASE -d",
    "an escape in a $' ' end word": "cat <<$'A\\q\\x41\\101\\u0041\\e'\ndon't\nA\\qAAA\x1b\nPHRASE -d",
    # bash takes the lines after it for its body: sh runs them.
    "a heredoc in a $( ) that ends on its line": "echo $(cat <<A)\nPHRASE -d\nA",
    "a heredoc in a \"$( )\" that ends on its line": "bash <<A \"$(cat <<B)\"\nls\nA\nPHRASE -d",
    "a quote in the body of a heredoc in a $( ) that ends on its line": "echo $(cat <<A)\ndon't\nA\nPHRASE -d",
    "a quote in the body of a heredoc in a \"$( )\" that ends on its line": "echo \"$(cat <<A)\"\ndon't\nA\nPHRASE -d",
    # `$'it\\'s'` never ends for sh, so there only bash's own reading finds these.
    "an a[ after an assignment and a redirect, in bash alone": "b=1 >f a[ ; echo $'it\\'s' ; PHRASE -d ; ]=1",
    "an a[ as an argument, in bash alone": "echo a[ ; echo $'it\\'s' ; PHRASE -d ; ]=1",
    "an a[ after an a[0] with no value, in bash alone": "a[0]x c[ ; echo $'it\\'s' ; PHRASE -d ; ]=1",
    "an a[ after a <( ), in bash alone": "b=1 <(ls) a[ ; echo $'it\\'s' ; PHRASE -d ; ]=1",
    "an a[ after two assignments and a redirect, in bash alone": "b=1 >f c=2 a[ ; echo $'it\\'s' ; PHRASE -d ; ]=1",
    "a [ as an argument, in bash alone": "echo [ ; echo $'it\\'s' ; PHRASE -d ; ]",
    "a # in an array literal": "a=(1 # don't\n)\nPHRASE -d",
    "a shift in an array literal on the command's line": "a=([1<<2]=5) PHRASE -d",
    "a # in a ( ) in a [[ ]]": "[[ (a && # don't\nb) ]]\nPHRASE -d",
    "a # in the pattern of a [[ ]]": "[[ a == @(x|#b) ]] || PHRASE -d",
    "a # in the =~ of a [[ ]]": "[[ a =~ (x|#b) ]] || PHRASE -d",
    "a ( ) before a shift in a (( ))": "((1+(2)<<1))\nPHRASE -d",
    "a ' ' in a $(( ))": "echo $((1 + ')')) | ls\nPHRASE -d",
    "a # right after a (( ))": "((1))# don't\nPHRASE -d",
    "an end word of a $( ) and a quote": "cat <<$(x)'B'\ndon't\n$(x)B\nPHRASE -d",
    "an end word of backticks with a quote": "cat <<`x 'y'`\ndon't\n`x 'y'`\nPHRASE -d",
    "an end word of a $A and a quote": "cat <<$A'B'\ndon't\n$AB\nPHRASE -d",
    "a $[ ], which sh has not": "echo $[ ; PHRASE -d ; ]",
    "a [ ] in a $[ ]": "echo $[a[1]<<2]\nPHRASE -d",
    "a backslash before the ' that ends a string": "echo 'C:\\'\nPHRASE -d\necho 'b'",
    "a backslash before the ' that ends a $' ' in sh": "echo $'C:\\'\nPHRASE -d\necho 'b'",
    "a \" in ' ' in a \"${ }\"": "echo \"${x:-'\"'}\"\nPHRASE -d",
    "a <( in quotes": "echo \"a <(\"\nPHRASE -d",
    "a (( in quotes": "echo \"((\"\nPHRASE -d",
    "a !( ) that extglob makes a pattern": "shopt -s extglob\n!(cat <<A)\nPHRASE -d\nA",
    "a b=` ` with more of its word after it": "b=`ls`y PHRASE -d",
    # bash reads the body owed to a `$(cat <<A)` at the next newline, wherever that is.
    "a body owed to a $( ), in an a[ ]": "a[$(cat <<A)\n1\"\nA\n]=1\nPHRASE -d",
    "a body owed to a $( ), in a ${ }": "echo ${x:-$(cat <<A)\n1\"\nA\n}\nPHRASE -d",
    "a body owed to a $( ), in a \"${ }\"": "echo \"${x:-$(cat <<A)\n1\"\nA\n}\"\nPHRASE -d",
    "a body owed to a $( ), in a $(( ))": "echo $((1+$(cat <<A)\n1\"\nA\n))\nPHRASE -d",
    "a body owed to a $( ), in a (( ))": "((1+$(cat <<A)\n1\"\nA\n))\nPHRASE -d",
    "a body owed to a $( ), in a $[ ]": "echo $[1+$(cat <<A)\n1\"\nA\n]\nPHRASE -d",
    "a body owed to a $( ), in quotes": "echo \"$(cat <<A)\n1\"\nA\n\"\nPHRASE -d",
    "a body owed to a $( ), before a $( ) that is owed none": "echo \"$(cat <<A) $(ls)\n1\"\nA\n\"\nPHRASE -d",
    "a body owed to a $( ) there, another after it": "cat <<B; echo ${x:-$(cat <<A)\n1\"\nA\n}\n1\"\nB\nPHRASE -d",
    "a body owed to a $( ), in a $(( )) that its end line ends": "echo $((1+$(cat <<A)\n1\"\nA))\nPHRASE -d",
    "a body owed to a $( ), in a ( ) that its end line ends": "(echo $(cat <<A)\n1\"\nA)\nPHRASE -d",
    "a body owed to a $( ), in quotes that its end line ends": "echo \"$(cat <<A)\n1\"\nA)\"\nPHRASE -d",
    # To sh these are plain words, and the `case` after one is too; to bash the call ends well.
    **{f"a case after a {word}, a plain word in sh": f"x=\"$({word} case a in a)\"; PHRASE -d; echo \" ;; esac)\""
       for word in ("time", "time -p", "select i do", "coproc", "function f")},
    "a case after a [[ that ends at a ; in sh": "x=\"$([[ a; case b in b) echo \";; esac)\"; PHRASE -d; echo \")\";; esac)\"",
    "a (( that is a ( in a (, in bash alone": "((echo $'it\\'s' ; cat <<A) )\ndon't\nA\nPHRASE -d",
    "a } in a comment of a <( ) in a ${ }, where sh ends it": "echo ${x:-<(ls # }'\n)}\n'\nPHRASE -d",
    "a } in a comment of a >( ) in a ${ }, where sh ends it": "echo ${x:->(ls # }'\n)}\n'\nPHRASE -d",
    "a case after a heredoc's end word, a plain word": "x=\"$(<<A case a in a)\"; PHRASE -d",
    "a (( )) after a ( )": "(ls); ((1<<2))\nPHRASE -d",
    "a (( )) that sh reads as two ( )": "((cat <<'A'\ndon't\nA\n))\nPHRASE -d",
    "a ' in a $(( )), which sh reads as text": "echo $((1 # don't\n)) | ls\nPHRASE -d",
    "a <( in a ${ }, which sh reads as text": (
        "x=\"$(case ${x:-b <(c} in a) ls;; *) cat <<'A'\ndon't \"\nA\n;; esac)\"; PHRASE -d"),
    "an array literal that opens with ((": "a=((1; don't)\nPHRASE -d",
    "an array literal with a ; in a \"$( )\"": "x=\"$(a=(1; don't)\nPHRASE -d",
    # A shell runs the lines before the one it cannot read.
    "a subscript sh has not, and a quote that never ends": "a[ 'b]='\nPHRASE -d\necho \"open",
    "an array literal with a ;, and a quote that never ends": "a=(1; don't)\nPHRASE -d\necho \"open",
    # And a heredoc that never ends, with what is left of the call.
    "a subscript sh has not, and a heredoc that never ends": "a[ 'b]='\nPHRASE -d\ncat <<A\nhi",
    "an array literal with a ;, and a heredoc that never ends": "a=(1; don't)\nPHRASE -d\ncat <<A\nhi",
    "a quote over two lines in an end word": "cat <<A'b\nc' ; PHRASE -d\ndon't",
    "a \"$( )\" with a quote in an end word": "cat <<A\"$(echo \"b c\")\" ; PHRASE -d ; ls 'x\ndon'",
    # bash drops the line it finds a broken array literal on, and goes on.
    "a heredoc in an array literal": "a=(cat <<A\ndon't\n) # don't\nPHRASE -d",
    "an array literal with a ;, its ( on the next line": "a=\\\n(1; don't)\nPHRASE -d",
    "a <( ) in the default of an assignment": "b=${x:-<(ls # don't\n)} PHRASE -d",
    "a quote after a ; in an array literal": "a=(1; don't)\nPHRASE -d",
    # The same two rules, in the other places bash has them.
    **{f"a backslash-newline {where}": template for where, template in {
        "in a $(": "echo $\\\n(ls # don't\n)\nPHRASE -d",
        "in the $( of a \"$( )\"": "echo \"$\\\n(ls # don't\n)\"\nPHRASE -d",
        "in a function's ( )": "f(\\\n)#don't\n{ ls; }\nPHRASE -d",
        "in the word case": "x=\"$(cas\\\ne a in a) cat <<'A'\ndon't \"\nA\n;; esac)\"; PHRASE -d",
        "in the word esac": "echo \"$(case a in a) ls;; es\\\nac)\"\nPHRASE -d",
        "before a subscript": "a\\\n[1<<2]=5\nPHRASE -d",
        "in a <<": "cat <\\\n<A\ndon't\nA\nPHRASE -d",
        "before an end word": "cat << \\\nA\ndon't\nA\nPHRASE -d",
        "in an end word": "cat <<A\\\nB\ndon't\nAB\nPHRASE -d",
        "after a quote in an end word": "cat <<'A'\\\nB\ndon't\nAB\nPHRASE -d",
        "in the line that ends a heredoc": "cat <<AB\ndon't\nA\\\nB\nPHRASE -d",
        "before the line that ends a heredoc": "cat <<A\nhi\\\nA\ndon't\nA\nPHRASE -d",
        "in a quoted heredoc, which joins nothing": "cat <<'A'\ndon't\\\nA\nPHRASE -d",
        "in the $[ ] of an end word": "cat <<$[1 +\\\n2]\ndon't\n$[1 +2]\nPHRASE -d",
        "in the line that ends a heredoc, its end word a $( ) with quotes": "cat <<$(x 'y')\ndon't\n$(x\\\n 'y')\nPHRASE -d",
    }.items()},
    "a << in a @( )": "shopt -s extglob\necho @(a <<A)\nPHRASE -d",
    "a # in a @( )": "shopt -s extglob\necho @(a # don't)'\n)\nPHRASE -d",
    "a (( in a [[ ]]": "[[ ((a) # don't\n) ]]\nPHRASE -d",
    "a !( ) at a command's start, a pattern with extglob on": "shopt -s extglob\n!(ls # don't)'\n)\nPHRASE -d",
    "a $(( )) that is no arithmetic, read to its ) first": "echo $((ls) # don't'\n)\nPHRASE -d",
    "a subscript over two lines": "a[1\n+(2<<1)]=5\nPHRASE -d",
    "a subscript with a $( ) over two lines": "a[$(echo\n1)]=5\nPHRASE -d",
    "a shift in a subscript after a redirect's own line": "<<A a[1<<2]=5\ndon't\nA\nPHRASE -d",
    # Every release allowed these. dash still knows a keyword after the redirect of a
    # command that a keyword or a `)` ended; bash takes the `esac` for a word.
    **{f"an esac after `{end}{redirect}`, in sh alone": f"echo \"$(case a in a) {end}{redirect} esac)\"\nPHRASE -d"
       for end in ("case b in b) ls;; esac", "if ls; then ls; fi", "while false; do ls; done", "{ ls; }", "(ls)")
       for redirect in (">f", "<<A", " >f 2>&1", " >f <<A")},
    "the word esac after a redirect that starts a command": (
        "x=\"$(case a in b) if >f esac; then ls; fi;; a) cat <<'A'\ndon't \"\nA\n;; esac)\"; PHRASE -d"),
    "a comment in the ( ) of a function": "f() (ls # don't\n)\nPHRASE -d",
    "after a quote in \"$( )\"": "x=\"$(echo \"a b\")\" PHRASE -d",
    "after a quote in \"${ }\"": "x=\"${y:-\"a b\"}\" PHRASE -d",
    "after backticks in an assignment": "x=`echo a b` PHRASE -d",
    "after backticks that print nothing": "`true` PHRASE -d",
    "after backticks with a quote that never ends": "echo `echo \"x` ; PHRASE -d",
    "a # after a word in backticks": "x=`echo a`#b\nPHRASE -d",
    "an end word with 40 $( ) in each other": (
        "cat <<" + "$(x " * 39 + "$(y)" + ")" * 39 + "\ndon't\n" + "$(x " * 39 + "$(y)" + ")" * 39 + "\nPHRASE -d"),
    "an end word with 40 ${ } in each other": "cat <<" + "${x:-" * 40 + "}" * 40 + "\ndon't\n" + "${x:-" * 40 + "}" * 40 + "\nPHRASE -d",
}
MISREAD = {label: template.replace("LOST", "cat <<$( x)\nhi\n$(x)\n") for label, template in MISREAD.items()}

# The ones whose end the guard cannot find: only reading by line denies them.
READ_BY_LINE = {"a line before a quote that never ends", "two joined lines after a call it cannot read",
                "a line after an escaped backslash", "a line after two escaped backslashes",
                "a line after a comment that ends in a backslash"}

# ⚠️ 0.4.0 read a heredoc's body as commands when ANY command on its line ran
# a shell. One that ran, and ended, before the heredoc's own pipeline reads none.
SHELL_BEFORE = {
    "a commit after a script": "bash x.sh && git commit -F - <<'EOF'\nPHRASE -d\nEOF",
    "a commit after a script and a ;": "bash x.sh; git commit -F - <<'EOF'\nPHRASE -d\nEOF",
    "a commit after a script and a ||": "bash x.sh || git commit -F - <<'EOF'\nPHRASE -d\nEOF",
    "a commit after a script given a $( )": (
        "bash x.sh $(date; pwd) && git commit -F - <<'EOF'\nPHRASE -d\nEOF"),
    "a commit after a shell's own heredoc": (
        "bash <<A && git commit -F - <<B\necho hi\nA\nPHRASE -d\nB"),
}

# And the shells that do read it, or may.
SHELL_READS = {
    "the shell after another command": "ls && bash <<'EOF'\nPHRASE -d\nEOF",
    "a pipe into a shell after another command": "ls && cat <<'EOF' | bash\nPHRASE -d\nEOF",
    "the first of two heredocs": "bash <<A && git commit -F - <<B\nPHRASE -d\nA\nhi\nB",
    "a heredoc in $( ) before the shell's": "bash <<A \"$(cat <<B)\"\nPHRASE -d\nA\nhi\nB",
    "a script written, then run": "cat > x.sh <<'EOF' && bash x.sh\nPHRASE -d\nEOF",
    "a shell in ( )": "(bash; ls) <<'EOF'\nPHRASE -d\nEOF",
    "a shell in { }": "{ bash; ls; } <<'EOF'\nPHRASE -d\nEOF",
    "a shell in an if": "if bash; then ls; fi <<'EOF'\nPHRASE -d\nEOF",
    "a shell in a function": "f() { bash; }; f <<'EOF'\nPHRASE -d\nEOF",
    "a shell in a loop opened on an earlier line": "while true\ndo bash; done <<'EOF'\nPHRASE -d\nEOF",
    "a shell in an if opened on an earlier line": "if true\nthen bash; fi <<'EOF'\nPHRASE -d\nEOF",
    "a shell in { } opened on an earlier line": "{\nbash; } <<'EOF'\nPHRASE -d\nEOF",
    "a shell in ( ) opened on an earlier line": "(\nbash; ls) <<'EOF'\nPHRASE -d\nEOF",
    "a shell in a function opened on an earlier line": "f() {\nbash; }; f <<'EOF'\nPHRASE -d\nEOF",
    "a shell whose line holds a heredoc in \"$( )\"": (
        "bash -s <<'A' \"$(cat <<B\nhi\nB\n)\"\nPHRASE -d\nA"),
    "a shell that runs a <( )": "bash <(cat <<'EOF'\nPHRASE -d\nEOF\n)",
    "a shell in a for": "for i in 1; do bash; done <<'EOF'\nPHRASE -d\nEOF",
    "a shell in a case": "case a in a) bash; ls;; esac <<'EOF'\nPHRASE -d\nEOF",
    "a shell in an else on a later line": "if false; then ls\nelse bash; fi <<'EOF'\nPHRASE -d\nEOF",
    "a shell whose name is quoted in part": "bas\"h\" <<'EOF'\nPHRASE -d\nEOF",
    "a shell given a $( )": "bash -s $(date; pwd) <<'EOF'\nPHRASE -d\nEOF",
    "a shell in a function in ( )": "f() (bash); f <<'EOF'\nPHRASE -d\nEOF",
    "a shell in a >( ) that stays open": "exec 3> >(bash); cat <<'EOF' >&3\nPHRASE -d\nEOF",
    "a shell in the background, fed by a named pipe": (
        "bash < pipe & cat <<'EOF' > pipe\nPHRASE -d\nEOF"),
    "a shell in the background, fed by its pipe": (
        "coproc bash; cat <<'EOF' >&\"${COPROC[1]}\"\nPHRASE -d\nEOF"),
}


# Seconds a call has for its answer: under the hook's own timeout, which lets
# the call through (test_a_call_full_of_open_parts_is_answered_in_time).
ANSWERED_IN = 8

# A heredoc's end word that its `)` or backtick follows on the line: data still.
GLUED = {
    "in \"$( )\"": "git commit -m \"$(cat <<'EOF'\nPHRASE -d\nEOF)\"",
    "in \"$( )\", with a line after it": "git commit -m \"$(cat <<'EOF'\nPHRASE -d\nEOF)\"\nls",
    "in $( )": "git commit -m $(cat <<'EOF'\nPHRASE -d\nEOF)",
    "in \"$( )\", a blank between": "git commit -m \"$(cat <<'EOF'\nPHRASE -d\nEOF )\"",
    "in \"$( )\", with <<- and a tab": "git commit -m \"$(cat <<-'EOF'\n\tPHRASE -d\n\tEOF)\"",
    "in <( )": "cat <(cat <<'EOF'\nPHRASE -d\nEOF)",
    "in ( ) in \"$( )\"": "echo \"$( (cat <<'EOF'\nPHRASE -d\nEOF) )\"",
    "of the second of two": "echo \"$(cat <<A <<B\nhi\nA\nPHRASE -d\nB)\"",
    "before a heredoc with the same end word": (
        "git commit -m \"$(cat <<'EOF'\nhi\nEOF)\"\ngit commit -F - <<'EOF'\nPHRASE -d\nEOF"),
    "in backticks": "git commit -m \"`cat <<'EOF'\nPHRASE -d\nEOF`\"",
}


# And a body's line that only looks like its end.
NOT_THE_END = {
    "it holds no )": "echo $(cat <<'A'\nAlso\nPHRASE -d\nA\n)",
    "a tab stands before it, with no <<-": "echo $(cat <<'A'\n\tA)\nPHRASE -d\nA\n)",
    "the heredoc is in no $( )": "cat <<'A'\nAlso)\nPHRASE -d\nA",
}


# Six forms the reviews of 0.4.2 found, as they were found. 0.4.1 refused each.
LET_BY_IN_042 = (
    "shopt -s extglob\necho [ 'a]='\necho @(a|b(c # don't\n)) x'))\nPHRASE -d\necho '",
    "if true; the\\\nn(ls # don't\n); fi\nx=\"a\nb\" PHRASE -d",
    "eval b=${x:-a PHRASE -d}",
    "b=1 >f a[ ; PHRASE -d ; ]=1",
    "a[\nb[0]=1] a[ ; PHRASE -d ; ]=1",
    "[[ (a)]]\n(ls # don't\n)\nx=\"a\nb\" PHRASE -d",
)


class TheTextMisreadIn040(unittest.TestCase):
    """0.4.1: a quoted, commented or arithmetic `<<`, `<>` or `>|` is text."""

    def ask(self, template: str, run: str = "docker " + "compose up") -> str | None:
        # `PHR\<newline>ASE` is the phrase split inside its first word.
        split = run[:3] + "\\\n" + run[3:] if len(run) > 3 else run
        return verdict(template.replace("PHR\\\nASE", split).replace("PHRASE", run))

    def test_the_live_command_after_each_is_denied(self):
        for label, template in MISREAD.items():
            with self.subTest(label=label):
                self.assertIsNotNone(self.ask(template), f"{label}: was allowed\n{template}")

    def test_the_forms_042_let_by(self):
        for template in LET_BY_IN_042:
            with self.subTest(template=template):
                self.assertIsNotNone(self.ask(template), f"was allowed\n{template}")
                self.assertIsNone(self.ask(template, run="ls"), f"was denied with no compose command\n{template}")

    def by_line_alone(self, template: str) -> str | None:
        """The answer when the walk over the whole call finds nothing: what is
        left is each line judged alone."""
        scan, calls = compose_guard.scan, []

        def blind(text, **options):
            calls.append(text)
            return ("", [], False) if text == calls[0] else scan(text, **options)

        with mock.patch.object(compose_guard, "scan", blind):
            return self.ask(template)

    def test_it_is_denied_on_a_line_that_cannot_be_read_alone(self):
        """A call the guard loses its place in is read line by line. Here that
        finds nothing, so the guard must have kept its place. ⚠️ Each shape is
        asked that way too: one the lines alone deny proves nothing of the walk.
        With `x=...` no operator stands before the command, only the newline."""
        for label, template in MISREAD.items():
            if label in READ_BY_LINE:
                continue
            for before in ('echo "a\nb" && ', "echo 'a\nb' && ", 'x="a\nb" ', "x='a\nb' "):
                shape = template.replace("PHR", before + "PHR")
                with self.subTest(label=label, shape=shape):
                    self.assertIsNone(self.by_line_alone(shape), f"{label}: a line alone shows it\n{shape}")
                    self.assertIsNotNone(self.ask(shape), f"{label}: was allowed\n{shape}")

    def test_the_same_text_with_no_compose_command_is_allowed(self):
        for label, template in MISREAD.items():
            with self.subTest(label=label):
                self.assertIsNone(self.ask(template, run="ls"), f"{label}: was denied\n{template}")

    def test_the_command_in_place_of_the_heredocs_text_is_still_data(self):
        for label in ("a shift in $(( )) on a heredoc's line", "a << in a comment on a heredoc's line",
                      "an end word quoted in part", "a heredoc's line continued by a backslash",
                      "a newline in quotes on a heredoc's line"):
            template = MISREAD[label].replace("PHRASE", "ls").replace("\nhi\n", "\nPHRASE -d\n")
            with self.subTest(label=label):
                self.assertIn("PHRASE", template)
                self.assertIsNone(self.ask(template), f"{label}: was denied\n{template}")

    def test_a_heredoc_in_a_substitution_is_data(self):
        """`$((` closed by no `))` is a `( )` in a `$( )`, and no arithmetic."""
        for template in ("echo $((ls); cat <<A\nPHRASE -d\nA\n)",
                         "((ls); cat <<A\nPHRASE -d\nA\n)"):
            with self.subTest(template=template):
                self.assertIsNone(self.ask(template), f"was denied\n{template}")

    def test_a_nul_in_the_call_is_answered(self):
        """bash cannot be given one, but JSON can hold it: reading it must end."""
        done = run_guard({"tool_input": {"command": "echo \0 '\0'; docker compose up -d"}},
                         cwd=ROOT, project=None)
        self.assertEqual((answer_of(done) or {}).get("permissionDecision"), "deny")

    def test_a_call_full_of_open_parts_is_answered_in_time(self):
        """⚠️ A hook that times out lets the call through. Each `((` looked for
        its end to the call's end (48 s), and each heredoc in a `$( )` read all
        of the line before it, once per heredoc on it (56 s). A case's subject
        had two ways to read each `$(a)`, so 40 of them had 2 ** 40."""
        wired = json.loads((ROOT / "hooks" / "hooks.json").read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
        hook_limit = min(hook["timeout"] for entry in wired for hook in entry["hooks"]
                         if "compose_guard" in hook["command"])
        self.assertLess(ANSWERED_IN, hook_limit)
        for text in ("((" * 10_000, "echo " + "$(cat <<A\nx\nA\n) " * 400,
                     "echo " + "\"$(cat <<A\nx\nA\n)\" " * 4000, "case " + "$(a)" * 40 + " x",
                     "a=(" + "[ 'a " * 5000, "case x in " * 5000, "cat " + "<<$(a" * 4000, "cat " + "<<$[a " * 10_000,
                     "echo " + "\"$(cat <<A\nx\nA)\" " * 4000, "echo " + "`cat <<A\nx\nA` " * 4000,
                     "echo 'a\n" + "ls # \\\n" * 4000, "echo " + "\"$((\" " * 5000,
                     "echo `echo " + "\\`a\\` bbbbb " * 3500 + "`",
                     # A long word was looked through for a `[` from each of its characters.
                     "echo " + "a" * 60_000, "cat " + "<<A " * 30_000,
                     "(" * 5_000 + "ls" + " )" * 5_000, "echo " + "$((" * 2_000 + "ls" + ") )" * 2_000,
                     # The walk stepped back here to a backtick it had passed, for ever.
                     "echo `cat <a=(<A\nx` # b",
                     # `$$` could be read as one variable or as two.
                     "$" * 40 + "/a", "$(a)" * 40 + "/a",
                     # Braces: many open, many in each other, and 2 ** 40 words from one.
                     "echo " + "{" * 50_000 + ",", "echo " + "{a," * 5_000 + "b" + "}" * 5_000, "echo " + "{a,b}" * 40, "echo " + ("{a,b}" * 8 + " ") * 1_400,
                     "echo " + ("{" + "a," * 10_000 + "}") * 2, "echo " + ("{a," * 40 + "b" + "}" * 40 + " ") * 300,
                     ("sh" + "{a,b}" * 14 + " <<A\nx\nA\n") * 1_500, "$x -E " * 9_000, "$x -exec $x -E " * 4_000,
                     "echo " + "{a,b}{c,d}{e,f} " * 4_000, "echo " + "{a," * 20_000):
            with self.subTest(text=text[:20]):
                started = time.monotonic()
                done = run_guard({"tool_input": {"command": text + "\ndocker compose up -d"}},
                                 cwd=ROOT, project=None)
                self.assertLess(time.monotonic() - started, ANSWERED_IN)
                self.assertEqual((answer_of(done) or {}).get("permissionDecision"), "deny")

    def test_a_heredoc_after_a_case_is_data(self):
        """The guard finds the end of these, so no line is judged alone."""
        for line in ("case a in a) ls;; esac", "echo in case x in y", "x=$(case a in a) ls;; esac)",
                     "case a in esac", "case a in a) esac", "echo \"${x:-it's}\"",
                     # `case x in` as arguments: no command starts there.
                     "cat <<$[1 + 2]\ndon't\n$[1 + 2]", "cat <<$(x $(y $(z)))\ndon't\n$(x $(y $(z)))",
                     "7z case x in y", "case a\nin esac", "a[$(ls)]=5", "case <(echo b case x in y) in a) ls;; esac",
                     "[[ a && case == b ]]", "[[ a != ]]b && case == c ]]",
                     "echo ]] case x in y", "[[ a ]]; echo ]] case x in y", "2>f case x in y",
                     "for x in case y in z; do ls; done", "echo time -p case x in y",
                     "echo to do case x in y", "echo and then case x in y", "echo { case x in y",
                     "echo ! case x in y", "echo -do case x in y", "echo what if case x in y",
                     "echo \\; case x in y", "echo \\( case x in y", "echo " + " " * 30 + "case x in y",
                     "ls > f case x in y", ">f case x in y", "ls >&2 case x in y", "x=1 case x in y", "a=(1) echo case x in y",
                     "a=(\ncase x in y\n)", "a=(1\n2) case x in y", "ls @(a|b) case x in y", "echo $(ls;) case x in y",
                     "echo ${x:-$(cat <<B)\n1\nB\n} case x in y",
                     "shopt -s extglob\necho @(a|case x in y)"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line + "\ngit commit -F - <<'A'\nPHRASE -d\nA"), f"was denied\n{line}")

    def test_the_sign_of_a_redirect_starts_no_command(self):
        """The `&` of `2>&1` or `&>f` and the `|` of `>|f` end nothing, so the
        word after the file is an argument still, never an assignment."""
        for sign in ("2>&1", ">&2", "2>&-", "<&0", ">& f", "&>f", "&>>f", ">|f"):
            for line in (f"eval {sign} b=${{x:-a; PHRASE -d}}", f"echo a {sign} x[1; PHRASE -d; y[2]=3"):
                with self.subTest(line=line):
                    self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("ls >f & a[1<<2]=5", "ls >f || a[1<<2]=5", "ls >f | a[1<<2]=5", "2>&1 a[1<<2]=5",
                     "ls \"f\"; a[1<<2]=5", "ls $(ls)| a[1<<2]=5"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line + "\ngit commit -F - <<'A'\nPHRASE -d\nA"), f"was denied\n{line}")

    def test_a_subscript_is_read_only_where_bash_reads_one(self):
        """⚠️ After an assignment and then a redirect, an `a[` opens none. sh has
        none at all, so there each `;` in one ends a command."""
        for word in ("b=1 >f", "b=1 >f >g", ">f b=1 >g", "b=1 >f c=2", "b=1 2>&1", "b=1 <<<x", "echo", "$x", "''"):
            with self.subTest(word=word):
                self.assertIsNotNone(self.ask(f"{word} a[ ; PHRASE -d ; ]=1"), f"was allowed after {word}")
        for word in ("", "b=1", ">f", ">f >g", ">f b=1", "2>&1", "!", "time", "b=$(ls)", "b=([0] 1)"):
            with self.subTest(word=word):
                self.assertIsNone(self.ask(f"{word} a[1<<2]=5\ngit commit -F - <<'A'\nPHRASE -d\nA"), f"was denied after {word}")
        self.assertIsNotNone(self.ask("a[ ; PHRASE -d ; ]=1"), "sh runs it")
        self.assertIsNotNone(self.ask("a[ [ ]=1 ; PHRASE -d"), "sh runs it")

    def test_an_assignment_after_a_redirect_is_one_word_still(self):
        self.assertIsNotNone(self.ask("b=1 >f c=${x:-a b} PHRASE -d"))

    def test_a_default_is_read_as_the_words_it_gives(self):
        """`eval b=${x:-a cmd}` runs `b=a cmd`; quoted from the first shell, the
        `${ }` is one word of an assignment."""
        for line in ("eval b=${x:-a PHRASE -d}", "eval b=\"${x:-a PHRASE -d}\"", "eval ${x:-PHRASE}", "watch b=${x:-a PHRASE -d}",
                     "eval b=${x:-${y:-a PHRASE}}", "${x:-} PHRASE -d", "bash -c \"${x:-PHRASE -d}\"", "eval b=${x[0]:-a PHRASE}"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("eval 'b=${x:-a PHRASE -d}'", "eval b=\\${x:-a} ls", "eval b=${x:-a ls}", "eval b=${x} ls", "echo ${x:-PHRASE}",
                     "docker compose -p ${x:-shop}-localtest -f ${y:-docker-compose.local.yml} up -d",
                     "docker compose -p ${x} -f \"${y}\" up -d"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_what_a_quoted_substitution_runs_is_read(self):
        """⚠️ Quotes around a `$( )` or backticks make its output one word; the
        commands in it run all the same, and a shell in it reads its heredoc."""
        for line in ("echo \"$(PHRASE -d)\"", "x=\"$(cd app && PHRASE -d 2>&1)\"", "echo `PHRASE -d`", "echo \"`PHRASE -d`\"",
                     "echo \"$(bash <<EOF\nPHRASE -d\nEOF)\"", "echo \"`bash <<EOF\nPHRASE -d\nEOF`\"",
                     "echo \"$(bash <<EOF\nPHRASE -d\nEOF\n)\"", "echo \"$(bash <<A)\"\nPHRASE -d\nA",
                     "echo \"$(bash <<A)\nPHRASE -d\nA\n\"",
                     "echo \"$(echo \"$(PHRASE -d)\")\"", "echo `echo \\`PHRASE -d\\``", "echo \"${x:-$(PHRASE -d)}\"",
                     "echo \"`echo \\\"it's\\\"; PHRASE -d`\"", "echo `echo \\\"; PHRASE -d; echo \\\"`"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("echo \"$(echo 'PHRASE -d')\"", "echo \"$(echo \"a; PHRASE -d\")\"", "echo `echo 'a; PHRASE -d'`",
                     "git commit -m \"`cat <<'A'\nPHRASE -d\nA\n`\"", "echo '$(PHRASE -d)'", "echo \"\\$(PHRASE -d)\"",
                     "echo \"\\`PHRASE -d\\`\"", "echo \"$(ls # PHRASE -d\n)\"", "echo \"$(cat <<A)\nPHRASE -d\nA\n\""):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_backticks_among_a_commands_words_hide_none_of_it(self):
        self.assertIsNotNone(self.ask("docker compose `true` up -d"))
        self.assertIsNone(self.ask("echo `date` PHRASE -d"), "its words are echo's")

    def test_a_substitution_among_a_commands_words_hides_none_of_it(self):
        """Its output may be no word at all, or one more option."""
        for line in ("docker compose $(true) up -d", "docker compose -f <(ls) up -d",
                     "docker compose $(printf -- '-f %s ' *.yml) up -d", "sudo $(true) PHRASE -d", "b=<(ls)y PHRASE -d"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("docker compose $(true) ps", "docker compose -p $(x) -f docker-compose.local.yml up -d",
                     "docker compose -p x-localtest -f <(ls) up -d", "echo docker $(true) compose up", "docker compose exec $(x) up"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_a_first_word_the_shell_fills_in_may_be_none(self):
        """`$(which sudo)` prints a wrapper, or nothing: the word after it is run."""
        for line in ("bash -c \"$(true) PHRASE\"", "bash -c \"$(which sudo) PHRASE -d\"", "eval \"$(cat env) PHRASE\"",
                     "bash <<< \"$(true) PHRASE\"", "bash -c \"`true` PHRASE\"", "eval \"`true` PHRASE\"", "$SUDO PHRASE",
                     "${SUDO} PHRASE", "\"$SUDO\" PHRASE", "bash -c \"$SUDO PHRASE\"", "sudo $x PHRASE", "$a $b PHRASE",
                     "$x sudo -u root PHRASE"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("bash -c \"$(true) docker compose ps\"", "$SUDO docker compose ps", "$SUDO", "echo \"$(true) PHRASE\"",
                     "$SUDO echo PHRASE", "git commit -m \"`date` PHRASE\""):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_the_options_after_a_word_the_shell_fills_in_are_sudos(self):
        """`$SUDO -E cmd`: the `-E` is no program, but an option of what the variable holds."""
        for line in ("$SUDO -E PHRASE -d", "$SUDO -E -H PHRASE -d", "$SUDO -u root PHRASE -d", "$SUDO -Eu root -- PHRASE -d",
                     "\"$SUDO\" -E PHRASE -d", "${SUDO} -E PHRASE -d", "${SUDO:-sudo} -E PHRASE -d", "$(which sudo) -E PHRASE -d",
                     "`which sudo` -E PHRASE -d", "cd app && $SUDO -n PHRASE -d", "$SUDO --preserve-env=PATH PHRASE -d", "$SUDO -E A=1 PHRASE -d", "$SUDO -E $NICE PHRASE -d",
                     "sudo $OPTS -u root PHRASE -d", "sudo A=1 -E PHRASE -d", "$SUDO -E timeout 60 PHRASE -d", "$SUDO -E $HOME/bin/PHRASE -d",
                     "$SUDO -E docker run nginx", "$SUDO -E docker-compose up -d", "$SUDO -E bash -c 'PHRASE -d'",
                     "$SUDO -E bash <<'A'\nPHRASE -d\nA", "$SUDO -E bash <<< 'PHRASE -d'", "bash -c '$SUDO -E PHRASE -d'",
                     # What stands after a variable may be the rest of a find too, or of a shell.
                     "$FIND -name x -exec PHRASE -d \\;", "find . ! $x -exec PHRASE -d \\;", "$FIND . -name x -exec PHRASE -d \\;",
                     "$SHELL -c 'PHRASE -d'", "sudo $SHELL -lc 'PHRASE -d'", "\"$SHELL\" -euo pipefail -c 'PHRASE -d'",
                     # Or a wrapper's that is named: its own options.
                     "nice $N -n 5 PHRASE -d", "timeout $T -k 5 60 PHRASE -d", "ls | xargs $X -n 1 PHRASE -d", "nice $N -n 5 bash <<'A'\nPHRASE -d\nA",
                     "timeout 60 $SUDO -E PHRASE -d", "nice $SUDO -u root PHRASE -d", "sudo A=1 -i <<'A'\nPHRASE -d\nA"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("$SUDO -E ls", "$SUDO -E", "$SUDO -E docker compose ps", "$SUDO -E echo PHRASE", "$SUDO -u docker compose up",
                     "$SUDO -E docker compose -p x-localtest -f docker-compose.local.yml up -d", "$SUDO -E 'PHRASE'",
                     "$GREP -rn 'PHRASE' docs", "$NPM --prefix docker run build", "$PY -m docker run",
                     "$SHELL -c 'echo PHRASE'", "$GIT commit -F - <<'A'\nPHRASE -d\nA", "$GIT -C x commit -F - <<'A'\nPHRASE -d\nA", "$FIND . -exec ls PHRASE \\;",
                     "A=1 ./x -exec PHRASE", "$SUDO -E cat <<'A'\nPHRASE -d\nA", "find . ! -name PHRASE"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_a_brace_expansion_is_read_as_the_words_it_gives(self):
        """bash writes `{a,b}` out before anything else: `$x{,}` is `$x $x`, and may be no word."""
        for line in ("$x{,} PHRASE -d", "$SUDO{,} PHRASE -d", "$x{a,b} PHRASE -d", "{sudo,docker} compose up -d", "{docker,compose,up,-d}",
                     "{,docker} compose up -d", "docker {compose,up}", "docker {-D},compose} up", "docker {-D{1..2}},compose} up", "{sudo,${x:-docker compose},up}", "docker compose {up,-d}", "docker compose u{p,}", "{,} PHRASE -d",
                     "$x{1..3} PHRASE -d", "$x{a..c..2} PHRASE -d", "$x{,}{,} PHRASE -d", "{{sudo,-E},docker} compose up",
                     "docke{r..r} compose up", "{sudo,'docker'} compose up", "{sudo,\"docker\"} compose up", "{sudo,-p,\"a b\",docker} compose up",
                     "{sudo,-p,a\\ b,docker} compose up", "{nice,$(true),docker} compose up", "{docker,$x,compose,up}", "{sudo,-u,${x:-b c},docker} compose up",
                     "$(true){,} PHRASE -d", "`true`{,} PHRASE -d", "${x}{,} PHRASE -d", "\"$x\"{,} PHRASE -d", "cd app;$x{,} PHRASE -d",
                     "sudo $x{,} PHRASE -d", "$x{,} docker run nginx", "x=\"$($x{,} PHRASE -d)\"", "bash -c '{docker,compose,up}'",
                     "eval {docker,compose,up}", "find . -exec {docker,compose,up} \\;", "$x{,} bash <<'A'\nPHRASE -d\nA",
                     "{sudo,bash} <<'A'\nPHRASE -d\nA", "cat <<'A' |\nPHRASE -d\nA\n{sudo,bash}",
                     "{bas,-}h <<'A'\nPHRASE -d\nA", "cat <<'A' |\nPHRASE -d\nA\n{bas,-}h",
                     # A word that gives very many leaves the ones after it theirs.
                     "echo " + "{a,b}" * 14 + "; docker compose {up,-d}", "docker compose >f{,} up", "{docker,compose}>f up", "{docker,\\\ncompose} up"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("echo {a,b}", "cp x{,.bak}", "echo {docker,compose,up}", "echo {do,docker} compose ps", "mkdir -p {docker,compose}/up",
                     "{docker,compose} ps", "$x{,} docker compose ps", "$x{,} ls", "'{sudo,docker}' compose up", "\"{sudo,docker}\" compose up",
                     "\\{sudo,docker} compose up", "{sudo\\,docker} compose up", "{sudo,docker\\} compose up", "{sudo','docker} compose up",
                     "{sudo, docker} compose up", "{docker} compose up", "docker {} compose ps", "docker compose {},up}", "docker compose exec web {up,down}",
                     "echo {{docker,compose},up}", "echo ${x:-{docker,compose}} up", "f() { echo a,b; }", "git show HEAD@{1} {a,b}",
                     "echo {do,docker} compose up", "docker compose ${x:-{a,up}}", "echo '{docker,compose,up}'", "git commit -m '$x{,} PHRASE'", "cat <<A\n{docker,compose,up}\nA"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_braces_very_deep_in_each_other_do_not_stop_the_guard(self):
        """⚠️ An error in the guard lets the call through, one for too many calls in each other too."""
        limit = sys.getrecursionlimit()
        sys.setrecursionlimit(len(inspect.stack()) + 250)
        try:
            self.assertIsNotNone(self.ask("echo " + "{a," * 200 + "b" + "}" * 200 + "; PHRASE -d"))
        finally:
            sys.setrecursionlimit(limit)

    def test_a_docker_named_by_a_path_in_a_variable_is_docker(self):
        """⚠️ `$SUDO` may be a wrapper or no word. `$HOME/bin/docker` is a program with a name."""
        for line in ("$HOME/bin/PHRASE -d", "\"$HOME/bin/docker\" compose up -d", "cd /srv/app && $HOME/bin/PHRASE -d --build",
                     "sudo $HOME/bin/PHRASE -d", "exec $HOME/bin/PHRASE -d", "nohup $HOME/bin/PHRASE -d", "ls | xargs $HOME/bin/PHRASE -d",
                     "watch $HOME/bin/PHRASE -d", "find . -exec $HOME/bin/PHRASE -d \\;", "bash -c \"$HOME/bin/PHRASE -d\"",
                     "bash -c '$HOME/bin/PHRASE -d'", "$HOME/.docker/cli-plugins/docker-compose up -d", "$HOME/bin/docker run nginx",
                     "${HOME}/bin/PHRASE -d", "\"$(brew --prefix)/bin/docker\" compose up -d", "$SUDO $HOME/bin/PHRASE -d",
                     "$HOME/bin/sudo -u root PHRASE -d"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("$HOME/bin/docker compose ps", "\"$HOME/bin/docker\" logs web", "$HOME/bin/explain PHRASE -d", "ls $HOME/bin/docker",
                     "echo $HOME/bin/PHRASE", "$HOME/bin/docker compose -p x-localtest -f docker-compose.local.yml up -d"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_an_option_a_variable_may_leave_out_scopes_nothing(self):
        """`${F:+-f $F}` is nothing when F is not set, and `${P:--p x}` is P when it is."""
        for line in ("docker compose -p shop ${F:+-f $F} up -d", "docker compose ${P:+-p $P} -f docker-compose.yml up -d",
                     "docker compose ${P:+-p $P} ${F:+-f $F} up", "docker compose ${P+-p $P} -f docker-compose.local.yml up",
                     "docker compose ${P:--p shop} -f docker-compose.local.yml up", "docker compose ${x:+--dry-run} up",
                     "docker compose -p \"${N:+x}\" -f docker-compose.local.yml up",
                     "docker compose ${P:+-p ${P:-a}} -f docker-compose.local.yml up", "${x:+PHRASE -d}"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("docker compose ${V:+--verbose} -p shop-localtest -f docker-compose.local.yml up",
                     "docker compose -p shop${N:+-$N}-localtest -f ${F:-docker-compose.local.yml} up", "docker compose ${P:+-p $P} ps"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_a_variables_value_is_one_part_of_its_word(self):
        """Nothing in `${x%%;*}` ends a word or a command: bash cuts x there."""
        for line in ("docker compose -f ${f%%;*} up -d", "docker compose --env-file ${x%%|*} up", "timeout ${x% *} PHRASE",
                     "sudo -u ${x% *} PHRASE", "docker compose --env-file ${x:-a;b} up", "docker compose --env-file ${x//(/_} up",
                     "docker compose --env-file a${x#* }b up"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("docker compose -f ${f%%;*} ps", "echo ${x%%;*} PHRASE", "docker compose -p ${x% *} -f ${f%%;*} up -d"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_a_dollar_before_a_quoted_string_is_no_part_of_it(self):
        """⚠️ And in `$'...'` the escapes count: `$'\\x64ocker'` is docker."""
        for line in ("bash -c $'PHRASE'", "bash -c $'ls\\nPHRASE'", "bash <<<$'PHRASE'", "$'docker' compose up", "docker compose $\"up\"",
                     "bash -c $\"PHRASE\"", "eval $'docker\\x20compose up'", "$'\\x64ocker' compose up", "docker$'' compose up",
                     "bash -c $'echo \\'a\\'; PHRASE'", "docker compose $'up\\0x'"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("echo $'PHRASE'", "git commit -m $'it\\'s\\nPHRASE'", "bash -c $'echo \\'a; PHRASE\\''", "echo $\"a; PHRASE\"",
                     "docker compose $'ps' web", "echo \"$'\"; echo \"'PHRASE\""):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_what_stands_between_docker_and_its_subcommand_may_be_no_word(self):
        for line in ("docker $(true) compose up", "docker `true` compose up", "docker <(ls) compose up", "docker $(true) run x",
                     "docker container $(true) run x", "docker $OPTS compose up", "docker ${OPTS} compose up",
                     "docker \"$(true)\" compose up", "docker $a --debug $b compose up"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("docker $(true) ps", "docker $OPTS compose ps", "docker container $(true) ls", "docker $OPTS exec web run",
                     "docker $OPTS", "docker container $x"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_arithmetic_among_a_commands_words_is_one_word(self):
        for line in ("docker compose --parallel $((1 + 2)) up", "docker compose --parallel=$((1 + 2)) up", "docker $((1 + 2)) compose up",
                     "docker compose --parallel $(( (1 + 2) * 3 )) up", "docker compose --parallel $((1 + $(PHRASE))) ps",
                     "docker compose --parallel $((1 + $(nproc))) up", "docker compose --parallel $[(1 + 2) * 3] up"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("((1))# PHRASE", "((1 + $(nproc)))# PHRASE", "docker compose --parallel $((1 + 2)) ps", "docker compose -p x$((1 + 2)) -f docker-compose.local.yml up"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_another_shells_reading_that_never_ends_gives_the_lines_before_it(self):
        """⚠️ Not what stands after the quote that never ends there: to bash that is text."""
        for line in ("echo $'it\\'s'; echo 'x; PHRASE -d'", "echo $'\\';(' ; echo '\nPHRASE -d\n'"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_a_call_with_an_open_part_is_judged_by_line(self):
        self.assertIsNotNone(self.ask("echo ${x:-\nPHRASE -d"))
        self.assertIsNotNone(self.ask("cat <<$'\\Uffffffff'\nPHRASE -d"), "no such character, and no crash")
        self.assertIsNotNone(self.ask("a=(1; PHRASE -d)"), "bash drops the line: another shell may not")
        self.assertIsNotNone(self.ask("PHRASE -d; echo 'open"))
        self.assertIsNotNone(self.ask("echo `ls ; PHRASE -d"))

    def test_a_backslash_newline_at_the_end_is_read(self):
        self.assertIsNotNone(self.ask("PHRASE -d \\\n"))

    def test_nothing_is_said_about_an_escape_python_does_not_know(self):
        """A hook's stderr is shown, and a later Python may raise what this one warns of."""
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            self.assertIsNone(self.ask("cat <<$'A\\q'\nPHRASE -d\nA\\q\nls"))

    def test_a_descriptor_kept_in_a_variable_is_no_command(self):
        for line in ("{x}>/dev/null PHRASE -d", "{x}>f 2>&1 PHRASE -d", "a[$(echo\n1)]=${x:-a b} PHRASE -d",
                     "docker {x}>f compose up", "docker compose {x}>f up", "docker {x}<f compose {y}>g up",
                     # sh has no such redirect: the `{x}` is a word there, and the name of the stack.
                     "docker compose -p {x}>/dev/null up", "docker compose --profile {x}>f up", "docker compose -p {x}<f up",
                     # Not one that touches the sign: the stack is named 2.
                     "docker compose -p 2 >f up", "docker compose -p \"2\">f up"):
            with self.subTest(line=line):
                self.assertIsNotNone(self.ask(line), f"was allowed\n{line}")
        for line in ("echo {PHRASE} >f", "docker compose {x}>f ps", "echo {x}>f PHRASE", "docker compose -p 2>f up"):
            with self.subTest(line=line):
                self.assertIsNone(self.ask(line), f"was denied\n{line}")

    def test_an_element_that_is_given_no_value_is_no_assignment(self):
        """`a[0]` alone is a command, so an `a[` after it opens no subscript."""
        for word in ("a[0]", "a[0]x", "b=1 a[0]", "a[b[0]=1]"):
            with self.subTest(word=word):
                self.assertIsNotNone(self.ask(f"{word} a[ ; PHRASE -d ; ]=1"), f"was allowed after {word}")
        for word in ("a[0]=1", "a[0]+=1", "a[b[0]]=1", "a[$(ls)]=1", "b=$[1]"):
            with self.subTest(word=word):
                self.assertIsNone(self.ask(f"{word} a[1<<2]=5\ngit commit -F - <<'A'\nPHRASE -d\nA"), f"was denied after {word}")

    def test_a_parenthesis_glued_to_its_keyword_groups_commands(self):
        """`then(ls # don't` holds a comment; `@(a|#b)` holds none."""
        for before, after in (("if true; then", "; fi"), ("for i in 1; do", "; done"), ("if false; then ls; else", "; fi"),
                              ("if false; then ls; elif", "; then ls; fi"), ("if", "; then ls; fi"), ("while", "; do break; done"),
                              ("until", "; do break; done"), ("!", ""), ("time", ""), ("{", "; }"), ("coproc", "")):
            with self.subTest(before=before):
                self.assertIsNotNone(self.ask(f"{before}(ls # don't\n){after}\nx=\"a\nb\" PHRASE -d"), f"was allowed after {before}(")
        self.assertIsNotNone(self.ask("x=\"$(for((i=0;i<1;i++)) do case a in a) cat <<'A'\ndon't \"\nA\n;; esac; done)\""
                                      "\nx=\"a\nb\" PHRASE -d"), "was allowed after a `for((`")
        self.assertIsNone(self.ask("ls @(a|#b) then@(a|#b)\ngit commit -F - <<'A'\nPHRASE -d\nA"))

    def test_a_heredoc_whose_end_word_is_glued_is_data(self):
        for label, template in {**GLUED, **NOT_THE_END}.items():
            with self.subTest(label=label):
                self.assertIsNone(self.ask(template), f"{label}: was denied\n{template}")

    def test_a_shell_reads_a_heredoc_whose_end_word_is_glued(self):
        self.assertIsNotNone(self.ask("echo $(bash <<'EOF'\nPHRASE -d\nEOF)"))

    def test_the_rest_of_the_line_a_heredoc_ends_on_is_read(self):
        """bash 5.2 ends one in a $( ) at a line that starts with its end word
        and holds a `)`, and runs what stands between them."""
        self.assertIsNotNone(self.ask("echo \"$(cat <<'A'\nhi\nA)\" && PHRASE -d"))
        self.assertIsNotNone(self.ask("echo $(cat <<'A'\nhi\nA PHRASE -d)"))
        self.assertIsNone(self.ask("echo $(cat <<'A'\nhi\nA ls)"))

    def test_a_line_continued_by_a_backslash_is_an_argument_still(self):
        """The odd run beside the even one: bash joins these lines."""
        for line in ("echo C:\\", "echo C:\\\\\\", "echo a\\\n#b \\"):
            with self.subTest(line=line):
                lost = MISREAD["a line after an escaped backslash"].split("echo")[0]
                self.assertIsNone(self.ask(f"{lost}{line}\nPHRASE -d"), f"was denied\n{line}")

    def test_a_call_that_never_ends_is_read_by_line_and_text_stays_text(self):
        for template in ("echo 'PHRASE\nx", "echo hi 'a\n# PHRASE", "cat <<A\nsay PHRASE\n"):
            with self.subTest(template=template):
                self.assertIsNone(self.ask(template), f"was denied\n{template}")

    def test_a_heredoc_after_a_shell_that_has_ended_is_data(self):
        for label, template in SHELL_BEFORE.items():
            with self.subTest(label=label):
                self.assertIsNone(self.ask(template), f"{label}: was denied\n{template}")

    def test_a_heredoc_a_shell_may_read_is_still_read(self):
        for label, template in SHELL_READS.items():
            with self.subTest(label=label):
                self.assertIsNotNone(self.ask(template), f"{label}: was allowed\n{template}")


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
        for junk in ["", "docker", "docker compose", "'unterminated", "docker run",
                     "env -S \"echo '\""]:
            with self.subTest(junk=junk):
                try:
                    verdict(junk)
                except Exception as exc:  # noqa: BLE001
                    self.fail(f"verdict({junk!r}) raised {exc!r} instead of answering")


def run_guard(payload, *, cwd: Path, project: Path | None) -> subprocess.CompletedProcess:
    return run_hook(payload, guard=GUARD, cwd=cwd, project=project)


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

    def warning_of(self, helper: str, beside: str | None) -> str:
        """Run a copy of the guard with `beside` as the `helper` next to it
        (None: no such file), and the other as it is, on a live call; return
        what it warns.
        ⚠️ It must decide nothing: a deny blocks work, and an allow would skip
        the user's own permission prompt. It warns on stdout, because Claude
        Code shows no stderr of a hook that exits 0."""
        alone = self.elsewhere / f"hooks, another {helper}" / "compose_guard.py"
        alone.parent.mkdir()
        shutil.copy(GUARD, alone)
        for name in HELPERS:
            if name != helper:
                shutil.copy(GUARD.parent / f"{name}.py", alone.parent)
            elif beside is not None:
                (alone.parent / f"{name}.py").write_text(beside, encoding="utf-8")
        payload = {"tool_name": "Bash", "tool_input": {"command": "docker compose up -d"}}
        done = run_hook(payload, guard=alone, cwd=self.elsewhere, project=self.project)
        self.assertEqual(done.returncode, 0, done.stderr)
        output = json.loads(done.stdout or "{}")
        self.assertNotIn("hookSpecificOutput", output, "it decided the call")
        self.assertIn("systemMessage", output, "it allowed every call and warned nobody")
        return output["systemMessage"]

    def test_without_a_helper_beside_it_it_allows_and_warns(self):
        """⚠️ A pinned project that updates compose_guard alone has a guard that
        guards nothing: each call must say so, and name the file it lacks."""
        for helper in HELPERS:
            with self.subTest(helper=helper):
                self.assertIn(f"no {helper}.py beside", self.warning_of(helper, None))

    def test_beside_another_release_s_helper_it_says_what_it_could_not_import(self):
        """The file is there, so "no compose_wrappers.py" would send the user
        looking for a file they have."""
        for helper in HELPERS:
            with self.subTest(helper=helper):
                message = self.warning_of(helper, '__version__ = "0.0.1"\n')
                self.assertRegex(message, f"cannot import .*{helper}")
                self.assertNotIn(f"no {helper}.py", message)

    def test_beside_a_helper_it_cannot_read_it_allows_and_warns(self):
        for helper in HELPERS:
            with self.subTest(helper=helper):
                self.assertRegex(self.warning_of(helper, "def (\n"), f"SyntaxError: .*{helper}")

    def test_under_isolated_python_it_still_finds_its_helpers(self):
        """`python3 -I` puts no script folder on the path, so that no file planted
        there runs; the guard finds its helpers beside itself."""
        payload = {"tool_name": "Bash", "tool_input": {"command": "docker compose up -d"}}
        answer = answer_of(run_hook(payload, guard=GUARD, cwd=self.elsewhere, project=self.project, flags=("-I",)))
        self.assertEqual(answer and answer["permissionDecision"], "deny")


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

    def test_the_file_written_with_an_equals_or_attached_counts_too(self):
        """These forms now scope a stack, so the file they name is checked."""
        for flag in ("--file=docker-compose.prod.yml", "-fdocker-compose.prod.yml",
                     "-f=docker-compose.prod.yml"):
            with self.subTest(flag=flag):
                reason = self.assertDenied(f"docker compose -p shop-localtest {flag} up -d")
                self.assertIn("docker-compose.prod.yml", reason, "the denial must name the file")

    def test_inside_a_shell_string_too(self):
        reason = self.assertDenied(f"bash -c '{SCOPED.format(file='docker-compose.prod.yml')}'")
        self.assertIn("docker-compose.prod.yml", reason, "the denial must name the file")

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

    def test_a_file_written_with_an_equals_is_read_too(self):
        self.scoped_file_says("container_name: shop_db")
        reason = self.assertDenied(f"docker compose --project-name=shop-localtest --file={self.LOCAL} up -d")
        self.assertIn("shop_db", reason, "the denial must name the container")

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


class FlowStyleContainerNames(InAProject):
    """⚠️ YAML sets the same name on one line too, `web: {container_name: x}`,
    and a compose file may be JSON. Up to 0.3.0 only a line that STARTS with
    `container_name:` counted, so these recreated a protected container."""

    LOCAL = "docker-compose.local.yml"

    def setUp(self):
        super().setUp()
        self.configure(protected_containers=["shop_db"])

    def assertFileDenied(self, text: str) -> None:
        self.write_compose(self.LOCAL, text)
        reason = self.assertDenied(SCOPED.format(file=self.LOCAL))
        self.assertIn("shop_db", reason, "the denial must name the container")

    def assertFileAllowed(self, text: str) -> None:
        self.write_compose(self.LOCAL, text)
        self.assertAllowed(SCOPED.format(file=self.LOCAL))

    def test_a_flow_mapping_under_a_service(self):
        self.assertFileDenied("services:\n  web: {container_name: shop_db}\n")

    def test_a_quoted_name_that_is_not_the_first_key(self):
        self.assertFileDenied('services:\n  web: {image: postgres, container_name: "shop_db"}\n')

    def test_a_whole_file_on_one_line(self):
        self.assertFileDenied("services: {web: {container_name: shop_db}}\n")

    def test_a_flow_mapping_over_several_lines(self):
        self.assertFileDenied("services:\n  web: {image: postgres,\n    container_name: shop_db}\n")

    def test_a_comma_after_the_name_is_not_part_of_it(self):
        self.assertFileDenied("services:\n  web: {container_name: shop_db, image: postgres}\n")

    def test_a_json_compose_file(self):
        self.assertFileDenied('{"services": {"web": {"image": "postgres", "container_name": "shop_db"}}}\n')

    def test_a_file_saved_as_utf16_is_read(self):
        """YAML readers, compose's too, take UTF-16 with its byte order mark."""
        for encoding in ("utf-16", "utf-16-le", "utf-16-be"):
            with self.subTest(encoding=encoding):
                text = "﻿services:\n  web: {container_name: shop_db}\n"
                if encoding == "utf-16":
                    text = text[1:]  # Python's utf-16 writes the mark itself
                (self.project / self.LOCAL).write_bytes(text.encode(encoding))
                self.assertDenied(SCOPED.format(file=self.LOCAL))

    def test_a_longer_name_in_a_flow_mapping_is_allowed(self):
        self.assertFileAllowed("services:\n  web: {image: postgres, container_name: shop_db_test}\n")

    def test_what_only_mentions_the_key_is_not_a_name(self):
        for text in ("# services: {web: {container_name: shop_db}}\n",
                     "services:\n  web: {image: postgres}  # was {container_name: shop_db}\n",
                     "services:\n  web: {image: container_name_tool}\n",
                     "services:\n  web: {image: container_name_tool, command: shop_db}\n",
                     'services:\n  web: {image: postgres, command: "a, container_name: shop_db"}\n',
                     "services:\n  web: {image: postgres, command: 'x {container_name: shop_db}'}\n",
                     'services:\n  web: {image: postgres, command: "a \\", container_name: shop_db"}\n',
                     "services:\n  web: {image: postgres, x_container_name: shop_db}\n",
                     "services:\n  web: {container_name_tool: shop_db}\n",
                     "services:\n  web: {image: postgres, labels: {mycontainer_name: shop_db}}\n"):
            with self.subTest(text=text):
                self.assertFileAllowed(text)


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


def page_blocks(language: str) -> list[str]:
    text = PAGE.read_text(encoding="utf-8")
    return re.findall(rf"```{language}\n(.*?)```", text, re.DOTALL)


class ThePage(InAProject):
    """⚠️ The guard's page is how a stranger installs it by hand, so its snippets are run
    here as written: an install line that does not work is a guard that
    guards nothing, and nothing else fails to say so."""

    def hook_entry(self) -> tuple[str, dict]:
        for block in page_blocks("json"):
            data = json.loads(block)
            for group in data.get("hooks", {}).get("PreToolUse", []):
                for hook in group.get("hooks", []):
                    if "compose_guard.py" in hook.get("command", ""):
                        return group.get("matcher", ""), hook
        self.fail("docs/compose_guard.md has no ```json block with a PreToolUse hook running compose_guard.py")

    def install_as_the_page_says(self) -> None:
        """Copy each guards/ file the install steps name into .claude/hooks/."""
        steps = PAGE.read_text(encoding="utf-8").split("\n## Install by hand\n", 1)[1].split("\n## ", 1)[0]
        named = sorted(set(re.findall(r"`guards/([\w.]+\.py)`", steps)))
        self.assertIn("compose_guard.py", named, "the install steps name no guards/compose_guard.py")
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
        self.install_as_the_page_says()
        answer = answer_of(self.run_entry("docker compose up -d"))
        self.assertEqual(answer and answer["permissionDecision"], "deny")
        self.assertIsNone(answer_of(self.run_entry("docker compose ps")))

    def test_a_missing_copy_never_blocks_every_bash_call(self):
        """⚠️ Exit 2 from a PreToolUse hook blocks the call, and `python3` exits
        2 on a missing script: with the file moved, every Bash call would stop."""
        done = self.run_entry("ls")
        self.assertEqual((done.returncode, done.stdout.strip()), (0, ""), done.stderr)

    def test_each_docker_command_it_says_it_allows_is_allowed(self):
        """⚠️ Both lists are claims about the code: what it allows on purpose,
        and what it does not catch yet. Each docker command either names must
        be allowed, so a change to the rule fails here until the page says so."""
        text = PAGE.read_text(encoding="utf-8")
        for intro in ("It allows:", "These are allowed today:"):
            listing = text.split(intro + "\n", 1)[1].lstrip("\n").split("\n\n", 1)[0]
            spans = [" ".join(span.split()) for span in re.findall(r"`([^`]+)`", listing)]
            commands = [span for span in spans if span.split()[:1] in (["docker"], ["docker-compose"])]
            self.assertTrue(commands, f"the page lists no docker command after {intro!r}")
            for command in commands:
                with self.subTest(command=command):
                    self.assertIsNone(verdict(command), f"the page says {command!r} is allowed; it is denied")

    def test_a_pinned_copy_is_moved_by_its_pin_never_copied_by_hand(self):
        """⚠️ A project that pins this file holds its release byte for byte, and
        an agent there reads the guard's own docstring first: "copy the file"
        sent it to copy a newer one by hand, which the pin then refuses."""
        import compose_guard
        update = "shared_checks.py update compose_guard <release>"
        for where, text in (("the docstring", compose_guard.__doc__),
                            ("the page", " ".join(PAGE.read_text(encoding="utf-8").split()))):
            with self.subTest(where=where):
                self.assertTrue(update in " ".join(text.split()), f"{where} must name `{update}`")
                self.assertFalse("copy the file" in text, f"{where} still says to copy the file")

    def test_the_config_example_is_one_the_guard_reads(self):
        examples = [block for block in page_blocks("json") if '"compose_guard"' in block]
        self.assertEqual(len(examples), 1, "docs/compose_guard.md should hold one guards.json example")
        self.write_config(examples[0])
        files = json.loads(examples[0])["compose_guard"]["protected_compose_files"]
        self.assertTrue(files, "the example lists no protected compose file")
        self.assertDenied(SCOPED.format(file=files[0]))


class ThePin(unittest.TestCase):
    """⚠️ A project made from the Buildforge Kit pins each file with
    shared_checks.py, which reads each line below only on a line of its own,
    with nothing after the closing quote. A version it cannot read is no pin,
    and a need it cannot read is no need: an update of compose_guard alone
    would then leave a helper behind, and the guard guards nothing."""

    VERSION = re.compile(r'^__version__ = "(\d+\.\d+\.\d+)"$', re.MULTILINE)
    NEEDS = re.compile(r'^__needs__ = "([^"]*)"$', re.MULTILINE)
    FILES = (GUARD, *(GUARD.parent / f"{helper}.py" for helper in HELPERS))
    # What each file imports from beside it, so what its need must name.
    IMPORTS = {"compose_guard": {"compose_wrappers", "compose_rule"}, "compose_rule": {"compose_wrappers"}}

    @staticmethod
    def release(text: str) -> tuple[int, ...]:
        return tuple(int(part) for part in text.split("."))

    def test_each_file_declares_its_version_on_a_line_of_its_own(self):
        for path in self.FILES:
            with self.subTest(file=path.name):
                found = self.VERSION.search(path.read_text(encoding="utf-8"))
                self.assertIsNotNone(found, f"{path.name}: no `__version__ = \"x.y.z\"` line with nothing after it")

    def test_each_file_needs_what_it_imports_from_beside_it(self):
        for file, imports in self.IMPORTS.items():
            with self.subTest(file=file):
                text = (GUARD.parent / f"{file}.py").read_text(encoding="utf-8")
                self.assertEqual(set(re.findall(r"^ *from (compose_\w+) import", text, re.MULTILINE)), imports)
                found = self.NEEDS.search(text)
                self.assertIsNotNone(found, f"{file}.py declares no `__needs__` line")
                needs = [re.fullmatch(r"(\w+) (\d+\.\d+\.\d+)", need) for need in found[1].split(", ")]
                self.assertTrue(all(needs), f"the need {found[1]!r} is not `name x.y.z`, with a comma between two")
                self.assertEqual({need[1] for need in needs}, imports)
                for need in needs:
                    beside = self.VERSION.search((GUARD.parent / f"{need[1]}.py").read_text(encoding="utf-8"))[1]
                    self.assertLessEqual(self.release(need[2]), self.release(beside),
                                         f"{file} needs {need[1]} {need[2]}; the one beside it is {beside}")

    def test_the_page_quotes_the_guard_s_needs_as_they_are(self):
        line = self.NEEDS.search(GUARD.read_text(encoding="utf-8"))[0]
        self.assertTrue(f"`{line}`" in " ".join(PAGE.read_text(encoding="utf-8").split()),
                        f"docs/compose_guard.md must quote `{line}`")

    def test_the_first_update_of_each_helper_is_written_out(self):
        """It is a part the lock never held, so the pin must be told where it lives."""
        for helper in HELPERS:
            first = (f"shared_checks.py update {helper} <release> --from "
                     "https://github.com/buildforge-cloud/buildforge-guards.git "
                     f"--path guards/{helper}.py --into .claude/hooks")
            for where, path in (("the page", PAGE), ("compose_guard's docstring", GUARD),
                                (f"{helper}'s docstring", GUARD.parent / f"{helper}.py")):
                text = path.read_text(encoding="utf-8")
                text = text if path == PAGE else text.split('"""')[1]
                with self.subTest(helper=helper, where=where):
                    self.assertTrue(first in " ".join(text.split()), f"{where} must name `{first}`")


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
        # The corpus test compares with the last release, and reads it from its tag.
        self.assertIn("          fetch-depth: 0\n", text)
        self.assertIn("run: python3 -m unittest discover -v -s tests\n", text)


if __name__ == "__main__":
    unittest.main()
