"""No release of compose_guard lets by a call the last one refused.

    python3 -m unittest discover -s tests

⚠️ **The guard reads bash by hand, and bash's grammar has no end**: three
changes in a row fixed the forms a review had found, and each let by others
that the release before it refused. Here the last release judges the same
calls as this copy: every string the guard's own tests ask about, and
thousands made from them, cut, joined and wrapped at random. The seed is
fixed, so a call that fails here fails on every run, and each string has made
calls of its own: a new test adds some and changes few.

A call the last release refused and this copy allows fails the test, unless
compose_guard_harmless.json has it. No shell runs here, so the test cannot know
which of them would run docker: one that no shell was asked about counts as
live. ⚠️ Never add one by hand: `python3 tests/ask_shells.py` asks bash and dash,
in a jail with a docker that does nothing, and writes the file.

Stdlib only, and git for the last release's code.
"""

from __future__ import annotations

import bisect
import hashlib
import io
import json
import os
import random
import re
import signal
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
GUARD = "guards/compose_guard.py"

sys.path.insert(0, str((ROOT / GUARD).parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import compose_guard  # noqa: E402
import compose_wrappers  # noqa: E402
import test_compose_guard as cases  # noqa: E402

UP = "docker " + "compose up"
SEED = 33
# How many calls are made from each of the tests' own strings, and how long one may be.
EACH = 4
LONGEST = 1_500
# The calls a release refused, this copy allows, and no shell runs docker in.
HARMLESS = ROOT / "tests" / "compose_guard_harmless.json"

# What a made call has put between two strings, around one, or into one: each
# is a place where the guard has lost its way, or could.
BETWEEN = ("\n", "\n", " ; ", ";", " && ", "&&", " || ", " | ", "|", " & ", " ", "", "\\\n", "\n\n", ")\n", "'\n", "\"\n")
AROUND = (("(", ")"), ("{ ", "; }"), ("$(", ")"), ('"$(', ')"'), ("`", "`"), ('"`', '`"'), ("<(", ")"), ("((", "))"),
          ("$((", "))"), ('echo "$((1+', '))"'), ("if true; then ", "; fi"), ("if true; then(", "); fi"), ("for i in 1; do ", "\ndone"),
          ("while ", "; do break; done"), ("case a in a) ", ";; esac"), ("x=\"$(case a in a) ", "\n;; esac)\""),
          ("f() { ", "; }; f"), ("cat <<'A'\n", "\nA\n"), ("cat <<A\n", "\nA\n"), ("bash <<'A'\n", "\nA\n"), ("echo \"$(cat <<'A'\n", "\nA)\"\n"),
          ("echo `cat <<A\n", "\nA`\n"), ("eval ", ""), ("eval '", "'"), ("bash -c \"", "\""), ("a[", "]=1"), ("a=(", ")"), ("a=([1]=", ")"),
          ("b=${x:-", "}"), ("\"${x:-", "}\""), ("[[ ", " ]]"), ("[[ (", ")]]"), ("[[ a =~ (", ") ]]"), ("shopt -s extglob\necho @(", ")"),
          ("echo '", "'"), ("echo \"", "\""), ("echo $'", "'"), ("# ", "\n"), ("time ", ""), ("! ", ""), ("coproc ", ""), ("b=1 ", ""), (">f ", ""))
PIECES = ("'", '"', "`", "\\", "\\\n", "\n", " ", ";", "|", "&", "&&", "#", " # don't\n", "(", ")", "{", "}", "((", "))", "$(", "$((", "${x:-", "$[",
          "[", "]", "a[", "]=1", "[[ ", " ]]", "=(", "@(", "!(", "a|b(", "<(", "<<A", "<<A\ndon't\nA\n", "<<'A'\n", "\nA\n", "A)", "<<<", "$'", "$\"", "$$",
          "case a in", "a)", ";;", "esac", "in ", "if ", "then ", "then(", "fi", "do ", "done", "for i in a;", "time ", "! ", "eval ", "b=1 ", "b=", "+=",
          ">f ", "2>&1 ", "&>f ", "{x}>f ", "echo ", "x=\"a\nb\" ")
# And after it, where most lost calls show: the command itself, on a line the
# guard cannot read alone (`b" docker ...`), or on one that it can.
LAST = ("", "", "\nx=\"a\nb\" " + UP + " -d", "\nx='a\nb' " + UP + " -d", "\n" + UP + " -d", " ; " + UP + " -d", "; x=\"a\nb\" " + UP + " -d\necho '")


def asked() -> list[str]:
    """Every string the guard's own tests ask verdict() about, live or lookalike:
    the tests are run once more, so a new one is in here by itself."""
    strings: dict[str, None] = {}

    def verdict(command: str, *args, **kwargs) -> str | None:
        strings[command] = None
        return compose_guard.verdict(command, *args, **kwargs)

    suite = unittest.TestSuite(
        unittest.defaultTestLoader.loadTestsFromTestCase(case) for case in vars(cases).values()
        if isinstance(case, type) and issubclass(case, unittest.TestCase) and not issubclass(case, cases.InAProject))
    with mock.patch.object(cases, "verdict", verdict), \
            mock.patch.object(cases, "run_guard", side_effect=unittest.SkipTest("no process is started here")):
        unittest.TextTestRunner(stream=io.StringIO()).run(suite)
    return list(strings)


def number(text: str) -> int:
    """A number of 64 bits for the text, the same in every run."""
    return int.from_bytes(hashlib.sha256(text.encode("utf-8", "surrogateescape")).digest()[:8], "big")


def made(strings: list[str], seed: int = SEED) -> list[str]:
    """EACH calls made from each string, the same ones for the same seed.

    ⚠️ Every string has dice of its own, and finds the others by their number,
    not by their place in the list: a new one changes a call in a thousand, and
    what is known of the rest still holds. And only random() of random.Random:
    Python keeps its numbers the same from version to version, and promises
    that of nothing else in there."""
    strings = [string for string in strings if len(string) <= LONGEST]
    # With another command in place of docker's, what comes last is the only live one.
    pool = {number(string): string for string in (*strings, *(string.replace(UP, "ls") for string in strings))}
    places = sorted(pool)

    def one_of(choices):
        return choices[int(dice.random() * len(choices))]

    def another() -> str:
        return pool[places[bisect.bisect(places, dice.random() * 2 ** 64) % len(places)]]

    calls = []
    for string, turn in ((pool[place], turn) for place in places for turn in range(EACH)):
        dice = random.Random(number(f"{seed} {turn} {string}"))
        call = string
        for _ in range(1 + int(dice.random() * 3)):
            way, at = dice.random(), int(dice.random() * (len(call) + 1))
            if way < 0.2:
                call += one_of(BETWEEN) + another()
            elif way < 0.4:
                before, after = one_of(AROUND)
                call = before + call + after
            elif way < 0.7:
                call = call[:at] + one_of(PIECES) + call[at:]
            elif way < 0.8:  # a piece of it gone
                call = call[:at] + call[at + 1 + int(dice.random() * 6):]
            elif way < 0.9:  # the start of one, the end of another
                other = another()
                call = call[:at] + other[int(dice.random() * len(other)):]
            else:
                call = call[:at] + "\\\n" + call[at:]
        call += one_of(LAST)
        calls.append(call)
    return calls


def every_call(seed: int = SEED) -> list[str]:
    """The corpus: each string once, and what is made from them."""
    strings = asked()
    return list(dict.fromkeys([*strings, *made(strings, seed)]))


def harmless(tag: str) -> set[str]:
    """The calls that release refused, and that no shell runs docker in."""
    known = json.loads(HARMLESS.read_text(encoding="utf-8"))
    return set(known["calls"]) if known["release"] == tag else set()


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True, encoding="utf-8",
                          timeout=60, check=True).stdout


def last_release() -> str | None:
    """The newest release tag this checkout comes after, or None: no git here, or no tags."""
    try:
        tags = git("tag", "--list", "v[0-9]*", "--merged", "HEAD").split()
    except (OSError, subprocess.SubprocessError):
        return None
    numbered = [tag for tag in tags if re.fullmatch(r"v\d+(\.\d+)*", tag)]
    return max(numbered, key=lambda tag: [int(part) for part in tag[1:].split(".")], default=None)


def released(tag: str) -> types.ModuleType:
    """compose_guard as that release has it, with the helpers it imports from
    that release too: this copy's would judge for it."""
    module = types.ModuleType(f"compose_guard_{tag}")
    module.__file__ = GUARD
    this_copy = {name: sys.modules[name] for name in cases.HELPERS if name in sys.modules}
    try:
        for name in cases.HELPERS:  # in this order: compose_rule imports compose_wrappers
            path = f"{tag}:guards/{name}.py"
            try:
                code = git("show", path)
            except subprocess.CalledProcessError:
                continue  # a release from before that helper was split off
            helper = sys.modules[name] = types.ModuleType(f"{name}_{tag}")
            exec(compile(code, path, "exec"), vars(helper))  # noqa: S102 -- our own tag
        exec(compile(git("show", f"{tag}:{GUARD}"), f"{tag}:{GUARD}", "exec"), vars(module))  # noqa: S102 -- our own tag
    finally:
        for name in cases.HELPERS:
            sys.modules.pop(name, None)
        sys.modules.update(this_copy)
    return module


class TooSlow(Exception):
    """verdict() took longer than a call has."""


def judged(module: types.ModuleType, call: str) -> str | None:
    """verdict(), stopped where the hook's own time is up: the harness then lets
    the call through, so for this copy that is an allowed call."""
    def stop(*_):
        raise TooSlow

    before = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, cases.ANSWERED_IN)
    try:
        return module.verdict(call)
    except (TooSlow, RecursionError):
        return None
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


def let_by(calls: list[str], before: types.ModuleType, now: types.ModuleType) -> list[str]:
    """The calls `before` refused and `now` allows, shortest first."""
    return sorted((call for call in calls if judged(now, call) is None and judged(before, call) is not None),
                  key=lambda call: (len(call), call))


class NoReleaseIsWeaker(unittest.TestCase):
    def setUp(self):
        self.tag = last_release()
        if self.tag is None:
            if os.environ.get("CI"):
                self.fail("no release tag in this checkout, so nothing can be compared: fetch the tags")
            self.skipTest("no git, or no release tag, to compare with")

    def test_what_the_last_release_refused_is_refused(self):
        known = harmless(self.tag)
        found = [call for call in let_by(every_call(), released(self.tag), compose_guard) if call not in known]
        self.assertEqual(found[:20], [], f"{len(found)} calls that {self.tag} refused are allowed now, and no shell was "
                                         "asked about them: run python3 tests/ask_shells.py. The shortest are shown")

    def test_a_release_that_let_some_by_is_found(self):
        """0.4.2 allowed six forms that 0.4.1 refused, and no test said so."""
        forms = [form.replace("PHRASE", UP) for form in cases.LET_BY_IN_042]
        self.assertEqual(sorted(let_by(forms, released("v0.7.2"), released("v0.7.3"))), sorted(forms))


class AReleaseOfMoreFiles(unittest.TestCase):
    """⚠️ compose_guard imports its helpers from beside it: a release is judged
    with the ones it was tagged with, never this copy's."""

    TWO_FILES = {f"v9:{GUARD}": "from compose_wrappers import WHOSE\n",
                 "v9:guards/compose_wrappers.py": "WHOSE = \"the release's\"\n"}
    # The rule imports the wrapper reader too, so that must be the release's by then.
    THREE_FILES = {**TWO_FILES, f"v9:{GUARD}": "from compose_rule import WHOSE, READER\n",
                   "v9:guards/compose_rule.py": "from compose_wrappers import WHOSE as READER\n"
                                                "WHOSE = \"the release's rule\"\n"}

    def released_from(self, files: dict[str, str], loaded: bool = True) -> types.ModuleType:
        """released("v9") from `files`, with this copy's helpers loaded before,
        or none; either way it is as it was after."""
        def show(*args: str) -> str:
            if args[:1] == ("show",) and args[1] in files:
                return files[args[1]]
            raise subprocess.CalledProcessError(128, ["git", *args])

        this_copy = types.SimpleNamespace(WHOSE="this copy's")
        with mock.patch.object(sys.modules[__name__], "git", show), \
                mock.patch.dict(sys.modules, dict.fromkeys(cases.HELPERS, this_copy)):
            if not loaded:
                for helper in cases.HELPERS:
                    del sys.modules[helper]
            module = released("v9")
            for helper in cases.HELPERS:
                self.assertIs(sys.modules.get(helper), this_copy if loaded else None,
                              f"released() left another {helper} in its place")
        return module

    def test_a_release_is_read_with_its_own_wrappers(self):
        self.assertEqual(self.released_from(self.TWO_FILES).WHOSE, "the release's")

    def test_a_release_is_read_with_its_own_rule(self):
        module = self.released_from(self.THREE_FILES)
        self.assertEqual((module.WHOSE, module.READER), ("the release's rule", "the release's"))

    def test_a_release_leaves_none_where_none_was_loaded(self):
        for files in (self.TWO_FILES, self.THREE_FILES):
            with self.subTest(files=len(files)):
                self.assertIn("the release's", self.released_from(files, loaded=False).WHOSE)

    def test_a_release_of_one_file_is_read_as_before(self):
        module = self.released_from({f"v9:{GUARD}": "WHOSE = 'its own'\n"})
        self.assertEqual(module.WHOSE, "its own")


class TheCorpus(unittest.TestCase):
    STRINGS = [f"echo {word} && {UP}" for word in "abcdefghijklmnopqrstuvwxyz"]

    def test_it_is_the_same_in_every_run(self):
        """The numbers are Python's and the hash is fixed: these hold on any machine."""
        self.assertEqual(made(self.STRINGS), made(self.STRINGS))
        self.assertEqual(number("a"), 0xCA978112CA1BBDCA)
        self.assertNotEqual(made(self.STRINGS), made(self.STRINGS, SEED + 1))

    def test_a_new_string_changes_few_calls(self):
        """So what is recorded as harmless holds when a test is added."""
        before, after = made(self.STRINGS), made([*self.STRINGS, "ls"])
        self.assertLess(len(set(before) - set(after)), len(before) / 10)
        self.assertGreaterEqual(len(after), len(before) + EACH)

    def test_no_answer_in_time_is_an_allowed_call(self):
        def slow(_call):
            raise TooSlow

        before = types.SimpleNamespace(verdict=lambda _call: "denied")
        self.assertEqual(let_by(["b", "a"], before, types.SimpleNamespace(verdict=slow)), ["a", "b"])
        self.assertEqual(let_by(["a"], before, before), [])

    def test_only_the_release_it_was_recorded_for_counts(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(sys.modules[__name__], "HARMLESS", Path(folder) / "known.json"):
            HARMLESS.write_text('{"release": "v1", "calls": ["a"]}', encoding="utf-8")
            self.assertEqual((harmless("v1"), harmless("v2")), ({"a"}, set()))


class TheJail(unittest.TestCase):
    """ask_shells.py, but for its shells: what it takes for harmless, the corpus test never names again."""

    def test_a_run_is_judged_by_the_program_that_ran(self):
        """⚠️ `docker-compose up` has no word `compose`: judged as docker's, it looked harmless."""
        import ask_shells
        up = {"a": [["docker", "compose", "up"]], "b": [["docker-compose", "up", "-d"]], "c": [["docker", "ps"], ["docker", "run", "x"]]}
        harmless_ones = {"d": [["docker-compose", "ps"]], "e": [["docker", "ps"]], "f": [["docker"]]}
        with mock.patch.object(ask_shells, "ask", lambda calls, shell: {**up, **harmless_ones}):
            self.assertEqual(set(ask_shells.live([])), set(up))

    def test_it_has_each_program_the_guard_looks_behind(self):
        """One it lacks runs no docker there, so a live call behind it would look harmless."""
        import ask_shells
        run_by_the_shell = {"command", "exec", "coproc"}
        programs = {*compose_wrappers.WRAPPERS, *compose_wrappers.STARTS_SHELL, "watch", "find", "docker", "docker-compose"}
        self.assertEqual(programs - run_by_the_shell - ask_shells.PROGRAMS, set())


if __name__ == "__main__":
    unittest.main()
