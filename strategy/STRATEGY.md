# buildforge-guards strategy

Six short parts, so that each new piece of work can name the part it serves.
Each part names its source; what the repo does not write down is an open
question, never a claim. No name of ours goes here: this repo goes public.

## Goal

One home for Claude Code guards: hooks that stop an agent from hurting live
systems or wasting tokens. Each guard is one stdlib Python file with its own
tests and a `__version__`; a release is a tag. There are no two copies: the
maintainers' own repos take a tagged guard from here. Once reviewed, the repo
goes public as a free pack.

_Source: `README.md`, the opening and the guard table; `CLAUDE.md`; the Why of the issue that moved compose_guard here._

## Users

- The maintainers' own repos and agent sessions, which pin a guard file at a
  tag and take each release by version.
- The agent itself: a denial tells it why, and the scoped command that works.
- Later, other Claude Code users, who install the plugin, or a guard by
  hand from its page in `docs/`. None yet: the repo is a private draft.

_Source: `README.md`, "Install"; each guard's page in `docs/`; the Why of the 0.1.1 issue._

## Now

The review before the repo goes public is done: no secret in a file or a
commit, no name of ours in a file (`tests/test_public.py` checks the
shapes), MIT in `LICENSE`, the README and the plugin alike, the install run
in a clean HOME, and each page read as a stranger. Left to the maintainers:
the names the commit authors and the issue tracker still hold, and the
switch to public.

_Source: the review's pull request; the closed issues and the tags. Done: compose_guard moved here (v0.1.0), the later-line fix (v0.1.1), the rule gaps (v0.2.0), the shell reader and the push guard (v0.3.0), compose_guard reading a flow-style and a JSON `container_name` (v0.3.1), context_guard and claude_tmp (v0.4.0), memory_nudge (v0.5.0), the plugin and a page per guard (v0.6.0)._

## Not doing

- A package, a server or pytest: the guards and their tests use the standard
  library only, so a stranger runs them with nothing installed.
- A guard that blocks on its own trouble: bad input or an exception allows
  the command.
- A config that removes a refusal: `.claude/guards.json` can only add them,
  and a config the guard cannot use is ignored.
- A self-hosted runner: CI runs on GitHub's `ubuntu-latest` only, and a test
  pins it.
- A release from a pull request: tags are made after the merge.
- context_guard in the plugin: in a session that writes its own code it
  refuses every Write and Edit, and a plugin's hooks cannot be turned off one
  at a time. It stays a by-hand install.

_Source: `CLAUDE.md`; each guard's page, "Configure"; `.github/workflows/test.yml`; the Not doing of the issue that moved compose_guard here; `docs/context_guard.md`, "Install with the plugin"._

## Measure

No measure or target is written down. What can be counted today:

- Guards in the pack: 4 (compose_guard 0.3.1, push_guard 0.3.1,
  context_guard 0.4.0, memory_nudge 0.5.0), and two helpers that are no hook
  (shellparse 0.4.0, claude_tmp 0.4.0). In the plugin: 3, all but
  context_guard.
- Releases: 8 tags (`v0.1.0`, `v0.1.1`, `v0.2.0` from 2026-11-30; `v0.3.0`
  to `v0.5.0` from 2026-12-01; `v0.6.0` from 2026-12-02).
- Tests: 376, all passing: `python3 -m unittest discover -s tests`.

_Source: `README.md`, the guard table; `hooks/hooks.json`; each guard's `__version__`; `git tag`; the test run of 2026-12-02._

## Open questions

1. What number says the pack works? Nothing names a measure, before or after
   the repo goes public (installs, stars, refusals that saved a live stack).
2. When does the repo go public? The review is done (2026-12-02), but the
   README still says "private draft", and no date is written down. Nor is
   what comes first for the commit authors and the issue tracker's text.
3. Who holds the copyright? `LICENSE` names "the buildforge-guards authors",
   which may change before the repo goes public.
4. Which guards come after the push guard? No list is written down.

_Source: none. For the maintainers: the gaps the parts above found._
