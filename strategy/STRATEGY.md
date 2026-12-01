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
- Later, other Claude Code users, who install a guard by hand from the
  README. None yet: the repo is a private draft.

_Source: `README.md`, "Install by hand" and "What it stops"; the Why of the 0.1.1 issue._

## Now

1. Move the shell reader and the push guard here, each with its tests and a
   `.claude/guards.json` list of protected branches, released as 0.3.0 (open).
2. compose_guard's `protected_containers` reads a flow-style
   `web: {container_name: x}`; today only a block-style line counts, and the
   README does not list the gap (no issue).

_Source: the open issue for the shell reader and push guard; the 0.1.1 issue, which left the flow-style gap for later; `guards/compose_guard.py`, `CONTAINER_NAME`. Done: compose_guard moved here (v0.1.0), the later-line fix (v0.1.1), the rule gaps (v0.2.0)._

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
- Plugin files, for now.

_Source: `CLAUDE.md`; `README.md`, "Configure"; `.github/workflows/test.yml`; the Not doing of the issue that moved compose_guard here._

## Measure

No measure or target is written down. What can be counted today:

- Guards in the pack: 1 (compose_guard 0.2.0).
- Releases: 3 tags (`v0.1.0`, `v0.1.1`, `v0.2.0`), all from 2026-11-30.
- Tests: 49, all passing: `python3 -m unittest discover -s tests`.

_Source: `README.md`, the guard table; `git tag`; the test run of 2026-12-01._

## Open questions

1. What number says the pack works? Nothing names a measure, before or after
   the repo goes public (installs, stars, refusals that saved a live stack).
2. When does the repo go public, and who reviews it first? The README says
   "private draft"; no date or review step is written down.
3. Who holds the copyright? `LICENSE` names "the buildforge-guards authors",
   which may change before the repo goes public.
4. Which guards come after the push guard? No list is written down.

_Source: none. For the maintainers: the gaps the parts above found._
