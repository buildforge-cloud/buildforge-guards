# buildforge-guards

Claude Code guards: one stdlib Python hook per file in `guards/`, each with its
own tests. Each guard's page, `docs/<guard>.md`, says what it stops and how to
install, configure and turn it off; the README keeps the table, the install
lines and a link per page.

- **Tests**: `python3 -m unittest discover -s tests`. Standard library only, for
  the guards and the tests alike: no pytest, no packages, so a stranger can run
  them with nothing installed.
- **Test helpers**: `tests/support.py` holds `run_guard` and `answer_of` for
  every guard's tests. Each test module puts its own folder on `sys.path`, so
  a test run by its dotted name imports it too.
- **CI**: `.github/workflows/test.yml` has one job with the id `test`, because
  the merge check reads that check name. It runs on GitHub's `ubuntu-latest`
  only, never on a self-hosted runner: the repo is meant to go public, and a
  test pins this. Another pins the checkout's `fetch-depth: 0`: the corpus test
  reads the last release from its tag.
- **Versions**: each guard has a `__version__`. A release is a tag (`v0.1.0`)
  made after the merge, never from a PR. A file a project pins has its
  `__version__` and `__needs__` each on a line of its own, nothing after the
  closing quote, or shared_checks.py reads neither. compose_guard's `__needs__`
  names compose_wrappers at the oldest release that serves it; `ThePin` in
  `tests/test_compose_guard.py` reads both lines as the pin does.
- **Plugin**: `.claude-plugin/plugin.json` and `marketplace.json` carry one
  version, the next tag's, bumped in the PR before the tag: the plugin cache
  keys on it, so an unbumped release never reaches an installed plugin.
  `hooks/hooks.json` and `examples/settings.json` wire the same guards, at
  each page's events and matchers; a new guard goes in `PLUGIN` or
  `BY_HAND_ONLY` in `tests/test_plugin.py`. context_guard stays out of the
  plugin.
- **The shell reader**: `guards/shellparse.py` is not a hook. A guard that
  reads Bash calls imports it from its own folder, as push_guard,
  context_guard and memory_nudge do (memory_nudge to read the files a Bash
  call writes), so each one's install steps name both files. Copied without it, such a guard
  allows every call and says why on stderr. compose_guard imports
  only `guards/compose_wrappers.py`, its reader of the commands that run
  another (`unwrap()`, `shell_string()` and their tables), never shellparse: a
  project pins the two at one release, so a shell form it needs is written
  into one of them, with its own tests, even where shellparse reads it too.
  Without a compose_wrappers.py it can import, it allows every call and warns
  on each in a `systemMessage`: Claude Code shows no stderr of a hook that
  exits 0. The corpus test's `released()` loads a release's compose_wrappers.py
  from the same tag, or this copy's would judge for it.
  compose_guard's `scan()` reads quotes, comments, `$((...))` and heredocs in one walk,
  and a token that was quoted holds a MARK until `simple_commands()` takes it
  off: compare a token with an operator before that, never after, or a quoted
  `'<>'` is the redirect. When the walk ends with something open, `verdict()`
  also judges each line alone, so a form the walk misreads is refused, not
  dropped. That net hides a broken walk, so a new form goes in `MISREAD`: its
  test asks it with a quote over two lines on the live line, and again with
  the walk blinded, and fails if a line alone would have found the command.
  The walk knows what the next word may be (`state`: a command's first word,
  an assignment, an argument, the `in` of a `case`), and only there do `case`,
  `esac` and a subscript open. Never judge that by the text just before the
  word, nor read the word after `case` with a pattern: it may be a `$(...)`.
  bash and sh read some calls in two ways, so `verdict()` asks each of
  `other_readings()` and refuses when any finds the command: a form that only
  one of them runs goes in the reading that has it, not in the usual one. Each
  `${...}` is judged as the words it holds, and as one word or none
  (`as_one_word()`): a `-f` in a `${F:+-f $F}` may not be there.
  `in_braces()` writes each brace expansion out, and the text is judged
  both so and as written (dash has no braces): check a change to it against
  real bash with `ask()` of `tests/ask_shells.py`, which returns the words
  each run got. The jail unsets every variable, so ask a call that is live
  only with one set (`$SUDO -E ...`) with `SUDO=sudo; ` before it.
  `tests/test_compose_guard_corpus.py` asks the last release tag and this copy
  the same calls, and fails on one that only the release refuses. Then run
  `python3 tests/ask_shells.py` (Linux, by hand, never in CI): it asks real
  bash and dash in a jail, prints the live calls, which are bugs to fix, and
  writes the rest to `tests/compose_guard_harmless.json`. Never add one there
  by hand. The corpus holds only shapes the tests have, so a new kind of shape
  needs a test first.
  Its docstring and page say to move a pinned copy with `shared_checks.py
  update compose_guard <release>` and `update compose_wrappers <release>` (the
  first time with `--from`, `--path` and `--into`), never by a copy. shellparse also holds git's own options
  (`GIT_TAKES`, `git_verb()`): one table for every guard that reads git, never
  a copy in a guard. `guards/claude_tmp.py` is no hook either: it gives Claude
  Code's scratchpad roots to a hook of your own that calls
  `context_guard.refusal(..., scratchpads=...)`. context_guard itself imports
  only `shellparse.py`.
- **Fail open**: a guard's own trouble (bad input, an exception) allows the
  command and never blocks it. A config (`.claude/guards.json`, one section
  per guard) can only add refusals: a raised limit counts as a value the
  guard cannot use, and a folder exemption comes only from code that calls
  the guard (`refusal()` arguments), never from the config. memory_nudge's
  section sets only its marker's words; a marker that is no string, or has
  no letter or digit, keeps `Deterministic:`, so no config makes the line
  optional. A config the guard cannot use is ignored, so the default rule
  still holds.
- **Page snippets are tested**: each guard's tests run its page's install
  snippet and config example exactly as written; `tests/test_plugin.py` runs
  each command in `hooks/hooks.json` and `examples/settings.json` as written,
  in a temp HOME with no `claude` on the PATH. If you change a snippet,
  change its test in the same PR. compose_guard's "It allows" and "These are
  allowed today" lists are tested too: each `docker` or `docker-compose`
  command they name must be allowed, so a rule change fails until the page
  says so. push_guard's two lists are
  tested the same way, for each `git` or `gh` command they name, and
  context_guard's for each command they name, and memory_nudge's for each
  command, sent as a session's first write. Each guard's "allowed today"
  list names every gap in `GAPS` in its test file (`test_push_guard.py`,
  `test_context_guard.py`, `test_memory_nudge.py`), and each gap's call is
  sent through the hook.
- **Strategy**: `strategy/STRATEGY.md`, six parts (Goal, Users, Now, Not
  doing, Measure, Open questions), at most 80 lines, each part with a
  `_Source:_` line. Read its Goal and Not doing before new work.
- **Log**: `docs/ENGINEERING_LOG.md`, dated, newest entry at the bottom.
- **No names of ours** in any file: no project, container, host, person or
  ticket number. The repo is public. `tests/test_public.py` scans every file
  git tracks for the shape of one (an e-mail or IP address, a home folder,
  another repo of the owner, a role of our way of working, another repo's
  ticket), and each page for an issue link, a link that does not open, or a
  link off this repo, the README's too. It holds shapes, never names, and
  skips itself. Where a shape finds no name of ours, narrow the rule with a
  pair test, not the file.
  This repo's own issue numbers are allowed.
