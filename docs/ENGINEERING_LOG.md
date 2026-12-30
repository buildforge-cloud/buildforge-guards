# Engineering log

Dated history of decisions that are not obvious from the code: why something
is the way it is, and what was turned down. Newest entry at the bottom. Do not
rewrite a past entry; add a new one that says what changed.

## 2026-12-01 -- the first strategy file

`strategy/STRATEGY.md` now holds the repo's goal, users, next steps, what it
does not do, what can be measured, and the open questions, each with its
source. It is written from the README, CLAUDE.md, the tags and the closed
issues, and claims nothing they do not say.

Its sources name files, tags and issues by what they did, not by number,
because no ticket number goes in a file here: the repo goes public. Four
questions stay open: what number says the pack works, when it goes public,
who holds the copyright, and which guards follow the push guard.

This log starts with this entry, so the earlier releases (`v0.1.0` to
`v0.2.0`, all on 2026-11-30) are not in it; their commits say what each did.

## 2026-12-01 -- the shell reader and the push guard move into the pack

`guards/shellparse.py` and `guards/push_guard.py`, both 0.3.0, each with its
tests. The decisions the code does not say:

- The protected branches are `main` and `master` by default. `staging`,
  which the guard's first home also protected, is now a config entry. The
  `.claude/guards.json` list only adds, as every config here does, so an
  empty or broken list keeps `main` and `master`.
- shellparse holds `unwrapped()` and `after_keywords()` as well as `plain`,
  `split` and `runs`: push_guard reads every command through them, and they
  read the shell, not a push.
- `refusal()` returns `(rule, why)`, with a plain rule name (`default`,
  `unnamed`, `current`, `wildcard`, `merge`, `api`, `graphql`), so a wrapper
  that logs refusals can name each one without matching its text.
- Left out: the own-issue branch rule for one kind of agent, the lookup of
  who is asking, and the refusal log. A wrapper adds those on top. This guard
  refuses for every session that loads it.
- shellparse was checked once against the reader it was copied from, on the
  3,580 strings of that reader's tests: none read differently. The check is
  not kept, because it needs the old code.
- The self-review then found bypasses that the copy had brought along, and
  they are fixed here, so the pack's reader is no longer an exact copy. It
  now joins a line ended by `\`, ends a heredoc where bash ends it when its
  end word is quoted (`<<\EOF` ends at `EOF`, but `<<'E\OF'` at `E\OF`: in
  single quotes a backslash stays, in double quotes it goes only before `$`,
  a backtick, `"` and `\`), reads a heredoc fed to a wrapped shell (`sudo bash <<EOF`) or
  to zsh, dash or ksh, and sees through `nohup`, `setsid` and `stdbuf`. On
  the old reader's 3,580 strings it still reads the same. The push guard now
  also refuses a bare `:` refspec (git pushes every matching branch, the
  default one too), a ref the shell fills in (`$BRANCH`), `gh api` by full
  URL, `merge-upstream`, and the graphql `enqueuePullRequest` and
  `deleteRef`. It allows `git push --tags`, which git uses to push the tags
  alone.

## 2026-12-01 -- compose_guard reads a flow-style and a JSON container_name (#11)

compose_guard 0.3.1. Up to 0.3.0, `protected_containers` matched only a line
that starts with `container_name:`, so `web: {image: y, container_name: x}`,
a whole file on one line, and a JSON compose file all set a protected name
unseen, and `-p` with `-f` on such a file recreated the live container.

The decisions the code does not say:

- No YAML parser: the guards stay standard library only. Each line is read
  left to right as pieces: a `container_name` key with its name, a quoted
  string, a comment, or one other character. The key counts only at the
  line's start or just after a `{` or `,`, which is where a key can begin.
  Reading quoted strings whole first is what keeps `command: "a,
  container_name: x"` from counting.
- A name now ends at `,` and `}` too, which no container name can hold, so
  `{container_name: x, image: y}` and a flow mapping that closes on the
  name's line name `x`, not `x,` or `x}`.
- The self-review found that a compose file saved as UTF-16 (with its byte
  order mark, which compose's YAML reader takes) was read as UTF-8 and named
  nothing. The first two bytes now pick the encoding. UTF-32 is left out:
  compose's reader does not take it either.
- Still not seen, and now written in the README: a name set by a variable,
  on the line after its key, or in a file the compose file includes or
  extends. Each needs compose's own reading of the file, which is a bigger
  step than one more pattern.

## 2026-12-01 -- the context guard moves into the pack (#13)

`guards/context_guard.py` and `guards/claude_tmp.py`, both 0.4.0, each with
its tests. The context guard keeps big dumps out of a session's context: a
whole PR diff, a patch, a long file or source read, an image, a long program
typed into a call, file text written in the chat, and the two output flags
that fail or flood. The decisions the code does not say:

- Only the generic rules moved. The rules that name the first home's own
  tools, the code-file rule, the turn counts and the Stop and PostToolUse
  hooks stay there. So a short script written in an exempt scratchpad passes
  here, where the first home refuses it as code.
- `refusal()` returns `(rule, why)` with a plain rule name and no rule id in
  the text, as push_guard does, so a wrapper can log or prefix each refusal
  by its name. `BF_GUARDS_RULELOG` is the pack's own hook point: one JSON row
  per refusal, written after the answer, never changing it.
- The config can only tighten this guard, as every config here does: a
  lower limit applies, a raise is ignored as a value the guard cannot use
  is, and the config exempts no folder. The issue first asked for limits
  that go both ways and for exemptions in the config; the review turned
  that down, since one file write, the agent's own too, would then loosen
  the guard. Exempt folders come from code instead: a hook that calls
  `refusal()` passes `scratchpads` and `memories`, and `claude_tmp.py` gives
  Claude Code's own scratchpad roots for that. The hook run on its own
  exempts none, so it needs only `shellparse.py` beside it.
- With no folder exempt, every Write and Edit is refused, as before: the
  guard is for a session that hands file work to a subagent.
- git's own options (`-C`, `--namespace` and the rest) are one table, in
  `shellparse.py` 0.4.0 with `git_verb()`, for push_guard (0.3.1) and this
  guard alike. The first copy here missed `--namespace`, `--config-env` and
  `--attr-source`, so `git --namespace x show ... --output=y` passed.
  push_guard keeps a `git_verb()` that calls the reader's, for a wrapper
  that reads git's verb through it.
- A subagent's call passes every rule but the two output flags: a refusal
  hands the work to a subagent, so refusing the subagent too would leave no
  way through. In the first home that held only because the guard ran for
  one session; here it is the rule.
- `claude_tmp.py` holds only what the write rule needs (`own_root`,
  `own_roots`). The readers of other sessions' folders, and a home cache
  folder one machine uses, stay in the first home.
- On the 396 Bash rows moved with the rules, the first home's hooks and
  this guard give the same rule for all but one: `nohup python3 -c "..."`,
  which the pack's shell reader sees through. The check needs the old code,
  so it is not kept.
- The self-review then found reads and programs the moved rules let
  through, the first home's too, and this guard now refuses them: a script
  flag at the end of a group (`perl -ne`, `bash -ec`), a jq filter whose
  last step keeps whole objects (`select(...)`, `del(...)`), `--lines K`
  and `--context K`, and a reader behind a wrapper or a shell word
  (`timeout 5 cat`). So the pack refuses more than the rules it was moved
  from, on 25 of the 38 rows the review added. One row goes the other way:
  `node --eval="..."` at exactly the limit passes, which the old code
  counted 5 characters too long.
- It counts the lines of a regular file only, in 64 KB pieces. Before, a
  named pipe hung the hook on its open, `/dev/zero` never ended, and one
  very long line was held in memory whole, on a host other work shares.
- push_guard's README now names each gap the review of its move found, and a
  test sends each one through the hook, not through `refusal()`: a
  quote-split `gi''t push` reads as a push to `refusal()`, but the hook's
  first look at the call skips it. The two copies of the test helpers are
  one file, `tests/support.py`.

## 2026-12-01 -- the README names two more context_guard gaps (#15)

- The second review of the move named two calls the guard lets through that
  the README did not: `node -p '...'` and `node --print '...'` (the guard
  counts only node's `-e` and `--eval`, so a program that node prints is not
  counted, however long), and `gh api repos/OWNER/REPO/compare/a...b --jq
  .files` (a filter that names a field passes, but each file in `.files`
  holds its patch, as for a commit).
- Both are in the README's "allowed today" list, and in `GAPS` in
  `tests/test_context_guard.py`, which sends each through the hook. The
  guard is unchanged.
- The fragment of #13 for CLAUDE.md is folded in: the test helpers, git's
  options in `shellparse.py`, `claude_tmp.py`, what the config cannot do,
  and the two `GAPS` tables.

## 2026-12-01 -- memory_nudge moves here, its marker configurable (#17)

- `guards/memory_nudge.py` 0.5.0: the first write of each memory file in a
  session (`~/.claude/projects/<one folder>/memory/<name>.md`, not
  `MEMORY.md`) is denied once, to ask whether a gate in code could do the
  memory's job instead. The second write passes, and so does one whose new
  text holds a line that starts with the marker: a Write's content, the Bash
  command, or for an Edit the file as the edit leaves it.
- The marker, `Deterministic:` by default, is the `marker` key of the
  `memory_nudge` section of `.claude/guards.json`. One that is not a string,
  or holds no letter or digit (`""`, `"-"`, which would match most lines),
  keeps the default. It is matched as text, not as a pattern.
- `BF_GUARDS_RULELOG` gets one row per denial, `{ts, guard, rule, tool}`, as
  for context_guard, after the answer is written and flushed. The old hook's
  own refusal log and rule ids stay where it came from.
- A Bash call is read through `shellparse.py`, as CLAUDE.md asks of every
  guard that reads one (issue comment, question 1). The old hook's regex
  denied a read as a write (`grep tee <memory>`, a `>` inside a quoted
  string, a heredoc body that names a write) and missed a quoted path with a
  space and `>|`; the shell reader reads each as bash does. Install is now
  two files; copied without the reader, it allows every call and says why.
- Fixes on the move, each with a test seen red first: an Edit reads the file
  on disk only when it is a memory, only a regular file (a named pipe hung
  it), as the edit leaves it (dropping the marker line passed), and with
  bytes that are not UTF-8 replaced; `..` in a path is folded; a state file
  that is not a JSON object starts over (it failed open for good); a state
  write that fails leaves no part file.
- The tests were seen red against a no-op and a deny-everything stub; the
  ones that passed first, and every line, were checked by 57 hand mutations,
  each killed by a test named from the output.
- README: a table row, and a section with what it stops, install (both
  files, project or user level, each run as written), config, the log and
  how to turn it off. Its "It allows" and "allowed today" lists go through
  the hook, and `GAPS` in `tests/test_memory_nudge.py` names each gap.

## 2026-12-02 -- the plugin, and a page per guard (#19)

- The repo is its own Claude Code marketplace: `.claude-plugin/plugin.json`
  (name, version 0.6.0, description, author as LICENSE names it, licence,
  repository) and `.claude-plugin/marketplace.json` (one entry, this plugin,
  source `./`, the same version). `/plugin marketplace add` and `/plugin
  install buildforge-guards@buildforge-guards` are the install lines.
- `hooks/hooks.json` wires compose_guard, push_guard and memory_nudge as
  `PreToolUse` hooks at the events and matchers of each page's copy-in
  snippet, each `python3 "${CLAUDE_PLUGIN_ROOT}/guards/<name>.py" || true`
  with a 10 s timeout. The quotes keep a plugin root with a space working;
  `|| true` keeps a missing file from blocking every call (python3 exits 2).
  `examples/settings.json` is the same three for a copy-in.
- context_guard is not in the plugin (issue comment, question 1): in a
  session that writes its own code it refuses every Write and Edit, and a
  plugin's hooks cannot be turned off one at a time. Its page says to install
  it by hand.
- `tests/test_plugin.py`, stdlib only: the JSON files parse and agree, every
  command names a guard file that exists, the plugin and the example wire the
  same guards as each page. Each hooks.json command runs through bash with
  `CLAUDE_PLUGIN_ROOT` at a copy of the repo under a path with a space, a temp
  HOME and project, and a PATH that holds `python3` alone (no `claude`): a
  refused call is refused, a fine one passes, a broken stdin passes with the
  stderr each guard promises (none for the Bash guards, one line for the
  nudge), and a guard missing from the plugin blocks nothing. Seen red with
  no plugin files, then with a hooks.json naming a missing guard; 20 hand
  mutations, each killed by a test named from the output. The README, the
  pages and the JSON files are checked for a ticket number of ours.
- `docs/<guard>.md` for each of the four: what it stops, install with the
  plugin and by hand, configure, fails open, turn off, "as is". The text
  moved out of the README, which keeps the table (each name links its page),
  the install lines and the tests. Each guard's README tests now read its
  page; their assertions are unchanged.
- `claude plugin validate` (read-only: it installs nothing) accepts the
  plugin and the marketplace; its only warnings left are the repo-root
  CLAUDE.md, which a plugin does not load, and no icon.
- `strategy/STRATEGY.md`: plugin files leave Not doing, the plugin is Now,
  context_guard in the plugin is Not doing, Measure counts updated.
- `changes.d/17.md` folded into CLAUDE.md.

## 2026-12-02 -- the review before the repo goes public (#21)

- Secrets: gitleaks 8.30.1 over every commit on every ref (45; the 32 that
  add lines) and over the files: no leaks. The repo has no secret scan of its
  own.
- Names: a scan of every file, and of the history's added lines, commit
  messages and author lines, for e-mail addresses, IP addresses, home
  folders, other repos, the maintainers' roles and ticket numbers. Files:
  none. History: a personal e-mail address and a full name as the author of
  every commit; a few commit messages, and a fragment since folded, that name
  the maintainers' roles or another repo of theirs. The issues and pull
  requests, which go public with the repo, name ours too. Listed for the
  maintainers, not rewritten.
- `tests/test_public.py`: every file git tracks holds no shape of a name of
  ours, and each page holds no issue link, no link off this repo and no link
  that does not open (inline, with a title, or by reference; anchors as
  GitHub makes them). It lists shapes, never names, so it publishes none. A
  file is read as UTF-8, or UTF-16 or UTF-32 with its byte order mark; any
  other file but an image or a PDF is a finding, never a pass. With no git
  (an archive), it walks the folder. Each rule is a pair: the shape it
  finds, and the nearest text it leaves alone (`echo x#1` in a context_guard
  test made the ticket rule ask for two characters before the `#`). Seen red
  against stubs; 31 hand mutations, each killed by a test named from the
  output.
- Licence: MIT in `LICENSE`, the README and `plugin.json`; the holder "The
  buildforge-guards authors" in `LICENSE`, `plugin.json` and
  `marketplace.json`, as a test already pins.
- Install, in a clean HOME (`env -i`, a temp HOME, no Claude Code config):
  `claude plugin marketplace add` from GitHub fails while the repo is
  private, since HTTPS needs a credential the clean HOME does not hold. From
  a copy of the same commit, add, install, list, disable and uninstall work,
  and the installed hooks deny `docker compose up`, `git push origin main`
  and a session's first memory write. `--scope project` turns the plugin on
  in that project's `.claude/settings.json` only.
- Pages: compose_guard's one-project line is now that command, tested;
  memory_nudge's "Turn it off" says the denial's way (remove the hook entry)
  is the by-hand one.
- `strategy/STRATEGY.md`: Now and open question 2 say the review is done and
  what is left; Measure counts 8 tags and 387 tests. `changes.d/19.md`
  folded into CLAUDE.md.

## 2026-12-04 -- the README drops the private-draft line and links the kit (#23)

The repo has been public since 2 Dec, but the README still opened with
"Private draft. Not released yet". That line is gone. In its place, one line
says the pack is one part of the Buildforge Kit and links its page.

- `README.md`: only that line changed. Each other claim was checked against
  the tags, the guards' versions, the plugin's JSON and `LICENSE`, and all
  still hold.
- `tests/test_public.py`: the page rule refused any link off this repo, so
  it is narrowed by one exception. `KIT` is allowed in the README only, and
  only as that exact URL. A pair test shows the same link on another page,
  the host's root, another path on the host, a path under the kit's and
  `kits` are each still refused. `TheReadme` pins two things: no
  private-draft line, and exactly one line that links the kit, holding
  `[Buildforge Kit](KIT)` as written, so no word can creep into the name.
  Three tests went red before the change. The pair test passed on its first
  run, so the exception was widened by hand, first to every page, then to
  the whole host, and the pair test caught both, read from the output. The
  `[Buildforge Kit](KIT)` pin went red against two README mutants: a word
  inside the link text, and the name outside the link.
- A first version pinned the kit's name with a test that held a person's
  name: a leak in a public repo, since the scan cannot know names. It was
  dropped before the merge; the exact-link pin does its job without naming
  anyone.
- `changes.d/21.md` is folded into CLAUDE.md's "No names of ours" bullet,
  which also says the repo is now public and names the one allowed link.

## 2026-12-08 -- compose_guard 0.4.0: the side doors behind other programs and shell forms (#25)

compose_guard 0.3.1 read `sudo`, `env`, `bash -c` and `eval`, but not ten
other ways to run `docker compose up`. Each one recreated the live stack
unseen. Each is now refused, with a harmless lookalike of each still allowed:

- `env -S '...'` and `--split-string`: env splits the string into the words
  it runs, its own options first. The guard does the same.
- `su -c '...'`, `--command`, `--session-command`, before or after the user.
- `doas` and `coproc`, as wrappers. doas's `-a`, `-C` and `-u` take a value,
  and so do env's `-a` and `--argv0`, which were missed before.
- `watch`: without `-x` it joins its words and runs them with `sh -c`, so
  the guard reads them as a string. With `-x` they run as they are.
- find's `-exec`, `-execdir`, `-ok` and `-okdir`, to `{} +` or the command's
  end. ⚠️ shlex reads find's `\;` as the shell's `;`, so a second `-exec`
  arrives as a command of its own. No program is named `-exec`, so such a
  command is read as find's.
- A heredoc on a line that runs a shell (`bash <<EOF`, `sudo bash <<EOF`,
  `cat <<EOF | bash`): its body is read as a command line of its own, as
  shellparse reads it. ⚠️ Not in place: my first version left the body
  inline, so an apostrophe in it (`echo don't`) left the whole call unread,
  and so allowed. That turned `docker compose up -d; bash <<EOF`, which
  0.3.1 denied, into an allowed call; a test now holds it, seen red. The
  cost of the rule: `bash script.sh <<EOF` is read the same way, and the
  page lists it as a correct form that may be denied.
- `|&`, and a process substitution, `<(...)` or `>(...)`. shlex reads each as
  one token, which was no separator. A `>(...)` as a redirect's target was
  also skipped as the "file".
- `>|`, `&>>`, `<>`, `<&`: the issue's own examples, with the redirect after
  the command, were already denied. The hole was a redirect written first,
  or between `docker` and `compose`: the set lacked it, so the redirect was
  read as the command. The set now holds every bash redirect, and the dead
  `2>` and `2>>` entries are gone (shlex splits the digit off).

The self-review (code-review, medium) found more of the same class, each
fixed test first, every test seen red:

- shlex reads a run of operator characters as one token, so `)<(`, `)&&`,
  `)|` and `|&(` were no separators. `diff <(ls)<(docker compose up -d)` and
  `(cd app)&&docker compose up -d` were allowed, the second in 0.3.1 as
  well. `tokenise` now splits each run into bash's operators, longest
  first, but never an empty word (`--profile ''`).
- A heredoc fed to a program that starts a shell (`su - deploy`, `sudo -i`,
  `sudo -s`, `doas -s`) is read as commands. `su -c cat <<EOF` is not.
- Each heredoc on a line has its body: only the first was cut out, so an
  open quote in the second left the whole call unread.
- An end word with a `-`, quoted or not (`<<'EOF-1'`, `<<EOF-1`), was cut
  at the `-`. Its end line was never met, so the rest of the call went with
  the body, unread. `<<"EOF"` and `<<\EOF` are read too. 0.3.1 read the
  body after `<<\EOF` as commands, a false refusal.
- A line that ends in a pipe goes on after the body: `cat <<EOF |`, the
  body, then `bash`. A line ending in `&&` or `||` does not feed the body to
  anything.
- `echo x > do ...`: after a redirect, only `<(` and `>(` keep their
  meaning, not a keyword used as a file name.
- `doas -C <config> cmd` only checks the config, so it is allowed. The
  option-table test that wanted it denied was wrong, and was changed.
- Named on the page, not fixed: a `$(...)` in a heredoc body that no shell
  reads, the same gap as a `"$(...)"` in double quotes.

The maintainer's review of the PR found two more, each fixed test first,
seen red:

- find's `-exec` after `!`, inside `\( \)`, or after a predicate that
  follows `\;`. shlex reads find's `!`, `\(`, `\)` and `\;` as the shell's
  own, so the rest of the find arrives as a command that starts with a
  predicate (`-name x -exec ...`). `judge` now reads any command whose first
  word starts with `-` as find's: no program starts with `-`.
- `bash <<< '...'`: a here-string fed to a shell, or to a program that
  starts one (`sudo -i <<<`), is read as a command line. `simple_commands`
  hands back each command's here-string words. A here-string fed to `cat`
  is data, and so is a redirect's file name.

`judge` now checks the nesting limit too: `watch -x` and `find -exec` read a
command without a string, and a chain of 1000 raised RecursionError before
the check (seen red).

The docstring no longer says "copy the file". A project that pins the file
takes each release with `shared_checks.py update compose_guard <release>`,
and the page says so under its copy step. Naming that tool in this public
repo is posted on the issue as Question 1, option A.

- Tests: 71 side doors and 37 lookalikes, plus option tables for doas and
  watch. 64 side doors went red first. The two issue-shaped redirects passed
  first, being already denied. My first `-exec ... +` case was invalid find
  syntax and was rewritten as `-exec ... {} +`. Tests written after their
  code (watch's long options, `--exec`, `-tx`, `watch --`, an env `-S`
  string with an open quote, `env -CS`, a command after find's `{} +`, the
  depth check, `<<"EOF"`, `<<\EOF`, `su -c cat <<EOF`, `--profile ''`,
  `cat <<<`, a redirect's file named like the command) were
  each killed by a mutation that removed their clause, read from the
  output.
- Not run: the mutation that drops `index = end` in `judge_find`. It makes
  the 1000-deep find chain exponential, and the host runs production.
- Found, not fixed: a command on a line before a quote that is never closed.
  The guard cannot read the call, so it fails open, while bash runs the
  lines before the broken one. The page names it under "allowed today".
- Plugin 0.7.0. The release is tagged after the merge.

## 2026-12-18 -- the README drops the kit link (#27)

The kit's sign-up test has ended and its page is gone, so the README no
longer says the pack is one part of the kit, nor links it. The rest of the
README is unchanged.

- `tests/test_public.py`: the `KIT` exception is gone, so a link off this
  repo is refused on every page, the README included. The scan of the pages
  went red on the README's link before the line was cut. The two tests of
  the exception and the one that wanted the link are replaced by one that
  says the README has no exception. It went red with the exception put back.
- `changes.d/25.md` is folded into CLAUDE.md's "The shell reader".
- Plugin 0.7.1. No guard changed. The release is tagged after the merge.

## 2026-12-21 -- compose_guard 0.4.1: a quoted `<<`, `<>` or `>|` is text (#29)

0.4.0 let by 7 live forms that 0.3.1 refused. It looked for heredocs with a
pattern over the raw line, and shlex hands back a quoted `'<>'` as the same
token as the operator. So `printf 'a <<\n'` opened a heredoc that never
ended, `grep '<>' && ...` was a redirect, and the live command after it went
unread.

- One walk, `scan()`, replaces `strip_heredocs()` and `end_lines()`. It
  knows what is open (quotes, `$(...)`, `${...}`, `$((...))`, backticks) and
  takes a `<<` for a heredoc only where bash reads commands. It cuts
  comments and bodies, and puts a MARK (a NUL, which no command can hold)
  before each quoted piece, so a quoted token equals no operator and no
  keyword. shlex still splits the words.
- Found by the same reading and closed too, each allowed by 0.4.0: `echo \>
  ;`, `echo a#b && ...` (shlex takes a `#` inside a word for a comment),
  `$'it\'s'`, `<<E'OF'`, `<<1`, a heredoc's line continued by a backslash or
  holding a quoted newline, a name split by a backslash-newline, and a call
  that ends in a backslash.
- A heredoc is read as commands when a shell runs in its own pipeline or
  later on its line. One that ran before has ended, so `bash x.sh && git
  commit -F - <<EOF` is allowed again. Later ones still count: `cat <<EOF
  >x.sh && bash x.sh` runs the body. ⚠️ Ended is known only on a plain list
  of `;`, `&&` and `||`. With a `( )`, any word of a compound command, its
  end too (`done <<EOF`, opened on an earlier line), a `&`, a `>( )` or
  `coproc` on the line, every shell counts, as in 0.4.0.
- The self-review found 8 forms 0.4.0 refused and the first `scan()` did
  not, each fixed test first: a compound command opened on an earlier line,
  a shell left running (`&`, `exec 3> >(bash)`), a function in `( )`, a
  shift in `a[1<<2]=5` or `$[1<<2]`, `((` that is a `( )` in a `( )`, a
  comment that ends at its backtick, a `case` in `"$(...)"`, and `<<$'EOF'`.
- Then the random calls, given those shapes, found one more: a heredoc whose
  line opens a `$(...)` that holds another. bash reads the inner body first,
  so each substitution now keeps its own list of heredocs.
- A second review found 8 more of the same kind (the word `case` as an
  argument, `a=([1<<2]=5)`, `<<$(x)`, a very long `$((...))` and others).
  bash's grammar has no end, so the fix is a net and not only eight patches:
  each misreading left something open, or a heredoc with no end line. When
  that happens, `verdict()` also judges each line of the call alone. It
  closes a gap the page listed, too: a command on a line before a quote that
  is never closed. The cost: a broken call with such a line of text in it is
  refused.
- A third review found 7 more: a nested `case`, `esac` as an argument, `$$'a\'`,
  two apostrophes in `"${ }"` that hid the line between them from sh, a text
  line refused for the same misreading, and two hangs, below.
- A call full of open `((` took 48 s and one with 400 heredocs in `$(...)`
  56 s, and a hook that times out lets the call through. The search for the
  `))` stops after 300 characters, each pipeline is judged once, and only a
  line that names a shell is split into words. My pattern for a `case`'s
  subject had two ways to read a `$(a)`, so 40 of them never ended.
- ⚠️ The issue's fourth case is `echo '>|'`. Its `'>\|'` is a table's
  escaped pipe, and 0.4.0 refused that form already. Both are tests.
- find's `\;` is now a word of find's own, so `judge_find` ends a command
  there.
- Tests: each new live form was red first, on 0.4.0 or on the version a
  review read, but for the ones that pin what already held. Those, the
  lookalikes and the shells that still read a heredoc were proved by breaking
  about 50 clauses one at a time: each kills a test. The net hides a broken
  clause, so each live form also runs with a quote over two lines around it,
  where the net finds nothing.
- Checked against bash itself: random calls, run with a stub `docker` as the
  only one on the PATH, judged by 0.3.1, 0.4.0 and this. Each call that is
  allowed now and was refused by an older release was run three times in a
  folder of its own, and bash ran `docker` in none, over the last code's two
  seeds of up to 4,800 calls. ⚠️ Random calls only find the shapes they are
  given: the first 13,000 held none of the self-review's.
- Named on the page, not fixed: a command in backticks. No release read it.
- `changes.d/27.md` is folded into CLAUDE.md's "No names of ours".
- Plugin 0.7.2: 0.7.1 was never tagged, but `main` has served it. The
  release is tagged after the merge.

## 2026-12-21 -- compose_guard 0.4.2: the forms 0.4.1 read worse than 0.4.0 (#31)

0.4.1 let by 2 live forms that 0.4.0 refused, and refused 2 harmless ones it
allowed. Each was one case of a wider misreading, so the fix follows bash's own
rule for it, and not the 4 cases.

- **What a word may be is now kept, not guessed.** 0.4.1 looked at the 20
  characters before a `case`, so `echo to do case x in y` and `echo \; case x
  in y` opened one, and `f() case`, `time case` and `coproc case` did not.
  `scan()` now counts words and holds a `state`: a command's first word, an
  assignment, an argument or the `in` of a `case`, saved for each `$(...)`.
  `case`, `esac` and `a[` count only there, and a bare `[` only in an array
  literal. So `echo [ 'a]='`, `echo a[ 'b]='` and `echo [ # don't a]=` open no
  subscript.
- ⚠️ **No pattern can read the word between `case` and `in`**, which may be a
  `$(echo $(x))` or a `"$(echo "a b")"`. The first version of this change still
  used one, and the self-review found `case` lost behind 9 such words.
- **A heredoc in `$(...)` ends at `EOF)"` in bash**, 5.2 at any line that
  starts with the end word and holds a `)`. sh and zsh read on, so a call that
  comes to its end their way too is judged both ways. In backticks it ends at
  the closing one, and an end word may hold a `$(...)`, `${...}`, `$[...]` or
  backticks, which bash does not run: `cat <<$(x)` is what lost the walk in the
  first live form.
- **The net joins a line on an odd run of backslashes only**, and never one
  that ends in a comment.
- Found while there, live in bash and allowed by every release: a `#` right
  after the `)` of `$(x)`, `$((1))`, `<(x)` or `a=(x)` is no comment, so
  `echo $(date)#1 && ...` hid the rest of its line.
- An assignment stays one word, so a shift or a space in it hides nothing:
  `a[1<<2]=5 docker ...` and `b=${x:-a b} docker ...` on one line were allowed
  by every release.
- The `(` and `)` after a `((` are paired in one pass and kept. The looks for
  the end of a `((` or a subscript share 1,000,000 characters for the call, and
  each may always read 1,000: it was 300 for each `((` and 1,000 for each
  subscript. So a long or deep one is read, and the call full of open `((`
  takes 0.2 s, down from about 4.
- ⚠️ A look for the closing backtick at each character of the call made one of
  42 KB take 13.5 s, over the hook's 10, and was in no release. It is looked
  for once, and the timing test has that call.
- The PR's review found 3 more forms that 0.4.1 refused and this change let by.
  The `&` or `|` of a redirect (`2>&1`, `&>f`, `>|f`) starts no command. An
  `a[0]` with no `=` is a command, not an assignment, so its `]` decides. And a
  `(` glued to its keyword (`then(`, `coproc(`, `for((`) groups commands.
- ⚠️ **The walk must never step back.** A closing backtick it had gone past, in
  an `a=(` still open, sent it back there for ever, and a hook that hangs lets
  the call through. `limit()` now looks only ahead.
- ⚠️ A search with whole, well-spaced lines found none of these. One that cuts,
  glues or puts in a piece of a known case did, and it found the hang.
- Tests: the line-alone test's second shape put its quote after the command,
  where the net still found it. Each case now runs with a quote over two
  lines before it, in 4 ways, one of them the issue's (`x="a` / `b" docker
  ...`), which found 7 cases the first two shapes had passed. Each shape is
  also asked with the walk blinded, and must then find nothing: blinded, all
  of them fail. The timing test fails at 8 s, under the hook's 10, which it
  reads from `hooks/hooks.json`.
- Each new clause was broken on its own, 119 of them. About 30 broke no test
  at first: two did nothing and went, the others got a test.
- Checked against bash with a stub `docker`, as for 0.4.1: in the
  random calls of whole lines, bash ran `docker` in none that is allowed now
  and that 0.4.0 or 0.4.1 refused. In 220,000 calls cut and glued at random it
  did in a few that 0.4.1 refused: broken ones, a keyword cut in two by a
  backslash-newline, a call that runs the text of a heredoc ending in `EOF)`,
  and the forms below.
- ⚠️ **"Every release allows it" is a claim to run, not to remember**: the
  first text here said so of a shift in a subscript of over 1,000 characters
  and of a `<<$[1 + 2]`. 0.4.0 refused both, and both are fixed.
- Not fixed: a shell in double quotes, `"$(bash <<EOF`, on the page with the
  rest of `"$(...)"`. 0.4.0 allowed it. 0.4.1 refused it only where its last
  line is `EOF)"`, because it did not find that end; it does now. And a
  `[[ (a)]]`, with no blank before its `]]`, is not seen to end: a comment with
  a quote after it hides the lines that follow. 0.4.1 refused that.
- `changes.d/29.md` is folded into CLAUDE.md's "The shell reader".
- Plugin 0.7.3. The release is tagged after the merge.

## 2026-12-21 -- compose_guard 0.4.3: a release is judged by the one before it (#33)

Three changes in a row fixed the forms a review had found, and each let by
others that the release before it had refused. 0.4.2 let by six. No test could
say so, because each asks only about the forms somebody thought of.

- `tests/test_compose_guard_corpus.py` asks the last release and this copy the
  same calls: every string the guard's own tests ask about, and four made from
  each by cutting, joining and wrapping them at random, from a fixed seed. A
  call the last release refused and this copy allows fails the test. On 0.4.2's
  code, with 0.4.1 as the last release, it finds all six forms.
- **A wrong refusal that goes away looks the same as a new hole**, and no shell
  may run in CI to tell them apart. So the calls no shell runs `docker` in are
  kept in `tests/compose_guard_harmless.json`, for one release.
  `tests/ask_shells.py` writes it: by hand, it asks real bash and dash in a
  jail with no network, no files of the host and a `docker` that does nothing.
  A call that is not in the file counts as live.
- Each string has dice of its own, seeded by its text. With one row of dice for
  all, a single new test changed every call after it, and the whole file had to
  be asked again.
- The test needs the release tags, so CI fetches the full history. Without tags
  it is skipped on a copy of the repo, and fails in CI: a check that quietly
  stops is the one that let the six forms by.
- **bash and dash do not agree**, and either may be the one that runs a call:
  dash runs the lines after `echo $(cat <<A)`, where bash takes them for the
  heredoc's body. `verdict()` now judges a call once for each reading it may
  have, and refuses when any of them finds the command. The page says so.
- Only the usual reading falls back on judging each line alone. When each of
  them did, 21 calls that run nothing were refused.
- A `((` or `$((` is walked as arithmetic, and walked again as a `(` in a `(`
  when it does not end in `))`, as bash does. The look ahead that decided this
  before is gone, with its two limits. What may be read a second time is capped
  at 50,000 characters. Past that the walk says that it lost its place.
- ⚠️ A pattern tried at each letter of a word made a call of 60 KB take over
  12 s, past the hook's 10, and a hook that times out lets the call through.
  The timing test has that call.
- bash reads the body owed to a `$(cat <<A)` at the very next newline, in
  quotes, a `${ }` or an `a[ ]` too, and ends it at an `A)`. One owed to a
  heredoc outside waits for the end of that part. A second seed found this,
  not the fixed one.
- **The corpus holds only shapes the tests have.** The self-review found two
  more that 0.4.2 refused and this change let by, and no made call had either:
  `bash -c "$(true) docker compose up"`, where the substitution was read as the
  program, and `docker compose -p x ${F:+-f $F} up`, where a `-f` that may not
  be there scoped the stack. So a `${...}` is now judged twice, by the words it
  holds and as one word or none, and a word the shell fills in (`$SUDO`,
  `$(...)`) is passed over before a command and before docker's subcommand.
  That refuses `$SSH docker compose up` too: the page says to quote it.
- After that, 35 kinds of filled-in word were put in 18 places of a docker call
  and run in 13 ways, 8,190 calls in all. It found one more that 0.4.2 refused:
  sh has no `{fd}>f`, so in `docker compose -p {fd}>f up` the stack is named
  `{fd}`. The walk now cuts the number before a redirect itself, since only it
  knows that the two touch: `-p 2 >f` lost its `2` in every release.
- ⚠️ **Passing over what the shell fills in went too far**, and a second review
  saw it: every word that starts with a `$` was skipped, so `$HOME/bin/docker
  compose up -d` was allowed. No test had a docker named by a path in a
  variable, so the corpus had none either. Only a word that is all the shell's
  to fill in is skipped now. The first pattern for that had two ways to read
  `$$`, and 40 of them took 28 s: the timing test has them.
- That review's other seeds found two more, live in dash: a `<(` or `>(` in a
  `${ }`, which sh reads as text, was never read as sh, and `<<A case` opened a
  `case`, since going back over the end word forgot the redirect before it.
- The review also found that the jail tool took live calls for harmless: a
  `docker-compose up` was judged as docker's, and its `sudo` failed on every
  option. The tool now checks itself first, on live calls behind each program
  the guard looks behind.
- The seven older gaps the issue named are all refused now. Still allowed, and
  on the page: a variable that turns out empty, what a heredoc's body runs in a
  `$(...)`, and an end word like `<<$( x)`, which bash writes anew before it
  looks for it.
- Each condition of the walk was broken on its own, some 470 of them, and judged by
  the answers to the tests' own strings, not by a run of the tests: under three
  minutes instead of hours. What changed no answer was deleted or got a test,
  but for shortcuts that only save time.
- ⚠️ **"No test holds it" is not "it does nothing".** One clause deleted that
  way, that `time`, `select`, `coproc`, `function` and `[[` are plain words to
  sh, was needed: other seeds found calls it had refused. It is back, with a
  test for each word. So after such a deletion, ask on seeds the test does not
  use.
- On some 60,000 real Bash calls 0.4.2 and this copy give the same answers.
- **One test asks the other way now.** `echo $(cat <<A)`, the command, `A` was
  in the list of what is data. dash runs it, so it is refused.
- `changes.d/31.md` is folded into CLAUDE.md's "The shell reader".
- Plugin 0.7.4. The release is tagged after the merge.

## 2026-12-21: compose_guard 0.4.4 reads `$SUDO -E`, brace expansions and sh's `fi >f esac` (#35)

The review of 0.4.3 had left live forms that the corpus test cannot find, since
no release refused them. Each was run in the jail of `tests/ask_shells.py`
before and after.

- **`$SUDO -E docker compose up`**: the `-E` was taken for the program. Options
  after a word the shell fills in, or after a `VAR=x` (`sudo A=1 -E ...`), are
  now read as sudo's. ⚠️ Beside the old reading, not in place of it: in `$FIND
  -name x -exec docker ...` they are find's. Not every wrapper's options are
  tried: with all of them, `$SUDO -E echo ...` would be xargs' `-E echo`. And
  only options that sudo has: `$NPM --prefix docker run build` was refused.
- **The self-review found the rest of that class**, all allowed before too, and
  now read: `$SHELL -c '...'`, `$FIND . -exec`, and `nice $N -n 5`, whose options
  are those of the wrapper that is named. ⚠️ Four readings of each `$x -exec`,
  eight deep, took 48 s on one call. `judge()` now reads the same words once.
- **Brace expansions** were read by no release. `in_braces()` writes them out in
  the scanned text, where quotes still have their MARK, and the text is judged
  both ways, since dash knows no braces. Of a `{1..9}` it takes the first and
  the last. 1,459 made words were given to real bash and to the guard: three of
  bash's rules came from that and from the mutations. A `}` ends nothing before
  a comma or a `..`, the `{` of a `{}` opens nothing, and a `..` in an inner
  brace does not count for the outer one.
- ⚠️ 40 `{a,b}` in a row are 2 ** 40 words, and an error or a slow answer lets
  the call through. So a budget covers what is looked at again and what is
  written anew, and what is past it stays as written. One for the whole call was
  wrong: a harmless `echo` with 14 of them used it up, and the `docker compose
  {up,-d}` after it went unread. Each word has its own now, under a total.
- **`fi >f esac`**: sh still knows a keyword after the redirect of a command that
  `fi`, `done`, `esac`, `}` or `)` ended, so the `esac` ends the outer `case`
  in a `$(...)`. The issue named `esac` alone; all five did it. Only sh's reading
  has the rule. Put in every reading, it let by 12 calls of the corpus that 0.4.3
  refused; no shell runs docker in them, but the rule bought nothing there.
- **Left alone, and on the page**: in sh, a heredoc's body goes on past its end
  word when that stands in a `$(...)` or backticks in the body. The issue named
  `<<\`, a newline and `A`; it is so with a plain `<<A` too. The walk would have to
  read each body as sh does, for a call that needs the same end word twice and
  that bash does not run.
- On 83,104 real Bash calls 0.4.3 and this copy give the same answers. Of
  41,424 calls made with two other seeds, 0.4.3 refused one that this copy
  allows, and no shell runs docker in it.
- Each new clause was broken on its own, and the tests see all but one, which
  only saves time (2.3 s for 0.2 s on one long call).
- `changes.d/33.md` is folded into CLAUDE.md.
- Plugin 0.7.5. The release is tagged after the merge.

## 2026-12-23: compose_guard 0.4.5: its wrapper reader moves to compose_wrappers.py (#37)

- **Why**: `guards/compose_guard.py` had 1,627 lines, past the 800 of its
  `file_lines` cell; the paydown asked for at most 1,464 in one step. It has
  1,413 now, and `guards/compose_wrappers.py` 273. No behaviour changes: the
  tests that ask what it refuses are unchanged and pass, and the corpus test
  finds no call that v0.7.4 refused and this copy allows. Three tests changed,
  each because a name moved or the install now copies two files.
- **The block**: what a command runs past the commands that run it.
  `unwrap()`, `are_sudos()`, `split_strings()`, `value_of()`, the two option
  widths, `shell_string()`, `su_strings()`, `watch_command()`, `program()` and
  `reads_commands()`, with `WRAPPERS`, `SUDO_FLAGS`, `NAMED`, `HELD`, `SHELLS`,
  `SHELL_OPTIONS`, `STARTS_SHELL`, `SU_RUNS`, `WATCH_OPTIONS` and `FILLED_WORD`.
  ⚠️ Nothing in it reaches back into compose_guard. `scan()` was the first
  choice and could not move: what it uses comes to about 1,000 lines, over
  the limit on its own, and through `fed_to_shell()` it needs the wrapper
  reader too.
- ⚠️ **compose_guard was one file on purpose**: a project pins it as one part
  at a release. Now it is two, as push_guard and shellparse are. A pinned
  project takes `compose_wrappers` as a second part at its next update; until
  then its pin is unchanged. The choice is on the issue as an assumed
  answer, with the other options.
- ⚠️ **Copied without it, compose_guard guards nothing, so it warns on each
  call.** It allows the call and decides nothing, and puts a `systemMessage`
  on stdout: Claude Code shows no stderr of a hook that exits 0, so the
  stderr line push_guard writes for a missing shellparse.py reaches nobody.
  The self-review found it: a pinned project that ran its usual `update
  compose_guard` alone would have lost the guard without a word. Beside a
  compose_wrappers.py it cannot import (another release's, or a broken one)
  it warns with the error's own text; a broken one crashed the hook before.
- ⚠️ **A pinned file's version and needs are read only on a line of their
  own**, with nothing after the closing quote: shared_checks.py's patterns end
  at the `"`. The first commit put a comment after compose_guard's
  `__version__`, so no pin could read it. Both files are 0.4.5 now, and
  compose_guard declares `__needs__ = "compose_wrappers 0.4.5"`: the pin
  refuses a lock that holds compose_guard without compose_wrappers, so a
  project cannot take one alone and lose the guard. `ThePin` reads both lines
  as the pin does, and the page and both docstrings write out the first
  `update compose_wrappers` with its `--from`, `--path` and `--into`.
- **The corpus test** ran each release's compose_guard with this copy's
  imports. `released()` now loads the release's own compose_wrappers.py from
  the same tag, and puts back whatever was loaded before.
- `STARTS_SHELL` moved too, so compose_guard reads no imported name at module
  level, and a copy without its helper reaches `main()` to say why instead of
  crashing on import.
- `changes.d/35.md` is folded into CLAUDE.md.

## 2026-12-23: context_guard 0.4.1 knows a session's short scratchpad (#39)

- **Why**: from Claude Code 2.1.335 on, a session's scratchpad may be
  `<root>/s/<n>/scratchpad/`. `place()` knew only
  `<root>/<project>/<session id>/scratchpad/`, so a short Write there was
  refused, and a small file cost a subagent.
- **The rule**: `short_name()` makes `n` from the session id: the first 8 bytes
  of its sha256, big-endian, mod 10**12. The old layout is accepted as before:
  both are in use.
- ⚠️ **`n` has its zeros in front, up to 12 digits.** The issue does not say
  so. Of 46 live folders, 45 match a session id known on the machine, 6 of
  them with a leading zero, and none has fewer than 12 digits. So the bare
  number is refused: it names no folder Claude Code made.
- A call with no session id has no scratchpad: the empty id has a number too,
  so without the check a folder of that name would be exempt.
- ⚠️ An id that UTF-8 cannot encode (JSON lets a lone surrogate through) would
  raise in the hash, and a guard's own error allows the call. It is encoded as
  the sizes of a write are, so the call is judged.
- Each clause was broken on its own in a copy, and the write rule's tests fail
  for each. The four new tests that ask for a refusal passed before the change,
  so that is their proof.
- claude_tmp 0.4.1: its docstring names the short folder. Its code is unchanged.
- `changes.d/37.md` is folded into CLAUDE.md.
- Plugin 0.7.6. The release is tagged after the merge. It is the first tag with
  compose_guard 0.4.5 and `compose_wrappers.py` (#37) too.

## 2026-12-30: compose_guard 0.4.6: its docker rule moves to compose_rule.py (#41)

- **Why**: `guards/compose_guard.py` had 1,413 lines, past the 800 of its
  `file_lines` cell; this step asked for at most 1,271. It has 1,202 now, and
  `guards/compose_rule.py` 246. No behaviour changes.
- **The block**: what decides one docker command once it is found.
  `judge_docker()`, `judge_compose()`, `stack_option()`, `stops()`,
  `protected()`, `container_names()` and `load_config()`, with their tables,
  moved as they were. compose_guard keeps what finds the commands in a call:
  `scan()`, `verdict()`, `judge()`. The new file reaches back into nothing of
  compose_guard, and takes `options_width()` from compose_wrappers.
- ⚠️ **Three files now, so one more part for a pinned project**: compose_guard
  needs `compose_wrappers 0.4.5, compose_rule 0.4.6`, and compose_rule needs
  `compose_wrappers 0.4.5`. compose_wrappers itself is unchanged and stays 0.4.5.
- Without either file, or beside one it cannot import, compose_guard warns on
  each call and names the file, as it did for compose_wrappers alone.
- The corpus test's `released()` loads each helper of a release from its tag,
  in the order they import each other, and none of this copy's.
- Next step: brace expansion (`in_braces()`, `brace_words()`,
  `brace_choices()`), then the heredoc's end word and body.
- Plugin 0.7.7. The release is tagged after the merge.
