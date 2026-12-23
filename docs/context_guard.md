# context_guard

Refuses the reads and writes that fill a session's context: a whole PR diff,
a long file or source read, an image, a long program typed into a call, file
text written in the chat. For a session that hands its file work to
subagents only. Part of [buildforge-guards](../README.md).

## What it stops

What a tool returns stays in the agent's context for the rest of the session.
One whole pull request diff, a 2,000-line file or a screenshot costs as much
on every later turn as on the first, and crowds out what the session is for.
A session meant to hand its reading and writing to subagents, such as a lead
agent that plans and delegates, still does that work itself, one call at a
time, unless something stops it. This guard stops it: the call is refused,
and the refusal says what works instead, most often a subagent.

It is for such a session only. In a session that writes code itself it would
refuse most of the work: every `Write` and `Edit`, and every read of over 60
lines of source.

The guard is a `PreToolUse` hook on `Bash`, `Read`, `Write`, `Edit`,
`MultiEdit` and `NotebookEdit`. It refuses, by rule:

- `diff`: `gh pr diff` without `--name-only`
- `patch`: a `gh api` call that asks for a patch: an Accept header for a diff
  or a patch, a `--jq` filter that names `.patch`, or a files list, compare
  or commit, whose JSON holds every patch, not narrowed to named fields
- `raw`: `gh api` asked for the raw text of a source file, whose length it
  cannot know, unless it pipes into `head`, `tail` or `sed` that shows at
  most 60 lines
- `source`: a read that shows over 60 lines of a source file (`.py`, `.ts`,
  `.js`, `.sh`, `.yml`, `.html`, `.css` and the like): `Read` (what its
  offset and limit leave), `cat`, `sed` (its `-n` line ranges are counted),
  `head`, `tail` or `awk`; and `grep` with over 20 lines of context on one
- `long`: `Read` with no limit, or `cat`, of any file over 300 lines
- `image`: `Read` of a `.png`, `.jpg`, `.jpeg`, `.gif` or `.webp`
- `program`: the programs typed into one Bash call, over 600 characters in
  all: a `python3 -c` or `node -e` script, an awk program, a shell loop, or a
  heredoc fed to an interpreter
- `write`: file text in the chat: a heredoc of over 5 lines written to a file
  through `cat` or `tee`, and every `Write`, `Edit`, `MultiEdit` and
  `NotebookEdit`, but in a folder a hook of your own exempts (see below)
- `output`: `gh api` with `-o` or `--output`, which `gh api` does not have:
  the call fails and prints its whole help
- `git-output`: `git show` or `git cat-file` with `-o` or `--output`: `git
  show --output=<file>` leaves the file empty and prints the whole blob

Each command of a call is read on its own: after `&&`, `;` or a new line, in
a heredoc fed to a shell, behind `VAR=x`, `timeout`, `sudo` and the other
wrappers `push_guard` reads through. A command whose output goes to a file
passes, but a `cat` of that file later in the same call is refused as the
command that wrote it would be.

A subagent's own call passes: the harness marks it, and the refusal sent the
work there. Only `output` and `git-output` refuse a subagent too, since those
calls only fail or flood.

It allows:

- `gh pr diff 5 --name-only`, and a diff into a file: `gh pr diff 5 >
  pr.diff`
- a short source read: `sed -n 1,40p app.py`, `head -n 60 app.py`, `grep -n
  -A 5 def app.py`, and a `Read` with a limit of 60 or less
- a path that only holds the word patch: `gh api
  repos/OWNER/REPO/contents/docs/patch-notes.md`, and the PATCH method: `gh
  api -X PATCH repos/OWNER/REPO/issues/5 -f state=closed`
- a part of a long file that is not source: `tail -n 50 big.log`, and a
  `Read` of it with any limit
- text that only mentions a command: a commit message (`git commit -m 'gh pr
  diff 5'`), a heredoc body, a quoted string

It refuses for every session that loads it, a person's own Claude Code
session too: it does not know who is asking.

It does not catch everything. These are allowed today:

- a dump by a program it does not read: `git diff`, `git show HEAD`, `jq .
  big.json`, `python3 -c 'print(open("big.log").read())'`
- a read into a pipe: `cat app.py | head -500`, `cat big.log | cat`
- a long read of a file that is not source by any reader but `cat` and
  `Read`: `head -n 500 big.log`, `sed -n 1,500p big.log`
- `grep -r` on a folder: `grep -rn def src/`
- a file the shell names, as in `cat "$FILE"`, and a relative path after a
  `cd` in the same call, as in `cd src && cat main.py`: the guard reads the
  path from the session's own folder
- a file written by a program other than `cat` or `tee`: `printf '%s\n' a b
  c > notes.md`, `cp draft.md notes.md`
- a program it does not count: a here-string (`python3 <<< "print(1)"`),
  `perl -E`, `gawk`, a heredoc piped into an interpreter (`cat <<'EOF' |
  python3`), and a script written to a file and then run
- a program after an interpreter's option that takes a value: `bash -o
  pipefail -c '...'` is not counted, however long its script
- a program node prints: `node -p '...'` and `node --print '...'` are not
  counted, however long the program: the guard counts only `-e` and `--eval`
- `-n` in a group of flags: `tail -qn 500 app.py`, `head -vn 500 app.py`
- an Accept header joined to its flag: `gh api repos/OWNER/REPO/pulls/5
  -H'Accept: application/vnd.github.diff'`
- a commit's files kept whole: `gh api repos/OWNER/REPO/commits/abc --jq
  .files` passes as a filter that names a field, but each file in `.files`
  holds its patch
- a compare's files kept whole, the same way: `gh api
  repos/OWNER/REPO/compare/a...b --jq .files`
- a command inside a string another program runs: `bash -c 'gh pr diff 5'`,
  `eval 'gh pr diff 5'`, `echo "$(gh pr diff 5)"`, and the shell reader's
  other gaps that [`push_guard`'s list](push_guard.md#what-it-stops) names
- a `.claude/guards.json` that is a named pipe, as for `push_guard`
- a `BF_GUARDS_RULELOG` that is a named pipe: the refusal is written, then
  the guard waits on the log until the hook's timeout
- commands you run yourself: it sees only the agent's calls

And it refuses some calls that are fine:

- a short loop, or a short heredoc fed to an interpreter, in a call that
  also holds long text, such as a long `--body`: the whole call counts as
  the program.
- a `Write` or `Edit` of any size, but in a folder a hook of your own
  exempts. That is on purpose: the session it is for hands file work to a
  subagent.
- a `MultiEdit` or `NotebookEdit` in an exempt folder: there only `Write`
  and `Edit` pass. Use `Edit`.
- a byte count of a source file, such as `head -c 200 app.py`: `-c` and
  `--bytes` are counted as the whole file.
- a `Write` in a scratchpad your hook exempts with `claude_tmp`, when Claude
  Code keeps it under a folder only `$TMP` or `$TEMP` names: `claude_tmp`
  looks under `$CLAUDE_CODE_TMPDIR`, `$TMPDIR` and `/tmp`.

## Install with the plugin

This guard is not in the plugin. In a session that writes its own code it
refuses every `Write` and `Edit`, and a plugin's hooks cannot be turned off
one at a time: wired into the plugin, it would stop the work of every project
the plugin is on. Install it by hand, below, in the project whose sessions
hand their file work to subagents.

## Install by hand

Requires `python3` (3.9 or newer). No packages.

1. Copy [`guards/context_guard.py`](../guards/context_guard.py) and
   [`guards/shellparse.py`](../guards/shellparse.py), the shell reader it
   imports, to `.claude/hooks/` in your project. Both go in the same folder.
2. Add this hook entry to the project's `.claude/settings.json`. If the file
   already has a `PreToolUse` list, add the item to it.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Read|Write|Edit|MultiEdit|NotebookEdit",
        "hooks": [
          {
            "type": "command",
            "command": "python3 \"$CLAUDE_PROJECT_DIR/.claude/hooks/context_guard.py\" || true",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

3. Commit the files, as for `compose_guard`, so every clone is guarded.

The `|| true` is there for the same reason as for [`compose_guard`](compose_guard.md#fails-open): a moved
file must not block every call.

To guard every project on your machine at once, put both files in
`~/.claude/hooks/` and the same entry in `~/.claude/settings.json`, with
`python3 ~/.claude/hooks/context_guard.py || true` as the command.

## Configure

With no config the guard uses the limits above. A project can lower them in
`.claude/guards.json`, never raise them:

```json
{
  "context_guard": {
    "max_source": 40,
    "max_lines": 200
  }
}
```

- `max_lines` (300): lines of a file read whole, by `Read` with no limit or
  by `cat`.
- `max_source` (60): lines of a source file one read shows.
- `max_program` (600): characters of the programs typed into one Bash call.
- `max_text` (5): lines of a heredoc written to a file through Bash.
- `max_scratch` (60), `max_memory` (20) and `max_edit` (20): the sizes of a
  write in a folder a hook of your own exempts (below).

The config can only tighten the guard, as for the other guards. A limit
above its default is ignored, as a limit that is not a whole number of 0 or
more is, so one file write, the agent's own too, cannot loosen the guard.
Nor can the config exempt a folder. A file the guard cannot read (broken
JSON, say) keeps every default. The file is read from `$CLAUDE_PROJECT_DIR`,
as for the other guards; all three can share it, each in its own section.

## Exempt a folder, from a hook of your own (optional)

The hook above exempts no folder from the `write` rule. A hook of your own
that imports the guard can, in code, where a file the agent writes cannot
reach: `context_guard.refusal(hook, settings, scratchpads=..., memories=...)`
returns the rule and the reason a call is refused under, or `None`.

- `scratchpads`: folders that each hold `<project>/<session id>/scratchpad/`,
  or, as Claude Code 2.1.335 and later may name it, `s/<n>/scratchpad/`: `n` is
  12 digits made from the session id, so another session's folder stays
  refused. [`claude_tmp`](../guards/claude_tmp.py)'s `own_roots()` gives the
  ones Claude Code makes, under `$CLAUDE_CODE_TMPDIR`, `$TMPDIR` or `/tmp`. A `Write` in
  the session's own scratchpad passes up to `max_scratch` lines, an `Edit`
  up to `max_edit` lines of old and new text together.
- `memories`: folders that each hold `<project>/memory/`, such as
  `~/.claude/projects`. A `Write` of a new file there passes up to
  `max_memory` lines, an `Edit` up to `max_edit`. A `Write` over a file that
  exists is refused: it could drop a memory, and an `Edit` shows the change.

A write in an exempt folder is also at most 8,000 bytes, so one long line
does not pass where many short ones would not.

## Log each refusal (optional)

With `BF_GUARDS_RULELOG` set to a file path in the environment you start
Claude Code from, each refusal appends one JSON line to that file, with the
time, the guard, the rule and the tool:

```sh
export BF_GUARDS_RULELOG="$HOME/.claude/guard-refusals.jsonl"
```

```text
{"ts": "2026-01-02T12:00:00+00:00", "guard": "context_guard", "rule": "diff", "tool": "Bash"}
```

The line is written after the answer. If it cannot be written, the guard says
so on stderr and the answer stays as it was. Unset or empty, nothing is
written.

## Fails open

It never blocks work because of its own trouble. If the input cannot be read,
if `shellparse.py` is not beside it, or if anything goes wrong inside the
guard, the call is allowed; the last two say why on stderr. The hook
command's `|| true` keeps a missing guard file from blocking every call.

The guard comes as is, with no warranty: see the [licence](../LICENSE).

## Turn it off

Delete its hook entry from `.claude/settings.json`, or open `/hooks` in
Claude Code, as for [`compose_guard`](compose_guard.md#turn-it-off). To make a
refused read yourself, run the command in your own terminal.
