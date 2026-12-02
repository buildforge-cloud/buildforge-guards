# memory_nudge

Denies the first write of each memory in a session, once, to ask whether a
gate in code (a test, a hook, a check) could do the memory's job instead.
Part of [buildforge-guards](../README.md).

## What it stops

Claude Code can save memories: notes in
`~/.claude/projects/<project>/memory/` that later sessions read back. A
memory works only when it is recalled. A gate in code, such as a test, a hook
or a check in a script that already runs, works every time. Much of what an
agent writes down as a lesson ("check X before Y") is a rule such a gate
could hold instead.

This nudge asks that question once, before a memory is saved. It is a
`PreToolUse` hook on `Write`, `Edit` and `Bash`, and it denies, once per
memory file and session:

- the first `Write` or `Edit` of a memory file,
  `~/.claude/projects/<project>/memory/<name>.md`
- the first Bash call that writes one: a redirect of a command's output
  (`>`, `>>`, `>|`, `&>`), or `tee` with any flags, behind `sudo` too. It
  reads the call with `shellparse`, as `push_guard` does, so quotes and
  chains are read as bash reads them. A path that starts with `~`, `$HOME`
  or `${HOME}` is read as your home, and `//`, `/./` and `..` are folded, so
  a Bash write and a `Write` of one file count once.

The denial asks whether a gate in code could do the memory's job, and asks
for one line in the memory: `Deterministic: <the gate>` or `Deterministic: no
(<why>)`. The agent's next write of that file passes, so nothing is lost.

It allows:

- the second and later writes of a memory file in a session
- a write whose new text holds a line that starts with the marker,
  `Deterministic:` by default. A bold, list or quote mark before it is fine,
  as in `**Deterministic:**`. For an `Edit`, the line may already be in the
  file, unless the edit removes it.
- the index: `echo '- [A](a.md)' >> ~/.claude/projects/p/memory/MEMORY.md`
- a read: `cat ~/.claude/projects/p/memory/a.md`, `grep tee
  ~/.claude/projects/p/memory/a.md`
- text that only mentions a write: `echo "x > ~/.claude/projects/p/memory/a.md"`
- a file that is no memory: `echo x > ~/.claude/projects/p/notes.md`, a
  `.txt` file, a file in a subfolder of `memory/`

It remembers which files it has asked about in one JSON file per user in
the temp folder, `memory-nudge-<uid>.json`, so a new session asks again. A
state file it cannot read starts over. Two memory writes in one turn, which
run their hooks at the same moment, can each miss the other's record: one of
those files may then be asked about twice.

It denies for every session that loads it, a person's own Claude Code
session too: it does not know who is asking.

It does not catch everything. These are allowed today:

- a file written by a program, not a redirect or `tee`: `cp draft.md
  ~/.claude/projects/p/memory/a.md`, `python3 -c '...'`
- a relative path: `cd ~/.claude/projects/p/memory && echo x > a.md`
- a command inside a string another program runs: `bash -c 'echo x >
  ~/.claude/projects/p/memory/a.md'`, and the shell reader's other gaps that
  [`push_guard`'s list](push_guard.md#what-it-stops) names
- stderr into a memory file: `ls 2> ~/.claude/projects/p/memory/a.md`
- a `MultiEdit` or `NotebookEdit` of a memory file
- a memory folder under a `CLAUDE_CONFIG_DIR` other than `~/.claude`
- a `.claude/guards.json` that is a named pipe, as for `push_guard`
- a `BF_GUARDS_RULELOG` that is a named pipe: the denial is written, then
  the nudge waits on the log until the hook's timeout
- writes you make yourself: it sees only the agent's calls

## Install with the plugin

Requires `python3` (3.9 or newer) on the `PATH`. In Claude Code:

```text
/plugin marketplace add buildforge-cloud/buildforge-guards
/plugin install buildforge-guards@buildforge-guards
```

The plugin wires this nudge, [`compose_guard`](compose_guard.md) and
[`push_guard`](push_guard.md) together, with `shellparse.py` beside them, for
you in every project you open, as [`compose_guard`'s
page](compose_guard.md#install-with-the-plugin) says.

If you wired a guard by hand before, delete its hook entry when you
install the plugin, or it runs twice on each call.

## Install by hand

Requires `python3` (3.9 or newer). No packages.

1. Copy [`guards/memory_nudge.py`](../guards/memory_nudge.py) and
   [`guards/shellparse.py`](../guards/shellparse.py), the shell reader it
   imports, to `.claude/hooks/` in your project. Both go in the same folder.
2. Add this hook entry to the project's `.claude/settings.json`. If the file
   already has a `PreToolUse` list, add the item to it.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Write|Edit|Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 \"$CLAUDE_PROJECT_DIR/.claude/hooks/memory_nudge.py\" || true",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

3. Commit the files, as for `compose_guard`, so every clone is nudged.

The `|| true` is there for the same reason as for [`compose_guard`](compose_guard.md#fails-open): a moved
file must not block every write.

Memories are kept per user, so the nudge fits every project at once: put both
files in `~/.claude/hooks/` and the same entry in `~/.claude/settings.json`,
with `python3 ~/.claude/hooks/memory_nudge.py || true` as the command.

## Configure

With no config the marker is `Deterministic:`. A project can name its own in
`.claude/guards.json`:

```json
{
  "memory_nudge": {
    "marker": "Gate:"
  }
}
```

- `marker` (`Deterministic:`): what the line that lets a write pass starts
  with. The denial names it.

A marker the nudge cannot use keeps `Deterministic:`: one that is not a
string, or holds no letter or digit, since `""` or `"-"` would match most
lines. So no config makes the line optional. A file the nudge cannot read
(broken JSON, say) keeps the default too. Choose words only that line
starts with: a marker most memories already hold, such as `name:` from
their frontmatter, lets them pass at once. The file is read from
`$CLAUDE_PROJECT_DIR`, as for the other guards; all of them can share it,
each in its own section.

## Log each denial (optional)

With `BF_GUARDS_RULELOG` set to a file path, each denial appends one JSON
line to that file, as for [`context_guard`](context_guard.md#log-each-refusal-optional):

```text
{"ts": "2026-01-02T12:00:00+00:00", "guard": "memory_nudge", "rule": "memory", "tool": "Write"}
```

The line is written after the answer. If it cannot be written, the nudge
says so on stderr and the answer stays as it was. Unset or empty, nothing is
written.

## Fails open

It never blocks a write because of its own trouble. If the input cannot be
read, the state file cannot be written, `shellparse.py` is not beside it,
or anything goes wrong inside the nudge, the write is allowed, with one line
on stderr. A denial it cannot remember is no denial, since it would deny
that file forever. The hook command's `|| true` keeps a missing nudge file
from blocking every write.

The nudge comes as is, with no warranty: see the [licence](../LICENSE).

## Turn it off

- With the plugin: `/plugin disable buildforge-guards@buildforge-guards`.
  That turns off every guard the plugin wires; to keep the others, install
  them by hand.
- By hand: delete its hook entry from `.claude/settings.json`, or open
  `/hooks` in Claude Code, as for [`compose_guard`](compose_guard.md#turn-it-off).

The denial says how for a by-hand install: remove its hook entry. With the
plugin, disable the plugin, as above. To save one memory without the
question, put the marker line in it.
