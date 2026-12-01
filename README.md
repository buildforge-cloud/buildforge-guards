# buildforge-guards

> **Private draft.** Not released yet: names, layout and licence holder may still change.

Claude Code guards: hooks that stop an AI agent from hurting live systems or
wasting tokens, and a nudge that asks it to turn a lesson into code. Each
guard is one Python file, standard library only, with its own tests.

| Guard | Stops |
|---|---|
| [`compose_guard`](guards/compose_guard.py) | `docker compose up`, `stop`, `docker run` and the like, where they would recreate or stop live containers |
| [`push_guard`](guards/push_guard.py) | `git push` to `main`, `master` or a branch you list, `gh pr merge`, and `gh api` calls that merge or write a branch |
| [`context_guard`](guards/context_guard.py) | the reads and writes that fill a session's context: a whole PR diff, a long file or source read, an image, a long program typed into a call, file text written in the chat |
| [`memory_nudge`](guards/memory_nudge.py) | the first write of each memory in a session, once, to ask whether a gate in code (a test, a hook, a check) could do the memory's job instead |

[`shellparse`](guards/shellparse.py) and [`claude_tmp`](guards/claude_tmp.py)
are no guards. `shellparse` is the shell reader `push_guard` and
`context_guard` import to read a Bash call as the commands it runs; copy it
beside them. `claude_tmp` finds where Claude Code keeps a session's
scratchpad, for a hook of your own that exempts it from `context_guard`'s
`write` rule.

## compose_guard

### What it stops

If one machine runs both your agent's sessions and your live containers, and
the compose file gives those containers fixed names (`container_name:`), then
`docker compose up` in the project folder does not start a test copy. It
**recreates the live containers**. That has caused a real production outage:
the new container came up with a throwaway local password that the live
database volume refused.

The guard is a `PreToolUse` hook on the `Bash` tool. It denies:

- `docker run` and `docker create`, also written as `docker container run |
  create`
- `docker compose up | down | start | restart | create | recreate | stop |
  kill | run | pause | scale | watch`, and `rm -s` (`rm --stop`), unless the
  command names **both** its own project and its own compose file **before
  the subcommand**: `-p <name> -f <file>`, `--project-name=<name>
  --file=<file>`, or `-p<name> -f<file>`. An empty name (`-p ''`) names
  nothing: compose falls back to the folder's own project name.
- the old `docker-compose` command (with a hyphen), docker by its full path
  (`/usr/bin/docker`), and docker's own options before the subcommand
  (`docker --context prod compose up`)
- the same command hidden after another one, as in `cd app && docker compose up -d`,
  `echo hi; docker compose up`, `if docker compose up; then ...`, or on a later
  line of a multi-line call
- the same command behind `VAR=x` or a program that runs it, with that
  program's own options: `sudo`, `env`, `timeout`, `nice`, `nohup`, `setsid`,
  `stdbuf`, `command`, `exec`, `time` and `xargs`
- the same command in a string a shell runs: `bash -c '...'` (and `sh`, `zsh`,
  `dash`, `ksh`) or `eval '...'`

It allows:

- a scoped local stack: `docker compose -p myapp-localtest -f docker-compose.local.yml up -d`
- everything read-only: `docker compose ps`, `logs`, `config`, `docker ps`,
  `docker logs`, `docker inspect`, `docker images`
- `docker exec`, `docker cp`, `docker build`, and `docker compose exec`
  (`docker compose exec web restart` restarts nothing on the host)
- `docker compose rm` without `-s`: it removes stopped containers only
- `docker start` and `docker container start`: they start a container that
  already exists and recreate nothing, so a stop, restore, start sequence
  can finish
- text that only mentions the command: a commit message, a heredoc body, a
  quoted string, a `grep` pattern

A denial tells the agent why, and gives it the scoped command that would work.

It never blocks work because of its own trouble. If the input cannot be read,
or anything goes wrong inside the guard, the command is allowed. So is a
command nested more than 8 `bash -c` or `eval` strings deep.

It does not catch everything. These are allowed today:

- `-p` and `-f` naming your real compose file (`-p x -f docker-compose.yml`),
  unless `.claude/guards.json` lists that file (see below)
- `docker stop`, `docker kill`, `docker restart` and `docker rm -f` on a
  container by name: outside compose, only `run` and `create` are guarded
- a command behind a program the list above does not name, such as `doas`,
  `ionice` or `flock`
- a command inside a string another program runs, such as `ssh host '...'`,
  `env -S '...'`, a script file, a heredoc fed to a shell, or `"$(...)"`
  inside double quotes
- commands you run yourself: it sees only the agent's Bash calls

And it denies two correct forms:

- `-p` and `-f` after the subcommand, as in `docker compose up -d -p x -f
  local.yml`. Compose accepts that, but after the subcommand `-p` and `-f` can
  mean other things (`run -p` publishes a port, `rm -f` forces), so the guard
  reads them only before it. Write them first.
- `docker compose --dry-run up`, which changes nothing.

### Install by hand

Requires `python3` (3.8 or newer). No packages.

1. Copy [`guards/compose_guard.py`](guards/compose_guard.py) to
   `.claude/hooks/compose_guard.py` in your project.
2. Add this hook entry to the project's `.claude/settings.json`. If the file
   already has a `hooks` key, add the `PreToolUse` item to it.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 \"$CLAUDE_PROJECT_DIR/.claude/hooks/compose_guard.py\" || true",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

3. Commit both files, so every clone of the project is guarded and not only
   yours. Use `.claude/settings.json`, not `.claude/settings.local.json`,
   which is usually git-ignored.

The `|| true` is there on purpose. If the file is ever moved, `python3` exits
with code 2, and Claude Code treats exit 2 from a `PreToolUse` hook as "block
this call", which would block every Bash call. With `|| true` a missing guard
lets commands through instead.

To guard every project on your machine at once, put the file in
`~/.claude/hooks/` and the same entry in `~/.claude/settings.json`, with
`python3 ~/.claude/hooks/compose_guard.py || true` as the command.

### Configure (optional)

With no config the guard uses the rule above. A project can add more
protection in `.claude/guards.json`:

```json
{
  "compose_guard": {
    "protected_compose_files": ["docker-compose.prod.yml"],
    "protected_containers": ["myapp_db", "myapp_api"]
  }
}
```

- `protected_compose_files`: compose files that start your live containers.
  `-f` with one of these (matched by file name, in any folder) is denied even
  with `-p`.
- `protected_containers`: container names that are live. A scoped stack is
  denied if its `-f` file sets `container_name:` to one of them, because `-p`
  does not rename a fixed name. The name is read in block style, in a flow
  mapping (`web: {image: postgres, container_name: myapp_db}`) and in a JSON
  compose file, but not in a comment or a quoted string. The file may be
  UTF-8, or UTF-16 with its byte order mark. The file is read
  from the folder the session is in. A `cd` earlier in the same command is
  not followed, and a file the guard cannot read is allowed. A name the file
  does not write out beside its key is not seen: one set by a variable
  (`${DB_NAME}`), on the line after the key, or in another file the compose
  file includes or extends.

The config can only add refusals. A config the guard cannot use (broken JSON,
or a list that is not a list of strings) is ignored, and the rule above still
applies. The file is read from the project root that Claude Code names in
`$CLAUDE_PROJECT_DIR`.

### Turn it off

- For good: delete the hook entry from `.claude/settings.json`, and the file
  if you like.
- For a while: open `/hooks` in Claude Code to see and remove it, or set
  `"disableAllHooks": true` in `.claude/settings.local.json`. That turns off
  **every** hook in the project, not only this one.

To run a command it denies, run it yourself in your own terminal. The guard
only sees commands the agent runs.

## push_guard

### What it stops

On a repo that deploys on push, an agent's `git push origin main` goes live
with no review. "Never push to main" in a prompt is a rule the agent has to
remember, and it holds until the one turn it reads past it. Branch
protection on the server would stop the push, but not every plan has it for
every repo. This guard makes the rule code: the agent pushes a branch of its
own and opens a pull request, and a person merges it.

The guard is a `PreToolUse` hook on the `Bash` tool. It refuses:

- `git push` to a protected branch: `main`, `master`, and each branch
  `.claude/guards.json` lists (see below). Also as a refspec's destination
  (`HEAD:main`, `+x:main`, `x:refs/heads/main`, `:main`, `--delete main`), and
  after git's own options (`git -C <dir> push ...`)
- a `git push` that names no branch: `git push`, `git push origin`, `git push
  origin HEAD`, and `--all`, `--mirror` or `--branches`. It goes to the
  current branch, which the guard does not read, so it asks for the branch
  by name
- a branch the shell fills in, such as `git push origin "$BRANCH"`: the
  guard cannot read it before it runs
- a wildcard refspec (`refs/heads/*`) and a bare `:`, which push every
  branch they match
- `gh pr merge`
- `gh api` calls that merge or write a branch: any method but GET on
  `repos/<owner>/<repo>/pulls/<n>/merge`, `merges`, `merge-upstream`,
  `contents/<path>` or `git/refs` (also as a full URL), and a `gh api
  graphql` mutation such as `mergePullRequest`, `enqueuePullRequest` or
  `createCommitOnBranch`
- the same command after another one (`git add . && git push origin main`),
  on a later line, continued over lines with `\`, in a heredoc fed to a
  shell, or behind `VAR=x`, `sudo`, `env`, `timeout`, `nice`, `nohup`,
  `setsid`, `stdbuf`, `command`, `exec`, `xargs` or `uv run`

It allows:

- a push to a branch of its own: `git push -u origin issue-42`, `git push
  origin HEAD:issue-42`, `git push --force-with-lease origin issue-42`
- a tag: `git push origin v1.2:refs/tags/v1.2`, and the tags alone: `git
  push origin --tags`
- `gh pr create`, `gh pr view 5`, and a `gh api` read such as `gh api
  repos/OWNER/REPO/pulls/5/merge`, which only asks whether it merged
- text that only mentions a push: a commit message (`git commit -m 'git push
  origin main'`), a heredoc body, a quoted string

A denial tells the agent why, and gives it the command that would work.

It never blocks work because of its own trouble. If the input cannot be read,
if `shellparse.py` is not beside it, or if anything goes wrong inside the
guard, the command is allowed; the last two say why on stderr.

It refuses for every session that loads it, a person's own Claude Code
session too: it does not know who is asking.

It does not catch everything. These are allowed today:

- a push to a branch your server protects but the config does not list,
  such as `git push origin release`: list it in `.claude/guards.json`
- a git or gh alias: `git pub` set up to push to main, `git -c
  alias.p='push origin main' p`, or a gh alias for `pr merge`
- a push refspec in git's config: with `remote.origin.push` set to
  `refs/heads/feature:refs/heads/main`, `git push origin feature` pushes to
  main
- a push or merge another program runs: a script file, `bash -c '...'`,
  `env -S '...'`, `eval 'git push origin main'`, `coproc git push origin
  main`, `source /dev/stdin <<EOF` with the push in its heredoc, a Python
  subprocess, a `make` target
- git's own push program run by its path: `/usr/lib/git-core/git-push
  origin main`
- a push inside `"$(...)"` or backticks within double quotes, as in `echo
  "$(git push origin main)"`
- a push behind a program the list above does not name, such as `doas`,
  `ionice`, `chrt` or `flock`
- a name split by quotes, such as `gi''t push origin main`: the guard's first
  look at a call, which skips a call that names no git push, misses it
- a redirect right after a separator: `true;>x git push origin main`
- a branch or a verb the shell builds: brace expansion (`git push origin
  {main,x}`), `$'...'` (`git $'push' origin main`), and a backslash and a new
  line inside double quotes, which bash drops from `"ma\` and `in"`
- a heredoc the reader ends in the wrong place, so that the lines after it
  are not read: a heredoc on a line that ends in `|`, and an end word written
  `<<$'EOF'` or `<<$"EOF"`
- a bad quote in a heredoc fed to a shell: the reader cannot read the call,
  and lets all of it through
- graphql at another path: `gh api /graphql`, or a server's `gh api
  https://HOST/api/graphql`
- `gh -R OWNER/REPO pr merge 5`, with `-R` before `pr`
- `gh repo sync`, which can move a fork's branch to its parent's
- a graphql mutation read from a file: `gh api graphql -F
  query=@merge.graphql`
- a `.claude/guards.json` that is a named pipe: the guard waits on it until
  the hook's timeout, and Claude Code then lets the call through
- commands you run yourself: it sees only the agent's Bash calls

And it refuses two correct forms:

- `git push` or `git push origin` from a branch of your own. Name the
  branch: `git push origin issue-42`.
- a branch the shell fills in that is not protected, such as `git push origin
  "$(git branch --show-current)"` on a branch of your own. Name it.

### Install by hand

Requires `python3` (3.9 or newer). No packages.

1. Copy [`guards/push_guard.py`](guards/push_guard.py) and
   [`guards/shellparse.py`](guards/shellparse.py), the shell reader it
   imports, to `.claude/hooks/` in your project. Both go in the same folder.
2. Add this hook entry to the project's `.claude/settings.json`. If the file
   already has a `PreToolUse` list (for `compose_guard`, say), add the item
   to it.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 \"$CLAUDE_PROJECT_DIR/.claude/hooks/push_guard.py\" || true",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

3. Commit the files, as for `compose_guard`, so every clone is guarded.

The `|| true` is there for the same reason as for `compose_guard`: a moved
file must not block every Bash call.

To guard every project on your machine at once, put both files in
`~/.claude/hooks/` and the same entry in `~/.claude/settings.json`, with
`python3 ~/.claude/hooks/push_guard.py || true` as the command.

### Configure (optional)

With no config the protected branches are `main` and `master`. A project can
add more in `.claude/guards.json`:

```json
{
  "push_guard": {
    "protected_branches": ["staging", "release"]
  }
}
```

- `protected_branches`: branch names, such as `staging`, to refuse a push to
  on top of `main` and `master`.

The list can only add: `main` and `master` stay protected whatever it says.
A config the guard cannot use (broken JSON, or a list that is not a list of
strings) is ignored, and the default still applies. The file is read from
`$CLAUDE_PROJECT_DIR`, as for `compose_guard`; both guards can share it,
each in its own section.

### Turn it off

As for `compose_guard`: delete its hook entry from `.claude/settings.json`,
or open `/hooks` in Claude Code. To push or merge yourself, run the command in
your own terminal.

## context_guard

### What it stops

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

It never blocks work because of its own trouble. If the input cannot be read,
if `shellparse.py` is not beside it, or if anything goes wrong inside the
guard, the call is allowed; the last two say why on stderr.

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
  other gaps that `push_guard`'s list names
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

### Install by hand

Requires `python3` (3.9 or newer). No packages.

1. Copy [`guards/context_guard.py`](guards/context_guard.py) and
   [`guards/shellparse.py`](guards/shellparse.py), the shell reader it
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

The `|| true` is there for the same reason as for `compose_guard`: a moved
file must not block every call.

To guard every project on your machine at once, put both files in
`~/.claude/hooks/` and the same entry in `~/.claude/settings.json`, with
`python3 ~/.claude/hooks/context_guard.py || true` as the command.

### Configure (optional)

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

### Exempt a folder, from a hook of your own (optional)

The hook above exempts no folder from the `write` rule. A hook of your own
that imports the guard can, in code, where a file the agent writes cannot
reach: `context_guard.refusal(hook, settings, scratchpads=..., memories=...)`
returns the rule and the reason a call is refused under, or `None`.

- `scratchpads`: folders that each hold `<project>/<session id>/scratchpad/`.
  [`claude_tmp`](guards/claude_tmp.py)'s `own_roots()` gives the ones Claude
  Code makes, under `$CLAUDE_CODE_TMPDIR`, `$TMPDIR` or `/tmp`. A `Write` in
  the session's own scratchpad passes up to `max_scratch` lines, an `Edit`
  up to `max_edit` lines of old and new text together.
- `memories`: folders that each hold `<project>/memory/`, such as
  `~/.claude/projects`. A `Write` of a new file there passes up to
  `max_memory` lines, an `Edit` up to `max_edit`. A `Write` over a file that
  exists is refused: it could drop a memory, and an `Edit` shows the change.

A write in an exempt folder is also at most 8,000 bytes, so one long line
does not pass where many short ones would not.

### Log each refusal (optional)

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

### Turn it off

As for `compose_guard`: delete its hook entry from `.claude/settings.json`,
or open `/hooks` in Claude Code. To make a refused read yourself, run the
command in your own terminal.

## memory_nudge

### What it stops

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

It never blocks a write because of its own trouble. If the input cannot be
read, the state file cannot be written, `shellparse.py` is not beside it,
or anything goes wrong inside the nudge, the write is allowed, with one line
on stderr. A denial it cannot remember is no denial, since it would deny
that file forever.

It denies for every session that loads it, a person's own Claude Code
session too: it does not know who is asking.

It does not catch everything. These are allowed today:

- a file written by a program, not a redirect or `tee`: `cp draft.md
  ~/.claude/projects/p/memory/a.md`, `python3 -c '...'`
- a relative path: `cd ~/.claude/projects/p/memory && echo x > a.md`
- a command inside a string another program runs: `bash -c 'echo x >
  ~/.claude/projects/p/memory/a.md'`, and the shell reader's other gaps that
  `push_guard`'s list names
- stderr into a memory file: `ls 2> ~/.claude/projects/p/memory/a.md`
- a `MultiEdit` or `NotebookEdit` of a memory file
- a memory folder under a `CLAUDE_CONFIG_DIR` other than `~/.claude`
- a `.claude/guards.json` that is a named pipe, as for `push_guard`
- a `BF_GUARDS_RULELOG` that is a named pipe: the denial is written, then
  the nudge waits on the log until the hook's timeout
- writes you make yourself: it sees only the agent's calls

### Install by hand

Requires `python3` (3.9 or newer). No packages.

1. Copy [`guards/memory_nudge.py`](guards/memory_nudge.py) and
   [`guards/shellparse.py`](guards/shellparse.py), the shell reader it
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

The `|| true` is there for the same reason as for `compose_guard`: a moved
file must not block every write.

Memories are kept per user, so the nudge fits every project at once: put both
files in `~/.claude/hooks/` and the same entry in `~/.claude/settings.json`,
with `python3 ~/.claude/hooks/memory_nudge.py || true` as the command.

### Configure (optional)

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

### Log each denial (optional)

With `BF_GUARDS_RULELOG` set to a file path, each denial appends one JSON
line to that file, as for `context_guard`:

```text
{"ts": "2026-01-02T12:00:00+00:00", "guard": "memory_nudge", "rule": "memory", "tool": "Write"}
```

The line is written after the answer. If it cannot be written, the nudge
says so on stderr and the answer stays as it was. Unset or empty, nothing is
written.

### Turn it off

As for `compose_guard`: delete its hook entry from `.claude/settings.json`,
or open `/hooks` in Claude Code. The denial says so too. To save one memory
without the question, put the marker line in it.

## Tests

```sh
python3 -m unittest discover -s tests
```

The tests also run the hook entry and the config example above exactly as
written, so the README cannot drift from the code.

## Licence

MIT, see [LICENSE](LICENSE).
