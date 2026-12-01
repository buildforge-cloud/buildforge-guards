# buildforge-guards

> **Private draft.** Not released yet: names, layout and licence holder may still change.

Claude Code guards: hooks that stop an AI agent from hurting live systems or
wasting tokens. Each guard is one Python file, standard library only, with its
own tests.

| Guard | Stops |
|---|---|
| [`compose_guard`](guards/compose_guard.py) | `docker compose up`, `stop`, `docker run` and the like, where they would recreate or stop live containers |
| [`push_guard`](guards/push_guard.py) | `git push` to `main`, `master` or a branch you list, `gh pr merge`, and `gh api` calls that merge or write a branch |

[`shellparse`](guards/shellparse.py) is no guard: it is the shell reader
`push_guard` imports to read a Bash call as the commands it runs. Copy it
beside `push_guard.py`.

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
  `env -S '...'`, a Python subprocess, a `make` target
- a push inside `"$(...)"` or backticks within double quotes, as in `echo
  "$(git push origin main)"`
- a push behind a program the list above does not name, such as `doas`,
  `ionice`, `chrt` or `flock`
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

## Tests

```sh
python3 -m unittest discover -s tests
```

The tests also run the hook entry and the config example above exactly as
written, so the README cannot drift from the code.

## Licence

MIT, see [LICENSE](LICENSE).
