# buildforge-guards

> **Private draft.** Not released yet: names, layout and licence holder may still change.

Claude Code guards: hooks that stop an AI agent from hurting live systems or
wasting tokens. Each guard is one Python file, standard library only, with its
own tests.

| Guard | Stops |
|---|---|
| [`compose_guard`](guards/compose_guard.py) | `docker compose up`, `stop`, `docker run` and the like, where they would recreate or stop live containers |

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
  does not rename a fixed name. The file is read from the folder the session
  is in. A `cd` earlier in the same command is not followed, and a file the
  guard cannot read is allowed.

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

## Tests

```sh
python3 -m unittest discover -s tests
```

The tests also run the hook entry and the config example above exactly as
written, so the README cannot drift from the code.

## Licence

MIT, see [LICENSE](LICENSE).
