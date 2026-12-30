# compose_guard

Refuses `docker compose up`, `stop`, `docker run` and the like, where they
would recreate or stop live containers. Part of
[buildforge-guards](../README.md).

## What it stops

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
  `echo hi; docker compose up`, `if docker compose up; then ...`, `echo x |&
  docker compose up`, `(cd app)&&docker compose up` with no space, or on a
  later line of a multi-line call; in a process
  substitution, `<(...)` or `>(...)`; or behind a redirect written first,
  as in `>| log docker compose up -d` or `&>> log docker compose up -d`
- the same command behind `VAR=x` or a program that runs it, with that
  program's own options: `sudo`, `doas`, `env` (and the words of an `env -S
  '...'` string), `timeout`, `nice`, `nohup`, `setsid`, `stdbuf`, `command`,
  `coproc`, `exec`, `time`, `xargs` and `watch -x`, and after find's `-exec`,
  `-execdir`, `-ok` or `-okdir`, wherever it stands among find's tests
  (after `!`, inside `\( \)`, after an earlier `-exec ... \;`)
- the same command in a string a shell runs: `bash -c '...'` (and `sh`, `zsh`,
  `dash`, `ksh`), `eval '...'`, `su -c '...'` or `watch '...'`, and in a heredoc
  fed to a shell or to a program that starts one: `bash <<EOF`, `sudo bash
  <<EOF`, `su - deploy <<EOF`, `sudo -i <<EOF`, `doas -s <<EOF`, or piped
  into one, as in `cat <<EOF | bash`, the `bash` on the line after the
  heredoc too; and in a here-string fed to one: `bash <<< '...'`
- the same command in backticks or in a `$(...)`, in double quotes and as a
  variable's value too, and one with such a part among its own words:
  `docker compose $(cat opts) up`
- the same command behind or among words the shell fills in, since they may be
  a wrapper, options or nothing: `$SUDO docker compose up`, `docker $OPTS
  compose up`, `docker compose -p x ${FILE:+-f $FILE} up`; and past options
  after such a word, when sudo has them (`$SUDO -E docker compose up`) or the
  wrapper named before it has (`nice $OPTS -n 5 docker compose up`). What such
  a word runs as a shell or a find is read too: `$SHELL -c '...'`, `$FIND .
  -exec docker compose up \;`
- the same command written with a brace expansion, which bash, zsh and ksh
  write out first: `{sudo,docker} compose up`, `docker compose {up,-d}`,
  `$SUDO{,} docker compose up`
- a call that bash and sh read in two ways, when one of the two would run
  such a command: which shell reads the call is not known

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
- text that only mentions the command: a commit message, a heredoc body
  that no shell reads (`bash x.sh && git commit -F - <<EOF`: that shell has
  ended), one in a `$(...)` whose last line is `EOF)` too, a quoted string, a
  comment, a `grep` pattern

A denial tells the agent why, and gives it the scoped command that would work.

It does not catch everything. These are allowed today:

- `-p` and `-f` naming your real compose file (`-p x -f docker-compose.yml`),
  unless `.claude/guards.json` lists that file (see below), and with a
  variable or a `$(...)` that turns out empty: `docker compose -p "$NAME" -f
  "$FILE" up -d`
- `docker stop`, `docker kill`, `docker restart` and `docker rm -f` on a
  container by name: outside compose, only `run` and `create` are guarded
- a command behind a program the list above does not name, such as
  `runuser`, `ionice` or `flock`
- a command inside a string another program runs, such as `ssh host '...'`,
  a script file, text piped into a shell (`echo '...' | bash`), or a `$(...)`
  or backticks in a heredoc body that no shell reads (bash runs them as it
  fills the body in)
- a command behind a variable that holds docker itself (`$DOCKER compose up`)
  or a wrapper whose options sudo does not read the same way (`$NICE -n 5`),
  and what a heredoc feeds to a shell that a variable starts, as `$SHELL <<EOF`
  or `$SUDO -i <<EOF`
- a command written with braces that give over 5,000 characters in one word, or
  after braces that gave 100,000 in one call: the guard reads those as written
- in sh alone, a command after a heredoc whose body holds a `$(...)` or
  backticks with the heredoc's own end word on a line in them, when the
  command's line cannot be read alone: sh reads on past that line, and the
  guard ends the body there, as bash does
- a command after a heredoc whose end word is a `$(...)` that bash writes out
  another way, as `<<$( x)`, which `$(x)` ends, when the command's line cannot
  be read alone: the guard does not find the end of the body
- commands you run yourself: it sees only the agent's Bash calls

And it denies seven harmless forms:

- `-p` and `-f` after the subcommand, as in `docker compose up -d -p x -f
  local.yml`. Compose accepts that, but after the subcommand `-p` and `-f` can
  mean other things (`run -p` publishes a port, `rm -f` forces), so the guard
  reads them only before it. Write them first.
- `docker compose --dry-run up`, which changes nothing.
- a heredoc whose body names such a command, on a line that runs a shell
  which does not read it as commands, as in `bash script.sh <<EOF` or `cat
  <<A >notes; bash <<B`: the guard reads a heredoc's body when a shell runs
  in its own pipeline or later on its line, where a file it wrote may be run.
  With a `( )`, a loop, an `if` or a `&` on that line, an earlier shell counts
  too.
- such a command as plain words after an unquoted `$(...)` or `$((...))`, as in
  `echo $(date) docker compose up -d`: put the words in quotes.
- such a command after a variable that holds another program, as in `$SSH
  docker compose up -d`: the guard does not know what it holds. Put the command
  in quotes: `$SSH 'docker compose up -d'`.
- a heredoc in a `$(...)` that closes on the same line, `echo $(cat <<EOF)`,
  with such a command in the lines after it: bash takes them for its body, sh
  runs them.
- a call with a quote or a heredoc that never ends, or whose end the guard
  cannot find, when one of its lines is such a command by itself. The guard
  cannot tell there what is text, and bash runs the lines before a broken one.

## Install with the plugin

Requires `python3` (3.9 or newer) on the `PATH`. In Claude Code:

```text
/plugin marketplace add buildforge-cloud/buildforge-guards
/plugin install buildforge-guards@buildforge-guards
```

The plugin wires this guard, [`push_guard`](push_guard.md) and
[`memory_nudge`](memory_nudge.md) together, for you in every project you
open. To keep it to one project, add the marketplace as above, then run
this in a terminal, in that project's folder:
`claude plugin install buildforge-guards@buildforge-guards --scope project`.
It turns the plugin on in that project's `.claude/settings.json` only. The
config below works the same either way.

If you wired a guard by hand before, delete its hook entry when you
install the plugin, or it runs twice on each call.

## Install by hand

Requires `python3` (3.8 or newer) for this guard alone. No packages. The
other guards, and so the plugin and `examples/settings.json`, need 3.9.

1. Copy [`guards/compose_guard.py`](../guards/compose_guard.py) and the two
   files it imports, [`guards/compose_wrappers.py`](../guards/compose_wrappers.py)
   (its wrapper reader) and [`guards/compose_rule.py`](../guards/compose_rule.py)
   (its rule for one docker command), to `.claude/hooks/` in your project.
   All three go in the same folder: without one of the two, or beside one it
   cannot import, the guard allows every call and warns you on each one.

   A project that pins the files at a release, as one made from the
   Buildforge Kit does, takes each new release with `python3
   scripts/shared_checks.py update compose_guard <release>`, `update
   compose_wrappers <release>` and `update compose_rule <release>`, never by
   a copy or an edit by hand: the pin refuses a file that is not its release
   byte for byte. compose_guard declares
   `__needs__ = "compose_wrappers 0.4.5, compose_rule 0.4.6"`, so the pin
   refuses a lock that holds it without them. A lock from before
   compose_guard 0.4.5 has never held compose_wrappers, nor one from before
   0.4.6 compose_rule, so the first update of each says where the file lives:

   ```sh
   python3 scripts/shared_checks.py update compose_wrappers <release> --from https://github.com/buildforge-cloud/buildforge-guards.git --path guards/compose_wrappers.py --into .claude/hooks
   python3 scripts/shared_checks.py update compose_rule <release> --from https://github.com/buildforge-cloud/buildforge-guards.git --path guards/compose_rule.py --into .claude/hooks
   ```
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

3. Commit the three files and the settings, so every clone of the project is guarded and not only
   yours. Use `.claude/settings.json`, not `.claude/settings.local.json`,
   which is usually git-ignored.

The `|| true` is there on purpose. If the file is ever moved, `python3` exits
with code 2, and Claude Code treats exit 2 from a `PreToolUse` hook as "block
this call", which would block every Bash call. With `|| true` a missing guard
lets commands through instead.

To guard every project on your machine at once, put the three files in
`~/.claude/hooks/` and the same entry in `~/.claude/settings.json`, with
`python3 ~/.claude/hooks/compose_guard.py || true` as the command.

## Configure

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

## Fails open

It never blocks work because of its own trouble. If the input cannot be read,
or anything goes wrong inside the guard, the command is allowed. So is a
command nested more than 8 deep in `bash -c`, `eval`, `su -c` or `watch`
strings, heredocs fed to a shell, or commands that `watch -x` or find's
`-exec` run. A call it cannot read to its end is read as far as it goes, then
line by line, and denied only for such a command it finds there.

Each hook command, the plugin's too, ends in `|| true`, so a guard file that
is gone lets every call through. Without it, `python3` exits 2 on a missing
file, which Claude Code reads as "block this call".

The guard comes as is, with no warranty: see the [licence](../LICENSE).

## Turn it off

- With the plugin: `/plugin disable buildforge-guards@buildforge-guards`, or
  `/plugin uninstall` to remove it. That turns off every guard the plugin
  wires: a plugin's hooks cannot be turned off one at a time. To keep the
  others, disable the plugin and install them by hand.
- By hand, for good: delete the hook entry from `.claude/settings.json`, and
  the file if you like.
- By hand, for a while: open `/hooks` in Claude Code to see and remove it, or
  set `"disableAllHooks": true` in `.claude/settings.local.json`. That turns
  off **every** hook in the project, not only this one.

To run a command it denies, run it yourself in your own terminal. The guard
only sees commands the agent runs.
