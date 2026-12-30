# buildforge-guards

Claude Code guards: hooks that stop an AI agent from hurting live systems or
wasting tokens, and a nudge that asks it to turn a lesson into code. Each
guard is a Python file, standard library only, with its own tests. Each has
a page: what it stops, how to install it, configure it and turn it off.

| Guard | Stops |
|---|---|
| [`compose_guard`](docs/compose_guard.md) | `docker compose up`, `stop`, `docker run` and the like, where they would recreate or stop live containers |
| [`push_guard`](docs/push_guard.md) | `git push` to `main`, `master` or a branch you list, `gh pr merge`, and `gh api` calls that merge or write a branch |
| [`context_guard`](docs/context_guard.md) | the reads and writes that fill a session's context: a whole PR diff, a long file or source read, an image, a long program typed into a call, file text written in the chat |
| [`memory_nudge`](docs/memory_nudge.md) | the first write of each memory in a session, once, to ask whether a gate in code (a test, a hook, a check) could do the memory's job instead |

[`shellparse`](guards/shellparse.py), [`compose_wrappers`](guards/compose_wrappers.py),
[`compose_rule`](guards/compose_rule.py) and [`claude_tmp`](guards/claude_tmp.py)
are no guards. `shellparse` is the shell reader `push_guard`, `context_guard` and `memory_nudge` import to read
a Bash call as the commands it runs; copy it beside them. `compose_wrappers`
is `compose_guard`'s reader of the commands that run another (`sudo`, `env`,
`timeout`, a shell's `-c`), and `compose_rule` its rule for one docker command;
copy both beside `compose_guard`. `claude_tmp` finds where Claude Code keeps a
session's scratchpad, for a hook of your own that exempts it from
`context_guard`'s `write` rule.

## Install

Requires `python3` (3.9 or newer). No packages.

With the plugin, in Claude Code:

```text
/plugin marketplace add buildforge-cloud/buildforge-guards
/plugin install buildforge-guards@buildforge-guards
```

It wires `compose_guard`, `push_guard` and `memory_nudge`, for you in every
project you open. `context_guard` is not in it: in a session that writes its
own code it refuses every `Write` and `Edit`, so it is installed by hand, in
the project that wants it. If you wired a guard by hand before, delete its hook entry when you
install the plugin, or it runs twice on each call.

By hand: copy the guard files to `.claude/hooks/` in your project, with
`shellparse.py`, `compose_wrappers.py` and `compose_rule.py` beside them, and
their hook entries from
[`examples/settings.json`](examples/settings.json) into the project's
`.claude/settings.json`. Each guard's page has the steps.

Every guard fails open: its own trouble lets the call through. The pack comes
as is, with no warranty.

## Tests

```sh
python3 -m unittest discover -s tests
```

The tests also run each page's hook entry and config example, the plugin's
hook commands and `examples/settings.json` exactly as written, so the docs
cannot drift from the code.

## Licence

MIT, see [LICENSE](LICENSE).
