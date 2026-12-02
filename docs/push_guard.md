# push_guard

Refuses `git push` to `main`, `master` or a branch you list, `gh pr merge`,
and `gh api` calls that merge or write a branch. Part of
[buildforge-guards](../README.md).

## What it stops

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

## Install with the plugin

Requires `python3` (3.9 or newer) on the `PATH`. In Claude Code:

```text
/plugin marketplace add buildforge-cloud/buildforge-guards
/plugin install buildforge-guards@buildforge-guards
```

The plugin wires this guard, [`compose_guard`](compose_guard.md) and
[`memory_nudge`](memory_nudge.md) together, with `shellparse.py` beside them,
for you in every project you open, as [`compose_guard`'s
page](compose_guard.md#install-with-the-plugin) says.

If you wired a guard by hand before, delete its hook entry when you
install the plugin, or it runs twice on each call.

## Install by hand

Requires `python3` (3.9 or newer). No packages.

1. Copy [`guards/push_guard.py`](../guards/push_guard.py) and
   [`guards/shellparse.py`](../guards/shellparse.py), the shell reader it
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

The `|| true` is there for the same reason as for [`compose_guard`](compose_guard.md#fails-open): a moved
file must not block every Bash call.

To guard every project on your machine at once, put both files in
`~/.claude/hooks/` and the same entry in `~/.claude/settings.json`, with
`python3 ~/.claude/hooks/push_guard.py || true` as the command.

## Configure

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

## Fails open

It never blocks work because of its own trouble. If the input cannot be read,
if `shellparse.py` is not beside it, or if anything goes wrong inside the
guard, the command is allowed; the last two say why on stderr. A hook command
that ends in `|| true` keeps a missing guard file from blocking every call.

The guard comes as is, with no warranty: see the [licence](../LICENSE).

## Turn it off

- With the plugin: `/plugin disable buildforge-guards@buildforge-guards`.
  That turns off every guard the plugin wires; to keep the others, install
  them by hand.
- By hand: delete its hook entry from `.claude/settings.json`, or open
  `/hooks` in Claude Code, as for [`compose_guard`](compose_guard.md#turn-it-off).

To push or merge yourself, run the command in your own terminal.
