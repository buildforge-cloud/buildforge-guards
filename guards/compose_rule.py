"""Whether one docker command may run: compose_guard's rule, and the config that adds to it.

Not a hook. compose_guard.py imports it from its own folder, and it imports
compose_wrappers.py from there, so the three go together: copied without it,
compose_guard allows each call and warns the user on each one. Stdlib only.
compose_guard's page, docs/compose_guard.md, has the install steps.

⚠️ **A project that pins compose_guard pins this file beside it, with
`shared_checks.py update compose_rule <release>`, never by a copy or an edit
by hand**: the pin refuses a file that is not its release byte for byte, and
compose_guard's `__needs__` line refuses a lock without this file. The lock
never held it before 0.4.6, so the first update says where it lives:
`shared_checks.py update compose_rule <release> --from
https://github.com/buildforge-cloud/buildforge-guards.git --path guards/compose_rule.py
--into .claude/hooks`.

It reads the words after `docker` or `docker-compose`, as compose_guard's
judge() finds them: past docker's own options to the subcommand, and whether a
compose call is scoped by both a `-p` and a `-f`; then the lists in
`.claude/guards.json`, and the `container_name:` keys of a scoped stack's files.
"""

from __future__ import annotations

import codecs
import json
import re
from pathlib import Path

from compose_wrappers import options_width

__version__ = "0.4.6"
__needs__ = "compose_wrappers 0.4.5"

# Where a project tunes this guard, relative to its root.
CONFIG = Path(".claude") / "guards.json"
LISTS = ("protected_compose_files", "protected_containers")

# One piece of a compose file's line, read left to right: a `container_name`
# key and its name, a quoted string, a comment, or any other character.
# ⚠️ **The key counts where a key can start: at the line's start (block
# style), or just after a `{` or `,` (flow style, `web: {image: y,
# container_name: x}`, and JSON).** A key, quoted or not, and a name, quoted
# or not; a name ends at a space, a quote, `#`, `,` or `}`, none of which a
# container name can hold. A quoted string is taken whole first (a `\"`
# inside it too), so `command: "a, container_name: x"` names nothing, and a
# comment is a `#` at the line's start or after a space.
LINE_PIECE = re.compile(
    r"""(?:^|(?<=[{,]))\s*(["']?)container_name\1\s*:\s*(["']?)([^"'\s#,}]+)\2"""
    r"""|"(?:[^"\\]|\\.)*"|'[^']*'|(?:^|(?<=\s))\#.*|."""
)

# The compose subcommands that create, start, stop, freeze or remove running
# containers. `watch` starts the stack before it watches, and `rm` is here
# only with `-s` (see `stops`): without it, it removes stopped ones only.
DESTRUCTIVE_COMPOSE = {"up", "down", "start", "restart", "recreate", "create",
                       "stop", "kill", "run", "pause", "scale", "watch"}

# ⚠️ **Every compose subcommand, because the FIRST of these after `compose` is
# the one that runs**, and the words after it are its own: `docker compose exec
# web restart` restarts nothing on the host. A word that is none of these (the
# value of an option like `--env-file .env`) is passed over, so an option this
# file does not know cannot hide the `up` after it.
COMPOSE_SUBCOMMANDS = DESTRUCTIVE_COMPOSE | {
    "alpha", "attach", "bridge", "build", "commit", "config", "cp", "events", "exec",
    "export", "help", "images", "logs", "ls", "port", "ps", "publish", "pull", "push",
    "rm", "stats", "top", "unpause", "version", "viz", "volumes", "wait",
}
# compose's own options that take a value, besides `-p` and `-f`: skipped
# with it, so a profile named `build` is not read as the subcommand. From
# `docker compose --help`, and docker-compose 1.x for the hyphenated command.
COMPOSE_OPTIONS = {"--ansi", "--env-file", "--parallel", "--profile", "--progress",
                   "--project-directory", "--workdir", "-c", "--context", "-H", "--host",
                   "--log-level", "--tlscacert", "--tlscert", "--tlskey"}

# `docker <these>` and `docker container <these>` create a container. ⚠️ Not
# `start`: it starts a container that already exists and recreates nothing,
# and a stop, restore, start sequence must be able to finish.
DOCKER_CREATES = {"run", "create"}

# docker's own options before its subcommand that take a value (`docker --context prod compose up`).
DOCKER_OPTIONS = {"-c", "--context", "--config", "-H", "--host", "-l", "--log-level",
                  "--tlscacert", "--tlscert", "--tlskey"}


def load_config(project: str) -> dict[str, tuple[str, ...]]:
    """Each list in the `compose_guard` section of `<project>/.claude/guards.json`.

    ⚠️ **The lists only ADD refusals to the rule, and a config this cannot use
    is ignored, never fatal**: no file, not JSON, not an object, or a key that
    is not a list of strings all leave that list empty, so the rule below
    still holds. A typo in an optional file must not switch the guard off, and
    must never make it block work by itself. Bytes, so JSON's UTF-16 and
    UTF-32 are read too.
    """
    try:
        data = json.loads((Path(project) / CONFIG).read_bytes())
        section = data.get("compose_guard") if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 -- a config it cannot read is no config
        section = None
    if not isinstance(section, dict):
        section = {}
    lists = {}
    for key in LISTS:
        value = section.get(key)
        ok = isinstance(value, list) and all(isinstance(item, str) for item in value)
        lists[key] = tuple(value) if ok else ()
    return lists


def container_names(path: Path) -> set[str]:
    """Each `container_name:` a compose file sets, in block style, flow style
    or JSON (see LINE_PIECE); none if it cannot be read, since compose cannot
    start a stack from that file either.

    ⚠️ A regular file only: opening a named pipe waits for a writer that
    never comes, and a device like /dev/zero never ends. UTF-8, or UTF-16
    when the file starts with its byte order mark, as compose reads it too.
    """
    try:
        if not path.is_file():
            return set()
        with path.open("rb") as raw:
            utf16 = raw.read(2) in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
        with path.open(encoding="utf-16" if utf16 else "utf-8", errors="replace") as handle:
            return {match.group(3) for line in handle for match in LINE_PIECE.finditer(line)
                    if match.group(3)}
    except OSError:
        return set()


def protected(files: list[str], config: dict[str, tuple[str, ...]], cwd: str | None) -> str | None:
    """Why a scoped stack (`-p` and `-f`) still reaches a live container, or None.

    ⚠️ `-p` renames only what the file leaves unnamed: a file the config calls
    protected starts the live stack, and a fixed `container_name:` keeps its
    name under any project name.
    """
    for name in files:
        if Path(name).name in config.get("protected_compose_files", ()):
            return f"`docker compose -f {name}`: {CONFIG} lists {Path(name).name} as a protected compose file."
    names = set(config.get("protected_containers", ()))
    for name in files if names else ():
        clash = sorted(names & container_names(Path(cwd or ".") / name))
        if clash:
            return (
                f"`docker compose -f {name}` sets container_name: {clash[0]}, which {CONFIG} "
                "lists as protected, and `-p` does not rename a fixed name. Give the local "
                "file's services another container_name, or none."
            )
    return None


def judge_docker(words: list[str], config: dict[str, tuple[str, ...]], cwd: str | None) -> str | None:
    """`docker <words>`: past docker's own options to its subcommand, and past
    each word the shell fills in (`$OPTS`), which may be options or no word."""
    name: list[str] = []
    index = 0
    while index < len(words) and name in ([], ["container"]):
        if width := options_width(words[index:index + 2], DOCKER_OPTIONS):
            index += width
            continue
        if not words[index].startswith("$"):
            name.append(words[index])
        index += 1
    if name == ["compose"]:
        return judge_compose(words[index:], config, cwd)
    if name and name[-1] in DOCKER_CREATES:
        return f"`docker {' '.join(name)}` creates a container on a machine that may run live ones."
    return None


def stack_option(word: str) -> tuple[str | None, str | None]:
    """(`-p` or `-f`, and its value) for each way compose takes them: `-p x`,
    `-px`, `-p=x`, `--project-name x` and `--project-name=x`. The value is
    None when it is the next word, and the option None for any other word."""
    for short, long in (("-p", "--project-name"), ("-f", "--file")):
        if word in (short, long):
            return short, None
        if word.startswith(long + "="):
            return short, word[len(long) + 1:]
        if word.startswith(short) and not word.startswith("--"):
            value = word[len(short):]
            return short, value[1:] if value.startswith("=") else value
    return None, None


def stops(args: list[str]) -> bool:
    """`rm -s`, `rm --stop` or `--stop=true`, or an `s` among short options
    (`rm -fsv`). `--stop=false` (or `0`, `f`) stops nothing."""
    return any(arg == "--stop"
               or (arg.startswith("--stop=") and arg[len("--stop="):].lower() not in {"false", "0", "f"})
               or (arg.startswith("-") and not arg.startswith("--") and "s" in arg)
               for arg in args)


def judge_compose(words: list[str], config: dict[str, tuple[str, ...]], cwd: str | None) -> str | None:
    """`docker compose <words>`, or `docker-compose <words>`.

    ⚠️ **`-p` and `-f` scope the stack only BEFORE the subcommand.** After it
    they mean other things: `run -p` publishes a port, `rm -f` forces, `logs
    -f` follows, and after `run <service>` every word is the container's own
    command. Read anywhere, `docker compose -p shop rm -s -f` looked scoped.
    """
    project = ""
    files: list[str] = []
    subcommand = None
    index = 0
    while index < len(words):
        word = words[index]
        index += 1
        if word in COMPOSE_SUBCOMMANDS:
            subcommand = word
            break
        if word in COMPOSE_OPTIONS:
            index += 1  # and its value
            continue
        option, value = stack_option(word)
        if option is None:
            continue  # one of compose's own flags, or a word it does not know
        if value is None:
            value = words[index] if index < len(words) else ""
            index += 1
        # ⚠️ An EMPTY name scopes nothing: with `-p ''` compose falls back to
        # the folder's own project name, which is the live stack's.
        if option == "-p":
            project = value  # the last one wins, as in compose
        elif value:
            files.append(value)

    if subcommand == "rm" and stops(words[index:]):
        shown = "rm -s"
    elif subcommand in DESTRUCTIVE_COMPOSE:
        shown = subcommand
    else:
        return None
    # ⚠️ BOTH, not either. A `-p` alone still reads the real
    # `docker-compose.yml`, whose `container_name:` keys are absolute and
    # ignore the project name entirely -- so the rename buys nothing and the
    # collision happens anyway.
    if project and files:
        return protected(files, config, cwd)
    return (
        f"`docker compose {shown}` without BOTH `-p <name>-localtest` and "
        f"`-f docker-compose.local.yml` before `{subcommand}`."
    )
