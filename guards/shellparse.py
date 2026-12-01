"""Read one Bash call as the simple commands it runs.

Not a hook: the shell reader a guard imports, so each guard does not write
its own. Stdlib only. Copy it into the same folder as the guard that
imports it (README.md).

    found = split(plain(command))       # [(words, inputs, outputs, piped, heredoc)]
    for words, *_ in found:
        run = unwrapped(after_keywords(words))   # the program, past `if`, `sudo` ...

## What it reads

- Each simple command of a chain (`&&`, `||`, `;`, `|`, `&`, a new line),
  each one's words with a quoted string as one word.
- Redirections as files, not words: what `<` reads, and what `>` writes
  unless it is a terminal or another fd (`2>`).
- A comment is cut to its line end. A heredoc's body is text and is cut out,
  unless the line feeds it to a shell (`bash`, `sh`, `zsh`, `dash`, `ksh`,
  behind a wrapper too: `sudo bash <<EOF`), which runs it as commands. The
  body ends where bash ends it, also for a quoted end word (`<<\\EOF`,
  `<<E'OF'`).
- A backslash at a line's end joins the next line to it, as bash does.
- The program behind `VAR=val` and the WRAPPERS, with their options, and
  behind the shell words a command may follow (`if`, `then`, `!`, `{`, `time`).
- git's verb, past git's own options and their values (git_verb(), GIT_TAKES).

## What it does not read

A string another program runs (`bash -c '...'`, `env -S '...'`, `ssh host
'...'`), a `$(...)` or a backtick, a script file, a shell function or alias,
a wrapper WRAPPERS does not name (`doas`, `ionice`, `chrt`, `flock`). A guard that
needs one of those reads it itself.

A bad quote raises ValueError from split(): bash refuses such a call too, so
a guard allows it.
"""

from __future__ import annotations

import os
import re
import shlex

__version__ = "0.4.0"

OPERATORS = "();<>|&\n"  # shlex's own set and the new line
WORD_START = " \t\n;&|()<>"  # after one of these (or at the start) a new word begins
TO_FILE = {">", ">>", ">|", "&>", "&>>"}  # stdout into a file, with no fd or fd 1
TERMINALS = {"/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/1", "/dev/fd/2", "/proc/self/fd/1",
             "/proc/self/fd/2"}  # no file: the output still reaches you
PIPES = {"|", "|&"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}  # a heredoc fed to one of these is commands
FD = re.compile(r"\d+(?=[<>])")  # the 2 of 2>: shlex splits it off, so it gets MARK first
MARK = "\x00"  # a word that starts with it is the fd of the redirection after it
# A heredoc's end word, quoted in any part (<<'EOF', <<\EOF, <<E'OF', <<"E\"F"):
# end_word() reads it as bash does.
HEREDOC = re.compile(r"<<-?\s*((?:\\.|'[^'\n]*'|\"(?:\\.|[^\"\\\n])*\"|[^\s'\"\\<>|&;()])+)")
DOUBLE_QUOTE_ESCAPES = "$`\"\\"  # in "...", a backslash goes only before one of these
ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")  # a VAR=val word in front of a command
# A wrapper that runs the command after it: (its options that take the next word, the
# words it takes after its options, such as timeout's duration).
WRAPPERS = {
    "env": (("-u", "--unset", "-C", "--chdir", "-S", "--split-string"), 0),
    "timeout": (("-s", "--signal", "-k", "--kill-after"), 1),
    "nice": (("-n", "--adjustment"), 0),
    "exec": (("-a",), 0),
    "command": ((), 0),
    "nohup": ((), 0),
    "setsid": ((), 0),
    "stdbuf": (("-i", "--input", "-o", "--output", "-e", "--error"), 0),
    "sudo": (("-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt", "-C", "--close-from",
              "-D", "--chdir", "-r", "--role", "-t", "--type", "-T", "--command-timeout", "-U", "--other-user"), 0),
    "xargs": (("-a", "--arg-file", "-d", "--delimiter", "-E", "-I", "-L", "--max-lines", "-n", "--max-args",
               "-P", "--max-procs", "-s", "--max-chars", "--process-slot-var"), 0),
    "uv run": (("--with", "-w", "--with-editable", "--with-requirements", "--python", "-p", "--project",
                "--directory", "--package", "--extra", "--group", "--env-file", "--index", "--default-index",
                "--index-url", "-i", "--extra-index-url", "--find-links", "-f"), 0),
}
KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "time"}  # a command may follow one
# git's own options that take the next word, before its verb: one table for every guard that reads git
GIT_TAKES = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source"}


def line_end(command, at):
    """Where the line that holds `at` ends: its newline, or the command's end."""
    stop = command.find("\n", at)
    return len(command) if stop < 0 else stop


def end_word(word):
    """A heredoc's end word as bash reads it, its quotes removed: in '...' every
    character is kept as it is; in "..." a backslash goes only before $ ` " and \\;
    outside quotes a backslash goes and the character after it stays. The word
    is one HEREDOC matched, so each quote it opens it closes."""
    out, at = [], 0
    while at < len(word):
        char = word[at]
        if char == "'":
            stop = word.index("'", at + 1)
            out.append(word[at + 1:stop])
            at = stop + 1
        elif char == '"':
            at += 1
            while word[at] != '"':
                escaped = word[at] == "\\" and word[at + 1] in DOUBLE_QUOTE_ESCAPES
                out.append(word[at + 1] if escaped else word[at])
                at += 2 if escaped else 1
            at += 1
        elif char == "\\":
            out.append(word[at + 1:at + 2])
            at += 2
        else:
            out.append(char)
            at += 1
    return "".join(out)


def skip_bodies(command, at, ends, sizes):
    """The place after the heredoc bodies that start at `at`, one per end word. A body
    ends at a line that is its word alone (tabs around it too, for <<-); sizes gets each
    body's lines (with no end line: all lines to the command's end)."""
    for end in ends:
        sizes.append(0)
        while at < len(command):
            stop = line_end(command, at)
            line, at = command[at:stop], stop + 1
            if line.strip() == end:
                break
            sizes[-1] += 1
    return at


def fed_to_shell(line):
    """True when the line runs a shell, which reads its heredoc as commands; behind a
    wrapper (sudo bash) or a shell word (if bash) too."""
    runs_of = (unwrapped(after_keywords(words)) for words, *_ in split(line))
    return any(run and os.path.basename(run[0]) in SHELLS for run in runs_of)


def plain(command, bodies=None):
    """The command as shlex should read it. Outside quotes: a comment (a # that starts
    a word) is cut to its line's end; a heredoc's body is cut out, unless its line runs
    bash or sh; a newline after a line-ending | is a space; the fd of 2> gets MARK.
    A << in quotes or in (( )) starts no heredoc, nor does a <<< here-string. bodies,
    when given, gets (line, the most lines of a body cut out after it) per such line."""
    out, quote, arith, ends, at, line_start, prev = [], None, 0, [], 0, 0, "\n"
    while at < len(command):
        char, take, heredoc = command[at], 1, None
        if quote is not None:
            take = 2 if char == "\\" and quote == '"' else 1
            quote = None if char == quote else quote
        elif command.startswith("\\\n", at):  # a line continuation: bash drops both
            at += 2
            continue
        elif char == "\\":
            take = 2
        elif char in "'\"":
            quote = char
        elif char == "#" and prev in WORD_START:
            at = line_end(command, at)
            continue
        elif command.startswith("<<<", at):
            take = 3
        elif command.startswith("((", at):
            arith, take = arith + 1, 2
        elif arith and command.startswith("))", at):
            arith, take = arith - 1, 2
        elif not arith and (heredoc := HEREDOC.match(command, at)):
            ends.append(end_word(heredoc[1]))
            take = heredoc.end() - at
        elif char.isdigit() and prev in WORD_START and (fd := FD.match(command, at)):
            out.append(MARK)
            take = fd.end() - at
        elif char == "\n":
            line = "".join(out[line_start:])
            if line.rstrip().rstrip("&").endswith("|"):
                out.append(" ")
                at, prev = at + 1, " "
                continue
            out.append("\n")
            at, prev = at + 1, "\n"
            if ends and not fed_to_shell(line):
                sizes = []
                at = skip_bodies(command, at, ends, sizes)
                if bodies is not None:
                    bodies.append((line, max(sizes)))
            ends, line_start = [], len(out)
            continue
        out.append(command[at:at + take])
        prev = command[at + take - 1]
        at += take
    return "".join(out)


def split(text):
    """Each simple command of plain text as (words, inputs, outputs, piped, heredoc): its
    words; the files a `<` reads; the files its output goes to (not a terminal); True when
    it pipes into the next; True when a << heredoc feeds it. A bad quote raises ValueError."""
    lexer = shlex.shlex(text, posix=True, punctuation_chars=OPERATORS)
    lexer.whitespace = " \t\r"
    lexer.whitespace_split = True
    lexer.commenters = ""
    found, words, inputs, outputs, redirect, heredoc = [], [], [], [], None, False
    for token in lexer:
        if redirect is not None:
            op, fd = redirect
            heredoc = heredoc or op == "<<"
            if op == "<":
                inputs.append(token)
            elif op in TO_FILE and fd in (None, MARK + "1") and token not in TERMINALS:
                outputs.append(token)
            redirect = None
        elif not set(token) <= set(OPERATORS):
            words.append(token)
        elif ("<" in token or ">" in token) and "(" not in token:
            redirect = (token, words.pop() if words and words[-1].startswith(MARK) else None)
        else:
            found.append((words, inputs, outputs, token in PIPES, heredoc))
            words, inputs, outputs = [], [], []
            heredoc = False
    found.append((words, inputs, outputs, False, heredoc))
    return [part for part in found if part[0]]


def runs(words, command):
    """True when the words hold the command's words in a row."""
    return any(words[at:at + len(command)] == command for at in range(len(words)))


def unwrapped(words):
    """The words from the program run on: leading VAR=val words and WRAPPERS, with their
    options and the words they take, skipped."""
    at = 0
    while at < len(words):
        name = os.path.basename(words[at])
        if ASSIGN.match(words[at]):
            at += 1
            continue
        if name == "uv" and words[at + 1:at + 2] == ["run"]:
            name, at = "uv run", at + 1
        if name not in WRAPPERS:
            break
        takes, positional = WRAPPERS[name]
        at += 1
        while at < len(words) and words[at].startswith("-"):
            at += 2 if words[at] in takes else 1
        at += positional
    return words[at:]


def git_verb(words):
    """The words from git's verb on, past its own options (-C <dir>, -c <k=v>, --namespace <x>,
    --no-pager): words is what follows `git`."""
    at = 0
    while at < len(words) and words[at].startswith("-"):
        at += 2 if words[at] in GIT_TAKES else 1
    return words[at:]


def after_keywords(words):
    """The words after the shell words a command may follow (if, then, do, !, {, time -p ...)."""
    at = 0
    while at < len(words) and words[at] in KEYWORDS:
        at += 2 if words[at:at + 2] == ["time", "-p"] else 1
    return words[at:]
