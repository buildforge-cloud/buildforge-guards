#!/usr/bin/env python3
"""Ask real shells whether a call runs docker: test_compose_guard_corpus.py by hand.

    python3 tests/ask_shells.py

Run it when the corpus test names calls that the last release refused and this
copy allows. It takes each to bash and to dash, prints those that run a docker
command the guard denies, and records the others in compose_guard_harmless.json,
where the test looks. A printed one is a hole: fix the guard, and run this again.

⚠️ **No docker runs, and no call reaches this machine.** Each runs in a folder
made for it: two shells, a few tools, and a `docker` that only writes down its
words. That folder is the root of namespaces of its own (`unshare`), with no
network, no other process and nothing of yours in it, read-only but for a
scratch folder. If one of those cannot be had, nothing is run.

⚠️ **Every variable is unset there**, so a call that is live only with one set
(`${X:+docker} compose up`) is taken for harmless: read what is newly recorded.

Linux only, with bash, dash and unshare. CI does not run it: the calls are
made at random, and a runner may forbid user namespaces.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_compose_guard_corpus as corpus  # noqa: E402

TOOLS = ("bash", "dash", "cat", "env", "timeout", "nice", "nohup", "setsid", "xargs", "find", "ls", "mkdir", "mktemp",
         "sleep", "true")
COPIES = {"sh": "dash", "zsh": "bash", "ksh": "bash"}
# ⚠️ A wrapper that fails on its options, or is not there, runs no docker, and
# the call looks harmless. So each of these goes on to the first word that is a
# program here, past its options and their values. With none left sudo and doas
# read their input as a shell, as `sudo -i` does. That errs toward running: a
# LIVE behind `doas -C`, which only checks a config, or `su -c x <<A` may be text.
TO_ITS_PROGRAM = '#!/bin/bash\nwhile [ $# -gt 0 ] && ! [ -f "/bin/${1##*/}" ]%s; do shift; done\n'
STUBS = {
    # One file a run, named after the call's folder: its name and words, each ended by a NUL.
    **dict.fromkeys(("docker", "docker-compose"),
                    "#!/bin/bash\nprintf '%s\\0' \"${0##*/}\" \"$@\" > \"$(/bin/mktemp /log/${PWD##*/}.XXXXXXXX)\"\n"),
    **dict.fromkeys(("sudo", "doas"), TO_ITS_PROGRAM % "" + '[ $# -gt 0 ] || exec /bin/sh\n"$@"\n'),
    **dict.fromkeys(("stdbuf", "time"), TO_ITS_PROGRAM % "" + '"$@"\n'),
    # watch runs its words joined, or the one string they are.
    "watch": TO_ITS_PROGRAM % ' && [[ $1 != *" "* ]]' + '/bin/sh -c "$*"\n',
    "su": '#!/bin/bash\nfor word; do\n  word=${word#--*command=}; word=${word#-c}\n'
          '  [[ $word != *" "* ]] || /bin/sh -c "$word"\ndone\nexec /bin/sh\n',
    **dict.fromkeys(("git", "gh", "grep", "python3"), "#!/bin/bash\n:\n"),
}
PROGRAMS = {*TOOLS, *COPIES, *STUBS}
UP = corpus.UP
# Do the shells and the stubs work at all? An empty answer would look harmless.
RUN = (f"{UP} -d", "docker-" + "compose up -d", f"sudo -u root {UP}", f"sudo -E -- {UP}", f"sudo -i <<A\n{UP}\nA", f"doas -u me {UP}",
       f"stdbuf -oL {UP}", f"/usr/bin/time -f x {UP}", f"watch -n 5 '{UP}'", f"watch {UP}", f"su - me -c '{UP}'",
       f"su -c'{UP}'", f"su me <<A\n{UP}\nA", f"zsh -c '{UP}'", f"ksh <<<'{UP}'", f"env -u A timeout -k 1 2 nice -n 5 {UP}",
       f"ls | xargs {UP}", f"find / -maxdepth 0 -exec {UP} \\;", f"nohup setsid {UP}")
RUN_NOTHING = (f"echo '{UP}'", f"sudo -u root echo '{UP}'", "docker compose ps", "docker-" + "compose ps", f"su -c 'echo {UP}'",
               f"watch 'echo {UP}'", f"cat <<A\n{UP}\nA")
# As each shell is asked. The last one takes any command it does not have for one
# that did its work, so a `&&` after a word cut in two hides nothing.
SHELLS = {"bash": "bash", "dash": "dash", "bash, each command known": "bash"}
KNOWN = "command_not_found_handle() { return 0; }\n"
DRIVER = r"""#!/bin/bash
[ -e /this-is-the-jail ] && [ ! -e /home ] && [ ! -e /etc ] || exit 9
ulimit -f 2000 -v 2000000
for call in /calls/*; do
  /bin/mkdir -p /w/${call##*/}; cd /w/${call##*/}
  IFS= read -r -d '' text < $call
  BASH_ENV=$2 PATH=/bin /bin/timeout -k 1 3 "/bin/$1" -c "$text" </dev/empty >/dev/out 2>&1
  cd /
done
/bin/sleep 0.3
"""


def build(jail: Path) -> None:
    """The folder the calls see as `/`."""
    for name in ("bin", "calls", "log", "w", "dev", "tmp", "proc"):
        (jail / name).mkdir()
    for name in TOOLS:
        program = shutil.which(name)
        if program is None:
            sys.exit(f"ask_shells.py: {name} is not installed")
        shutil.copy(Path(program).resolve(), jail / "bin" / name)
        needs = subprocess.run(["ldd", program], capture_output=True, text=True, timeout=20, check=False).stdout
        for library in re.findall(r"(/\S+)", needs):
            target = jail / library.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(library, target)
    for name, shell in COPIES.items():
        shutil.copy(jail / "bin" / shell, jail / "bin" / name)
    for name, script in {**STUBS, "../driver": DRIVER, "../known": KNOWN, "../this-is-the-jail": ""}.items():
        (jail / "bin" / name).write_text(script, encoding="utf-8")
        (jail / "bin" / name).chmod(0o755)


def ask(calls: list[str], shell: str) -> dict[str, list[list[str]]]:
    """The calls in which this one of SHELLS ran docker or docker-compose, each
    with the words of its runs, the program's name first."""
    with tempfile.TemporaryDirectory() as folder:
        jail = Path(folder) / "jail"
        jail.mkdir()
        build(jail)
        for index, call in enumerate(calls):
            # The jail has its programs in /bin alone.
            call = re.sub(r"/usr(/local)?/bin/", "/bin/", call)
            (jail / "calls" / f"{index:06}").write_bytes(call.encode("utf-8", "surrogateescape"))
        log = Path(folder) / "log"
        log.mkdir()
        setup = ("mount --bind $1 $1 && mount --bind $2 $1/log && mount -o remount,ro,bind $1 && mount -t tmpfs none $1/w && "
                 "mount -t tmpfs none $1/tmp && mount -t tmpfs none $1/dev && touch $1/dev/null $1/dev/empty && "
                 "ln -s /proc/self/fd $1/dev/fd && mount -t proc none $1/proc && exec chroot $1 /driver $3 $4")
        known = "/known" if shell != SHELLS[shell] else ""
        done = subprocess.run(
            ["nice", "-n", "19", "unshare", "-r", "-m", "-n", "-p", "-f", "--kill-child",
             "sh", "-c", setup, "sh", str(jail), str(log), SHELLS[shell], known],
            capture_output=True, text=True, timeout=60 + 4 * len(calls), check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        if done.returncode:
            sys.exit(f"ask_shells.py: no jail to run them in, so nothing is known: {done.stderr.strip()}")
        ran: dict[str, list[list[str]]] = {}
        for path in sorted(log.iterdir()):
            words = path.read_bytes().decode("utf-8", "replace").split("\0")[:-1]
            ran.setdefault(calls[int(path.name.split(".")[0])], []).append(words)
        return ran


def live(calls: list[str]) -> dict[str, list[str]]:
    """The calls that run a docker command the guard denies, and the shells that do."""
    found: dict[str, list[str]] = {}
    for shell in SHELLS:
        for call, runs in ask(calls, shell).items():
            if any(corpus.compose_guard.judge(words, {}, None, 0) for words in runs):
                found.setdefault(call, []).append(shell)
    return found


def main() -> int:
    if wrong := set(live([*RUN, *RUN_NOTHING])) ^ set(RUN):
        sys.exit(f"ask_shells.py: the jail does not tell a live call from text, so nothing is known: {sorted(wrong)}")
    tag = corpus.last_release()
    if tag is None:
        sys.exit("ask_shells.py: no release tag here to compare with")
    calls = corpus.let_by(corpus.every_call(), corpus.released(tag), corpus.compose_guard)
    found = live(calls)
    for call, shells in found.items():
        print(f"LIVE in {'; '.join(shells)}: {call!r}")
    known = {"release": tag, "calls": [call for call in calls if call not in found]}
    corpus.HARMLESS.write_text(json.dumps(known, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(calls)} calls that {tag} refused are allowed: {len(found)} live, {len(known['calls'])} recorded as harmless")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
