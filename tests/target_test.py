"""Tests pick's checks on the target pane, without the vault, Touch ID or typing.

Run via tests/run-tests.sh. Stand-in `rex` and `herdr` programs describe a pane
whose shell runs on a pseudo-terminal of ours; the test build's `check-test`
runs the first check, waits for Return, then runs the second one.
Standard library only.
"""

import json
import os
import pty
import select
import signal
import subprocess
import sys
import tempfile
import time

BIN = os.environ["REX_VAULT_BIN"]
TIMEOUT = 15
CHANGED = "changed while you were choosing"

root = os.path.realpath(tempfile.mkdtemp(prefix="target.", dir=os.environ["REX_VAULT_DIR_PARENT"]))
fake = os.path.join(root, "bin")
os.mkdir(fake, 0o755)


def script(path, body):
    with open(path, "w") as f:
        f.write("#!/bin/sh\n" + body)
    os.chmod(path, 0o755)


script(f"{fake}/rex", f'''case "$*" in
*session.describe_block*) echo '{{"block":{{"label":"shell"}}}}' ;;
*process) cat "{root}/process" ;;
*session.focus_block*) echo "${{REX_SERVER-unset}}" >>"{root}/refocused" ;;
*) exit 1 ;;
esac
''')
script(f"{fake}/herdr", f'''case "$1 $2" in
"machine list") cat "{root}/machines" ;;
"pane list") cat "{root}/panes" ;;
"pane process-info") cat "{root}/info" ;;
*) exit 1 ;;
esac
''')


def put(name, value):
    with open(f"{root}/{name}", "w") as f:
        json.dump(value, f)


def wait_for(what, check):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        r = check()
        if r:
            return r
        time.sleep(0.05)
    raise AssertionError(f"timed out waiting for {what}")


class Pane:
    """A shell on its own terminal, shown to rex-vault as herdr's focused pane."""

    def __init__(self, command, argv0="herdr"):
        # What Rex sees: a program whose whole command line is `herdr`.
        self.outer = subprocess.Popen([argv0], executable="/bin/cat", stdin=subprocess.PIPE)
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                os.execv("/bin/bash", ["bash", "--norc", "--noprofile", "-i"])
            finally:
                os._exit(127)
        put("process", {"foreground": {"pid": self.outer.pid, "name": "herdr"}})
        put("machines", [])
        put("info", {"result": {"process_info": {"shell_pid": self.pid}}})
        self.focus("w1:p1")
        self.run(command)

    def focus(self, pane, offset=0):
        put("panes", {"result": {"panes": [
            {"pane_id": pane, "focused": True, "scroll": {"offset_from_bottom": offset}}]}})

    def run(self, line):
        os.write(self.fd, (line + "\r").encode())

    def members(self):
        """Programs in the terminal's foreground group: {name: pid}."""
        while select.select([self.fd], [], [], 0)[0]:  # keep the terminal drained
            os.read(self.fd, 4096)
        out = subprocess.run(["ps", "-ax", "-o", "pid=,pgid=,tpgid=,stat=,comm="],
                             capture_output=True, text=True).stdout
        rows = [r.split(None, 4) for r in out.splitlines()]
        group = next((r[2] for r in rows if int(r[0]) == self.pid), None)
        return {os.path.basename(r[4]): int(r[0]) for r in rows if r[1] == group and r[3][0] != "Z"}

    def wait(self, *names):
        wait_for(f"programs {names}", lambda: set(self.members()) == set(names))
        time.sleep(0.2)  # let the program set the terminal's modes
        return self.members()

    def close(self):
        for pid in {*self.members().values(), self.pid}:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        os.waitpid(self.pid, 0)
        os.close(self.fd)
        self.outer.kill()
        self.outer.wait()
        self.outer.stdin.close()


def check(change, *options):
    """Both checks, with `change` in between. Returns (first line, the rest)."""
    p = subprocess.Popen([BIN, "check-test", "--session", "s", "--block", "b", *options],
                         env={**os.environ, "REX_VAULT_TEST_BIN": fake, "REX_SERVER": ""},
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        if not select.select([p.stdout], [], [], TIMEOUT)[0]:
            raise AssertionError("no answer from the first check")
        first = p.stdout.readline()
        if first.startswith("first:") and change:
            change()
        rest, _ = p.communicate("\n", timeout=TIMEOUT)
    finally:
        p.kill()
        p.wait()
    return first, rest


tests = []


def test(fn):
    tests.append(fn)
    return fn


def pane_test(command, **options):
    def wrap(fn):
        def runner():
            pane = Pane(command, **options)
            try:
                fn(pane)
            finally:
                pane.close()
        runner.__name__ = fn.__name__
        return test(runner)
    return wrap


def has(text, part):
    assert part in text, f"expected {part!r} in {text!r}"


PIPELINE = "sleep 60 | bash -c 'stty -echo </dev/tty; exec head -1 </dev/tty'"


@pane_test(PIPELINE)
def fill_accepts_a_pipeline_whose_first_program_exits(pane):
    m = pane.wait("sleep", "head")

    def leader_exits():
        os.kill(m["sleep"], signal.SIGKILL)
        pane.wait("head")
    first, second = check(leader_exits)
    has(first, "first: sleep, head (herdr pane w1:p1) prompt=true")
    has(second, "second: head (herdr pane w1:p1) prompt=true")


@pane_test("sleep 60 | bash -c 'read -s x </dev/tty; stty -echo </dev/tty; cat </dev/tty; :'")
def fill_refuses_a_new_program_after_the_first_one_exits(pane):
    m = pane.wait("sleep", "bash")

    def leader_exits_and_cat_starts():
        os.kill(m["sleep"], signal.SIGKILL)
        pane.run("x")
        pane.wait("bash", "cat")
    first, second = check(leader_exits_and_cat_starts)
    has(first, "prompt=true")
    has(second, CHANGED)


@pane_test("bash -c 'read -s x; stty -echo; exec cat'")
def fill_refuses_a_program_replaced_under_the_same_pid(pane):
    pane.wait("bash")

    def exec_cat():
        pane.run("x")
        pane.wait("cat")
    first, second = check(exec_cat)
    has(first, "prompt=true")
    has(second, CHANGED)


@pane_test("bash -c 'read -s x'; bash -c 'stty -echo; exec cat'")
def fill_refuses_the_next_command_at_a_prompt(pane):
    pane.wait("bash")

    def next_command():
        pane.run("x")
        pane.wait("cat")
    has(check(next_command)[1], CHANGED)


@pane_test(PIPELINE)
def fill_refuses_a_scrolled_pane_and_saved_machines(pane):
    pane.wait("sleep", "head")
    pane.focus("w1:p1", offset=5)
    has(check(None)[0], "scrolled back")
    pane.focus("w1:p1")
    put("machines", [{"name": "studio"}])
    has(check(None)[0], "saved SSH machines")


@pane_test(PIPELINE)
def send_anyway_refuses_when_the_inner_pane_changes(pane):
    pane.wait("sleep", "head")
    first, second = check(lambda: pane.focus("w1:p2"), "--send-anyway")
    has(first, "first: sleep, head (herdr pane w1:p1)")
    has(second, "focus moved")


@pane_test("bash -c 'read -s x'")
def send_anyway_refuses_when_the_inner_program_exits(pane):
    m = pane.wait("bash")

    def back_to_the_shell():
        pane.run("x")
        wait_for("the shell", lambda: pane.members().get("bash") == pane.pid)
    assert m["bash"] != pane.pid
    has(check(back_to_the_shell, "--send-anyway")[1], CHANGED)


@pane_test("cat", argv0="/opt/homebrew/bin/herdr")
def send_anyway_works_without_a_prompt_and_with_herdr_started_by_path(pane):
    pane.wait("cat")
    first, second = check(None, "--send-anyway")
    has(first, "first: cat (herdr pane w1:p1)")
    has(second, "second: cat (herdr pane w1:p1)")


@pane_test("cat")
def send_anyway_refuses_a_scrolled_pane(pane):
    pane.wait("cat")
    pane.focus("w1:p1", offset=5)
    has(check(None, "--send-anyway")[0], "scrolled back")
    pane.focus("w1:p1")
    has(check(lambda: pane.focus("w1:p1", offset=5), "--send-anyway")[1], "scrolled back")


@pane_test(PIPELINE)
def fill_refuses_when_a_later_program_of_a_pipeline_exits(pane):
    m = pane.wait("sleep", "head")

    def reader_exits():
        os.kill(m["head"], signal.SIGKILL)
        pane.wait("sleep")
    has(check(reader_exits)[1], CHANGED)


@pane_test(PIPELINE)
def send_anyway_refuses_when_any_program_of_a_pipeline_exits(pane):
    m = pane.wait("sleep", "head")

    def leader_exits():
        os.kill(m["sleep"], signal.SIGKILL)
        pane.wait("head")
    has(check(leader_exits, "--send-anyway")[1], CHANGED)


@pane_test("bash -c 'exec -a rex-vault cat'")
def both_refuse_a_vault_picker_inside_herdr(pane):
    wait_for("the picker", lambda: "rex-vault" in pane.members())
    has(check(None)[0], "is a password picker")
    has(check(None, "--send-anyway")[0], "is a password picker")


@pane_test("cat")
def send_anyway_still_works_when_herdr_cannot_be_inspected(pane):
    pane.wait("cat")
    put("machines", [{"name": "studio"}])
    first, second = check(None, "--send-anyway")
    has(first, "first: unknown herdr pane")
    has(second, "second: unknown herdr pane")


def lookup(**env):
    empty = os.path.join(root, "empty")
    os.makedirs(empty, exist_ok=True)
    base = {k: v for k, v in os.environ.items() if k not in ("REX_BIN_DIR", "REX_SERVER")}
    return subprocess.run([BIN, "lookup-test"], capture_output=True, text=True, timeout=TIMEOUT,
                          env={**base, "REX_VAULT_TEST_BIN": empty, "PATH": "/usr/bin:/bin", **env}).stdout


def folder(name, mode=0o755, link=None):
    d = os.path.join(root, name)
    os.mkdir(d)
    if link:
        os.symlink(link, f"{d}/rex")
    else:
        script(f"{d}/rex", "exit 0\n")
    os.chmod(d, mode)
    return d


@test
def rex_is_found_only_where_others_cannot_write():
    good = folder("good")
    has(lookup(PATH=good), f"rex: {good}/rex\n")
    has(lookup(PATH="/usr/bin", REX_BIN_DIR=good), f"rex: {good}/rex\n")
    has(lookup(PATH=folder("linked", link=f"{good}/rex")), f"rex: {good}/rex\n")
    group, world = folder("group", 0o775), folder("world", 0o777)
    loose = folder("loose")
    os.chmod(f"{loose}/rex", 0o777)
    for bad in (group, world, loose, folder("to-world", link=f"{world}/rex")):
        has(lookup(PATH=bad), "rex: not found")
        has(lookup(PATH="/usr/bin", REX_BIN_DIR=bad), "rex: not found")
    has(lookup(PATH=f"{world}:{good}"), f"rex: {good}/rex\n")
    relative = os.path.relpath(good)
    has(lookup(PATH=relative, REX_BIN_DIR=relative), "rex: not found")


@test
def pick_refuses_a_remote_server_and_never_runs_rex_for_it():
    log = os.path.join(root, "refocused")

    def pick(server):
        return subprocess.run([BIN, "pick", "--session", "s", "--block", "b"], capture_output=True, text=True,
                              timeout=TIMEOUT, stdin=subprocess.DEVNULL,
                              env={**os.environ, "REX_VAULT_TEST_BIN": fake, "REX_SERVER": server}).stderr
    has(pick("studio"), "only works with a local Rex server")
    assert not os.path.exists(log), "rex ran for a refused server"
    put("process", {"foreground": {"pid": 1, "name": "rex-vault"}})  # refused, then focus goes back
    has(pick("/tmp/a.sock"), "is a password picker")
    with open(log) as f:
        assert f.read() == "/tmp/a.sock\n", "rex didn't get the local socket"


@test
def rex_owned_by_another_user_is_refused():
    other = next((p for p in ("/usr/bin/uucp", "/usr/bin/cu") if os.path.exists(p)
                  and os.stat(p).st_uid not in (0, os.getuid())), None)
    if not other:
        return "no program owned by another user on this Mac"
    has(lookup(PATH=folder("foreign", link=other)), "rex: not found")


@test
def only_socket_addresses_count_as_local():
    for server, local in (("unix:///tmp/a.sock", "true"), ("/tmp/a.sock", "true"),
                          ("a.sock", "false"), ("unix://", "false"), ("unix:///", "false"),
                          ("unix://studio:7297", "false"), ("https://studio:7297", "false"), ("studio", "false")):
        has(lookup(REX_SERVER=server), f"local: {local}")


failed = 0
for t in tests:
    name = t.__name__.replace("_", " ")
    try:
        skipped = t()
        print(f"SKIP  {name}: {skipped}" if skipped else f"PASS  {name}")
    except Exception as e:  # a crash in one test must not stop the rest
        failed += 1
        print(f"FAIL  {name}: {e}")
    sys.stdout.flush()

print(f"\n{failed} target test(s) failed." if failed else "\nAll target tests passed.")
sys.exit(1 if failed else 0)
