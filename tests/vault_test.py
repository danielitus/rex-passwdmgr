"""Drives the rex-vault test build through a pseudo-terminal.

Run via tests/run-tests.sh, which builds the helper and sets REX_VAULT_BIN and
REX_VAULT_DIR (a throwaway folder). Standard library only.
"""

import fcntl
import os
import pty
import select
import shutil
import signal
import struct
import sys
import termios
import time

BIN = os.environ["REX_VAULT_BIN"]
DIR = os.environ["REX_VAULT_DIR"]
VAULT = os.path.join(DIR, "passwords.vault")
TIMEOUT = 30
NFC = "café-pass"   # é as one code point
NFD = "café-pass"  # e + combining accent: looks the same, other bytes

master_password = "correct-horse"


class Proc:
    """One rex-vault run on its own terminal."""

    def __init__(self, *args):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                os.execv(BIN, [BIN, *args])
            finally:
                os._exit(127)  # never run the rest of the tests in the child
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 100, 0, 0))
        self.out = ""
        self.status = None

    def _read(self, deadline):
        left = deadline - time.monotonic()
        if left <= 0:
            return False
        ready, _, _ = select.select([self.fd], [], [], left)
        if not ready:
            return False
        try:
            data = os.read(self.fd, 4096)
        except OSError:  # the program exited and the terminal closed
            data = b""
        if not data:
            return None
        self.out += data.decode("utf-8", "replace")
        return True

    def want(self, text):
        """Wait until `text` appears, then consume output up to it."""
        deadline = time.monotonic() + TIMEOUT
        while text not in self.out:
            r = self._read(deadline)
            if r is False:
                raise AssertionError(f"timed out waiting for {text!r}; got {self.out[-200:]!r}")
            if r is None:
                raise AssertionError(f"exited before {text!r}; got {self.out[-200:]!r}")
        self.out = self.out[self.out.index(text) + len(text):]

    def say(self, text):
        os.write(self.fd, (text + "\r").encode())

    def type(self, text):
        os.write(self.fd, text.encode())

    def exits(self, code):
        deadline = time.monotonic() + TIMEOUT
        while (r := self._read(deadline)) is True:
            pass
        if r is False:
            raise AssertionError(f"didn't exit; got {self.out[-200:]!r}")
        _, status = os.waitpid(self.pid, 0)
        self.status = os.waitstatus_to_exitcode(status)
        os.close(self.fd)
        if self.status != code:
            raise AssertionError(f"exit status {self.status}, expected {code}")

    def kill(self):
        if self.status is None:
            try:
                os.kill(self.pid, signal.SIGKILL)
                os.waitpid(self.pid, 0)
                os.close(self.fd)
            except OSError:
                pass


procs = []


def run(*args):
    p = Proc(*args)
    procs.append(p)
    return p


def unlock(p):
    p.want("Master password: ")
    p.say(master_password)


def pick(p, filter_text):
    p.want("Entry> ")
    time.sleep(0.2)  # the picker flushes typed-ahead input when it starts
    p.type(filter_text)
    time.sleep(0.2)
    p.type("\r")


def add_entry(label, user, password):
    p = run("add")
    unlock(p)
    p.want("Label: "); p.say(label)
    p.want("Username (optional): "); p.say(user)
    p.want("Password: "); p.say(password)
    p.want("Repeat the password: "); p.say(password)
    p.want("Added")
    p.exits(0)


tests = []


def test(fn):
    tests.append(fn)
    return fn


@test
def extra_arguments_are_refused():
    p = run("add", "mylabel", "mypassword")
    p.want("takes no arguments")
    p.exits(64)


@test
def init_refuses_a_short_master_password():
    p = run("init")
    p.want("New master password: "); p.say("short")
    p.want("at least 8")
    p.exits(1)


@test
def init_refuses_unicode_look_alike_confirmation():
    p = run("init")
    p.want("New master password: "); p.say(NFD)
    p.want("Repeat the new master password: "); p.say(NFC)
    p.want("didn't match")
    p.exits(1)


@test
def init_creates_the_vault():
    p = run("init")
    p.want("New master password: "); p.say(master_password)
    p.want("Repeat the new master password: "); p.say(master_password)
    p.want("Set up Touch ID for Rex now?"); p.say("n")
    p.want("Add entries with")
    p.exits(0)
    assert oct(os.stat(VAULT).st_mode & 0o777) == "0o600", "vault isn't 0600"
    assert oct(os.stat(DIR).st_mode & 0o777) == "0o700", "vault folder isn't 0700"


@test
def init_refuses_when_a_vault_exists():
    p = run("init")
    p.want("already exists")
    p.exits(1)


@test
def wrong_master_password_is_refused():
    p = run("list")
    p.want("Master password: "); p.say("not-the-password")
    p.want("Incorrect master password")
    p.exits(1)


@test
def add_refuses_unicode_look_alike_confirmation():
    p = run("add")
    unlock(p)
    p.want("Label: "); p.say("unicode")
    p.want("Username (optional): "); p.say("")
    p.want("Password: "); p.say(NFD)
    p.want("Repeat the password: "); p.say(NFC)
    p.want("didn't match")
    p.exits(1)


@test
def add_two_entries():
    add_entry("alpha", "alice", "pw-one")
    add_entry("beta", "", "pw-two")


@test
def list_shows_the_entries():
    p = run("list")
    unlock(p)
    p.want("alpha  (alice)")
    p.want("beta")
    p.exits(0)


@test
def edit_refuses_when_the_entry_changed_elsewhere():
    a = run("edit")
    unlock(a)
    pick(a, "alpha")
    a.want("Label [alpha]: ")
    b = run("edit")
    unlock(b)
    pick(b, "alpha")
    b.want("Label [alpha]: "); b.say("")
    b.want("(- to clear): "); b.say("")
    b.want("Change the password?"); b.say("y")
    b.want("Password: "); b.say("pw-one-new")
    b.want("Repeat the password: "); b.say("pw-one-new")
    b.want("Saved")
    b.exits(0)
    a.say("")
    a.want("(- to clear): "); a.say("")
    a.want("Change the password?"); a.say("n")
    a.want("changed in another terminal. Nothing was saved.")
    a.exits(1)


@test
def delete_refuses_when_the_entry_changed_elsewhere():
    a = run("delete")
    unlock(a)
    pick(a, "beta")
    a.want('Delete "beta"?')
    b = run("edit")
    unlock(b)
    pick(b, "beta")
    b.want("Label [beta]: "); b.say("beta2")
    b.want("(- to clear): "); b.say("")
    b.want("Change the password?"); b.say("n")
    b.want("Saved")
    b.exits(0)
    a.say("y")
    a.want("changed in another terminal. Nothing was deleted.")
    a.exits(1)


@test
def edit_clears_a_username():
    p = run("edit")
    unlock(p)
    pick(p, "alpha")
    p.want("Label [alpha]: "); p.say("")
    p.want("(- to clear): "); p.say("-")
    p.want("Change the password?"); p.say("n")
    p.want("Saved")
    p.exits(0)
    p = run("list")
    unlock(p)
    p.want("alpha\r\n")
    p.exits(0)


@test
def delete_removes_an_entry():
    p = run("delete")
    unlock(p)
    pick(p, "beta2")
    p.want('Delete "beta2"?'); p.say("y")
    p.want("Deleted")
    p.exits(0)


@test
def passwd_changes_the_master_password():
    global master_password
    p = run("passwd")
    p.want("Current master password: "); p.say(master_password)
    p.want("New master password: "); p.say("battery-staple")
    p.want("Repeat the new master password: "); p.say("battery-staple")
    p.want("Master password changed.")
    p.exits(0)
    p = run("list")
    p.want("Master password: "); p.say(master_password)
    p.want("Incorrect master password")
    p.exits(1)
    master_password = "battery-staple"
    p = run("list")
    unlock(p)
    p.want("alpha")
    p.exits(0)


@test
def a_damaged_vault_is_refused():
    good = VAULT + ".good"
    shutil.copyfile(VAULT, good)
    try:
        for offset, message in ((60, "Incorrect master password"), (0, "corrupted")):
            shutil.copyfile(good, VAULT)
            with open(VAULT, "r+b") as f:
                f.seek(offset)
                byte = f.read(1)
                f.seek(offset)
                f.write(bytes([byte[0] ^ 0xFF]))
            p = run("list")
            if offset != 0:
                unlock(p)
            p.want(message)
            p.exits(1)
    finally:
        os.replace(good, VAULT)


@test
def unenroll_and_status_work_without_touch_id():
    p = run("unenroll")
    p.want("removed")
    p.exits(0)
    p = run("status")
    p.want("not enrolled")
    p.exits(0)


failed = 0
for t in tests:
    name = t.__name__.replace("_", " ")
    procs.clear()
    try:
        t()
        print(f"PASS  {name}")
    except Exception as e:  # a crash in one test must not stop the rest
        failed += 1
        print(f"FAIL  {name}: {e}")
    finally:
        for p in procs:
            p.kill()
    sys.stdout.flush()

print(f"\n{failed} test(s) failed." if failed else "\nAll tests passed.")
sys.exit(1 if failed else 0)
