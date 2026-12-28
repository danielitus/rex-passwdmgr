# rex-passwdmgr

A Touch ID password manager for [Rex](https://www.superlogical.com/rex), the
terminal by Superlogical, on macOS. Passwords live in an encrypted vault that
the `rex-vault` helper creates and edits from a terminal, and Rex fills them
into password prompts after Touch ID.

This is an independent project, not affiliated with or endorsed by Superlogical.

## Features

- **Prompt-guarded fill (`⌥⌘F`, Password: Fill):** Opens a floating picker
  after Touch ID authentication, displays the target program in the picker
  header, and types the selected password followed by Return. Refuses to
  type unless the target pane is at a hidden-input prompt (canonical mode with
  echo off, such as `sudo`, `ssh`, or `read -s`), verified both before Touch ID
  and again right before typing.
- **`herdr` awareness:** Inside a plain local `herdr` pane, `rex-vault` inspects
  `herdr`'s focused pane directly by reading its shell's tty termios and
  foreground process group. The same pane must stay focused, must not be
  scrolled back, and must keep the same program at the prompt.
- **Unchecked fill (`⌥⇧⌘F`, Password: Send Anyway):** Skips the prompt check
  and never presses Return. Intended for nested contexts where the outer
  terminal cannot observe the inner prompt (such as `tmux`, or `sudo` inside an
  `ssh` session where `ssh` puts the local tty in raw mode).
- **Target pinning and picker guards:** In both Fill and Send Anyway modes,
  passwords are never typed into a picker pane, only one picker can be open at a
  time, and typing is aborted if the foreground program named in the header
  exits or changes before you pick (for example, `sudo` finishes or an `ssh`
  session drops back to the local shell). Inside `herdr`, the same goes for
  the focused pane and the programs in its foreground process group:
  - Fill refuses if any of them exits or turns into another program. Only the
    first program of a pipeline may finish (`curl ... | sudo tee`). While that
    first program is still running, new programs may join, so a script that
    reads a password itself and then starts another program that asks for one
    isn't noticed.
  - Send Anyway refuses any change at all. It can check this only when `herdr`
    can be inspected; otherwise the picker header says `unknown herdr pane`, and
    the password goes to whichever `herdr` pane has focus when you pick.
- **Its own encrypted vault:** Create and edit the vault from a terminal with
  `rex-vault init`, `add`, `edit`, `delete`, `list` and `passwd`. Each of these
  asks for the master password. Filling uses Touch ID and never writes the
  vault.

## Requirements

- macOS with Touch ID and Secure Enclave
- [Rex](https://www.superlogical.com/rex) with its local server running on the
  same Mac (remote Rex servers via `rex -S` are
  not supported, as Touch ID and the vault are local)
- Tested with Rex 1.0.1 (server API revision 31). Earlier versions may work
  but are untested.
- Swift toolchain (`swiftc`) and `codesign` for building `rex-vault`
- Optional: `herdr` (if filling inside `herdr` panes)

## Build & Installation

Build and install the hardened helper binary:

```sh
mkdir -p build ~/.local/bin
swiftc -O rex-vault.swift -o build/rex-vault
codesign -f -s - -o runtime build/rex-vault   # hardened runtime
install -m 755 build/rex-vault ~/.local/bin/rex-vault
```

Optional test build (for local development only):

```sh
# Test build: requires REX_VAULT_DIR (a throwaway directory used instead of the
# real vault folder), honors REX_VAULT_DEBUG_LOG, and adds `ui-test`, which
# opens the picker with dummy entries. Never install it.
swiftc -O -D REX_VAULT_TESTING rex-vault.swift -o build/rex-vault-test
```

Run the tests (they build their own test helper and use a throwaway folder,
never your vault):

```sh
sh tests/run-tests.sh
```

They cover the vault commands and, with stand-in `rex` and `herdr` programs, the
checks on the target pane. Touch ID and filling into Rex panes need a person and
are tested by hand.

### Rex Configuration

Load `password.lua` from `~/.config/rex/init.lua` with `dofile` and call
`setup{...}`:

```lua
dofile("/path/to/rex-passwdmgr/password.lua").setup{
  -- All options are optional; defaults shown below:
  -- vault = os.getenv("HOME") .. "/.local/bin/rex-vault",
  -- press_enter = true,
  -- fill_key = "alt+cmd+f",
  -- send_anyway_key = "alt+shift+cmd+f",
  -- bounds = { 0.2, 0.15, 0.6, 0.5 },
}
```

## Setup

Create the vault and add entries in a terminal:

```sh
rex-vault init   # choose a master password; offers to set up Touch ID for Rex
rex-vault add    # label, username, and a password typed twice without echo
```

If you forget the master password, the vault can't be recovered.

## Managing Entries

| Command | What it does |
| --- | --- |
| `rex-vault add` | Adds an entry. |
| `rex-vault edit` | Choose an entry in the picker, then change its label, username or password. Pressing Return keeps a value; `-` clears the username. |
| `rex-vault delete` | Choose an entry and delete it after a confirmation. |
| `rex-vault list` | Shows labels and usernames, never passwords. |
| `rex-vault passwd` | Changes the master password. Re-encrypts the vault with a new salt and refreshes the Touch ID setup. |
| `rex-vault enroll` | Sets up Touch ID for Rex again, for example after you change your enrolled fingerprints. |
| `rex-vault unenroll` | Removes the Touch ID setup (Fill then stops working until you enroll again). |
| `rex-vault status` | Shows whether the vault and the Touch ID setup exist. |

Every command except `unenroll` and `status` asks for the master password and
must run in a terminal. Passwords are never accepted as arguments or from piped
input. Changes apply at the next fill, with no need to enroll again. The helper
tells you when Touch ID needs to be set up again.

## Usage

| Shortcut | Action | Behavior |
| --- | --- | --- |
| `⌥⌘F` (`alt+cmd+f`) | **Password: Fill** (`password_fill`) | Checks for a hidden-input prompt, asks for Touch ID, opens the picker, re-checks prompt and target process, types the password, and presses Return (unless `press_enter = false`). |
| `⌥⇧⌘F` (`alt+shift+cmd+f`) | **Password: Send Anyway** (`password_send_anyway`) | Skips the prompt check, asks for Touch ID, opens the picker, verifies the target process did not change, and types the password without pressing Return. |

In the picker, type to filter, use `↑`/`↓` to move, press `Enter` to choose,
and press `Esc` or `Ctrl+C` to cancel. The list shows entries whose label or
username contains every word you type, ignoring case. `rex-vault add` and `edit`
refuse passwords containing control characters (such as tabs or newlines),
because they can't be typed reliably into a prompt.

## Files

| Path | Description |
| --- | --- |
| `rex-vault.swift` | Helper CLI: vault management (`init`, `add`, `edit`, `delete`, `list`, `passwd`), Touch ID setup (`enroll`, `unenroll`, `status`), and `pick`, which Rex runs to fill a password. |
| `password.lua` | Rex actions and key bindings, loaded by `~/.config/rex/init.lua` with `dofile`. Accepts `setup{...}` options: `vault` (helper path), `press_enter`, `fill_key`, `send_anyway_key`, `bounds`. |
| `tests/run-tests.sh`, `tests/vault_test.py` | Automated tests: build the test helper and drive `init`, `add`, `list`, `edit`, `delete`, `passwd` and `unenroll` through a terminal, including wrong and look-alike passwords, damaged vaults and two-terminal conflicts. |
| `tests/target_test.py` | Automated tests (also run by `run-tests.sh`) for the checks on the target pane inside `herdr` and for finding `rex`, using stand-in `rex` and `herdr` programs. |
| `tests/make-test-vault.swift` | Writes a throwaway vault for the test build, including an entry whose password contains a tab (which `add` refuses), to test that Fill refuses to type it. |
| `~/.local/bin/rex-vault` | Installed helper binary. |
| `~/Library/Application Support/rex-vault/passwords.vault` | The encrypted vault (`0600`, in a `0700` folder). |
| `~/Library/Application Support/rex-vault/passwords.vault.lock` | Lock file, so edits and fills running at the same time don't clash. |
| `~/Library/Application Support/rex-vault/touchid.key` | Owner-only (`0600`) Touch ID wrapper: the vault key sealed by a Secure Enclave key. |

## Security Model & Implementation Notes

- **Vault cryptography:** The vault is JSON encrypted with AES-256-GCM. Its
  key is derived from the master password with PBKDF2-HMAC-SHA256 (2,000,000
  iterations, 16-byte random salt). The file header (format version, KDF id,
  iteration count and salt) is authenticated as associated data, so it can't be
  changed unnoticed. `passwd` generates a new salt. The KDF id leaves room for a
  memory-hard KDF such as Argon2id in a later format.
- **Safe writes:** Prompts come first. The change is then applied by entry ID
  to the vault's current contents under an exclusive lock, written to an
  owner-only temporary file, synced, and renamed over the vault. Changes made
  in two terminals at once are both kept. If `edit` or `delete` finds that its
  entry was changed in another terminal since you chose it, or the master
  password was changed meanwhile, nothing is written.
- **Secret input:** Master and entry passwords are read from the terminal
  without echo (`readpassphrase`, terminal only), never from arguments or piped
  input; commands refuse extra arguments. Confirmations compare the exact bytes
  typed, so a look-alike Unicode form of the same text doesn't count as a
  match. No command prints a password.
- **Touch ID cryptography:** `enroll` creates a Secure Enclave P-256 key
  (`biometryCurrentSet`, `WhenUnlockedThisDeviceOnly`), derives a wrapping key
  via ephemeral ECDH and HKDF-SHA256, and seals the vault key with AES-GCM
  using the vault salt as associated data.
- **P-256 dependency:** The Secure Enclave only supports P-256, so the Touch ID
  wrapper relies on P-256 key agreement, unlike the vault itself (AES-256 and
  PBKDF2). If P-256 were broken, someone with your `touchid.key` and your Secure Enclave
  key's public half (readable by code running as you on your Mac) could unwrap
  the vault key without Touch ID. A copy of the vault file alone stays
  protected by the master password.
- **Secret isolation:** Passwords are sent only to `rex block call write -` over
  stdin JSON—never in `argv`, never passed through `password.lua`, and never
  shown in the picker (which receives only labels and usernames).
- **Trusted executable lookup:** `rex` and `herdr` are resolved from fixed
  install locations first: the Rex Server bundle for `rex`
  (`~/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS`),
  and `/opt/homebrew/bin` and `/usr/local/bin` for `herdr`. After that come
  `REX_BIN_DIR` (for `rex`; Rex sets it in its panes) and the absolute `PATH`
  entries. Everywhere, the folder, the program and the folder it really lives in
  must be owned by you or root and have no group or other write permission. The
  one exception is the fixed locations, where the `admin` group may have write
  access, as Homebrew sets up. Access control lists (ACLs) and parent folders
  further up aren't checked.
- **Local Rex server only:** `pick` refuses to run when `REX_SERVER` is
  anything but a socket on this Mac (a `unix:///` address or an absolute path).
  It can't tell when such a socket is itself forwarded to another machine, for
  example with `ssh -L`, so don't point `REX_SERVER` at a forwarded socket.
- **Process hardening:** Production builds run with the macOS hardened runtime
  (`-o runtime`), refuse debugger attachment (`PT_DENY_ATTACH`), and disable
  core dumps (`RLIMIT_CORE = 0`).
- **Picker:** The picker is built into `rex-vault` and draws in a floating
  terminal layer on the Mac running Rex, so no other program sees the entry
  list. Rex's native palette picker (`rex.ui.pick`, server API revision 17 and
  later) isn't used because
  Rex sends its prompts to every connected Rex app, including apps on other
  devices or signed in as other users, and the first answer wins: entry names
  would be shown, and an entry chosen, outside the local pane.
- **Touch ID prompt handling:** `rex-vault` calls
  `LAContext.evaluateAccessControl` explicitly before touching the Secure
  Enclave key (with `interactionNotAllowed = true` afterward). Leaving the
  Secure Enclave operation to raise the prompt itself hung with no dialog in a
  Rex pane.
- **Stray keys & idle timeout:** Input queued while Touch ID is up is flushed
  (`tcflush`) before the picker starts, making it unlikely a stray Return selects an
  entry. An abandoned picker exits automatically after 300 seconds.

## Limitations & Troubleshooting

- **`herdr` limitations:**
  - **Global focus:** The check uses `herdr`'s global focus. With several
    `herdr` clients attached (for example, Rex and another terminal), it follows the pane
    you last used in either app.
  - **Overlays:** If `herdr`'s own overlay (palette, search) is open over a pane
    at a password prompt, the check still passes.
  - **Startup flags:** Only a plain `herdr` is understood. A `herdr` started
    with `--session` or `--remote` is refused; use **Password: Send Anyway**
    there.
  - **Saved SSH machines:** Fill refuses `herdr` while any saved SSH machine
    exists (`herdr machine list`). `herdr`'s UI can switch to a saved machine
    without the `herdr` CLI noticing, so Fill would check a local pane while
    keys go to the remote one. Use **Password: Send Anyway** there.
- **Remaining check-to-write race:** A prompt can still end in the instant
  between the final check and the write. Rex has no atomic "write only if not
  echoing" primitive, so this window cannot be eliminated completely.
- **No recovery:** A forgotten master password can't be recovered or reset.
  The vault file is encrypted, so you can back it up like any other file; the
  Touch ID setup only works on the Mac where it was made.
- **Remote Rex servers:** Not supported (`rex -S`); Touch ID and the vault must
  be local to the Mac running the Rex server.
- **Touch ID stuck / canceling immediately:** If Touch ID cancels instantly on
  every attempt, macOS's authentication dialog agent can be stuck (for example,
  after a helper is killed mid-prompt). Run `killall coreautha`; macOS restarts
  it automatically.

## License

MIT. See [LICENSE](LICENSE).
