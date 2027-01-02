# Thumbturn
A relatively secure way to let AI agents work on your remote hosts via SSH, on-demand.

![Thumbturn: an AI agent reaches your remote machines over SSH only while the thumbturn on your workstation is open, and a timer can close it again](gfx/thumbturn_pictograph.svg)

## Why
It is really easy to create pre-shared SSH keys and thus enable password-less SSH access from machine A to machine B. The problem is that, once created, it is not that easy to safely remove access and, later on, to put it back. This application aims to resolve that problem by providing relatively secure way of enabling and disabling the SSH access on demand. The application is designed to be controlled by a human, the administrator, while the password-less SSH access it controls is meant for tools, scripts, and AI agents.

So, on-demand SSH remote access without leaving permanent wormholes behind.

## How
By configuring the local machine (originator) to resolve the public-to-private SSH key from a separate Linux account, unreachable from the regular desktop/AI account. The private key is not held in your home directory, as is usually the case.

## Architecture

```mermaid
flowchart LR
    subgraph desktop["Your desktop session (you)"]
        ui["Thumbturn window"]
        tray["Thumbturn tray icon"]
        backend["Backend<br/>(Python, PySide6)"]
        cfg[("~/.config/Thumbturn/<br/>thumbturn.config.json")]
        sshcfg[("~/.ssh/config")]
        agent["AI agent, script or tool"]
    end

    subgraph privileged["Privileged, authorized by polkit"]
        pkexec{{"pkexec<br/>asks for your own password<br/>(STOP needs none)"}}
        admin["thumbturn-admin<br/>Setup helper"]
        arm["thumbturn-arm"]
        disarm["thumbturn-disarm<br/>closes, severs, checks"]
        logd["thumbturn-log.socket<br/>writes your entries"]
    end

    subgraph keyacct["Key holding Linux account (ssh-for-ai) on your computer"]
        sshagent["thumbturn-agent.service<br/>ssh-agent holding the private key<br/>/run/ssh-for-ai/agent.sock"]
        gatesvc["thumbturn-gate.service<br/>socat on /run/ssh-for-ai/gate.sock<br/>+ allow-list filter<br/>+ session tracking"]
        timer["disarm timer<br/>(systemd-run)"]
    end

    log[("/var/log/thumbturn.log<br/>append-only audit log")]
    remotes[("Remote hosts")]

    ui --> backend
    tray --> backend
    backend <-->|"Save / load"| cfg
    backend -->|"Apply"| sshcfg
    backend -->|"Setup steps<br/>STOP · START · OPEN"| pkexec
    backend -.->|"polls gate state every 5 s<br/>(systemctl)"| gatesvc
    pkexec --> admin
    pkexec --> arm
    pkexec --> disarm
    admin -->|"creates account, key pair,<br/>scripts, units, /etc/thumbturn.env"| sshagent
    arm -->|"starts (gate open)"| gatesvc
    arm -->|"timed START only"| timer
    timer -->|"on expiry"| disarm
    disarm -->|"stops (gate closed)"| gatesvc
    disarm -->|"ends through-gate ssh,<br/>re-checks authorized_keys"| remotes

    agent -->|"reads IdentityAgent"| sshcfg
    agent -->|"key requests"| gatesvc
    gatesvc -->|"allowed requests only"| sshagent
    agent ==>|"password-less SSH<br/>while the gate is open"| remotes
    backend -.->|"Test · Send key · Check key<br/>(terminal, by password)"| remotes

    backend -.-> logd
    logd -.-> log
    admin -.-> log
    arm -.-> log
    disarm -.-> log
    gatesvc -.->|"who connected, what passed"| log
```

The private key never leaves the key account: its ssh-agent signs requests but never hands the key out. Your `~/.ssh/config` points ssh at the gate socket, which exists only while the gate is open, and only your account can reach it. When Thumbturn gate STOPs, or a timer runs out, or a reboot happens, the socket gets removed, thus making password-less SSH stop working at once; then the ssh connections the gate let through are ended, and the remotes are checked for keys added in the meanwhile (see [When the gate closes](#when-the-gate-closes)). Dotted arrows are for status checks, logging, and the Remotes tab's own terminal commands.

## Intended use
As a desktop application running on Debian 13 KDE Plasma Linux distribution.

All other operating systems and desktop environments are welcome to participate.

When you set the gate to ON, it allows password-less SSH access to configured hosts.
When you set the gate to OFF, the password-less SSH access becomes unavailable.
A workstation reboot always resets it to OFF.
ON state can be timer-based as well, so it automatically closes the gate after N minutes.

## Demo
![Thumbturn demo: Setup, Remotes, Gate, Options and About tabs in KDE Plasma (Breeze Dark), 5 seconds per screen](gfx/demo/thumbturn-demo.webp)

A two-minute tour, looping: Setup from all-red to all-green, the Remotes list, opening the gate, a password-less login through it, the tray menu, and what happens at STOP when an agent has planted a key and left a connection open. The same tour as a video: [thumbturn-demo.avi](gfx/demo/thumbturn-demo.avi); single screenshots are in [gfx/demo/](gfx/demo/).



## Install from a release (.deb)
Each [release](https://github.com/AtmanActive/Thumbturn/releases) has Debian packages for `amd64` and `arm64`.

```bash
sudo apt install ./thumbturn_<version>-1_amd64.deb   # the file you downloaded
```

apt installs what Thumbturn needs (PySide6 and its QML modules, `pkexec`, `socat`, `acl`, `openssh-client`). The package puts the app in `/usr/share/thumbturn`, adds `thumbturn` to `/usr/bin` and a menu entry, and its install script runs the bundled `bootstrap.sh`, so you can skip the next section and go straight to the Setup tab.

`sudo apt remove thumbturn` closes the gate if it is open and removes what the package and its bootstrap installed. What you made from the Setup tab stays (the key account and its key, the gate services and scripts, the audit log): run [`uninstall.sh`](#uninstall) first if you want that gone too. It is also attached to each release.


## Install from source (by cloning this repository or downloading the ZIP)
<details>

### Bootstrap (required once)
The privileged Setup buttons do **not** run arbitrary code as root and do **not** ask for the root password (which is locked on stock Debian anyway). Instead, a one-time bootstrap script installs a root-owned helper and two [polkit](https://github.com/polkit-org/polkit/) actions, so polkit can authorize the actions for **you** (`auth_self`).

From the repository root:

```sh
sudo ./bootstrap.sh
```

It is idempotent so you can re-run it safely. **Re-run it after every update of your checkout:** Setup installs the helper scripts and units from the copy the bootstrap made in `/usr/local/lib/thumbturn`, never from your folder, so until you do, the Setup tab shows them as out of date and its buttons cannot fix that. (The .deb package does this on every upgrade.)

What it installs (all root-owned):

- `/usr/local/lib/thumbturn/admin.py` and `/usr/local/lib/thumbturn/assets/` — the privileged helper and its templates (0755 dirs, 0644 files)
- `/usr/local/sbin/thumbturn-admin` — a 0755 `/bin/sh` wrapper that execs `python3 /usr/local/lib/thumbturn/admin.py` (this fixed path is what polkit authorizes; [pkexec](https://freedesktop.org/software/polkit/docs/latest/pkexec.1.html) cannot scope a policy to `/usr/bin/python3` without catching every pkexec'd Python on the system)
- `/usr/share/polkit-1/actions/thumbturn-admin.policy` — action `thumbturn.admin`, `allow_active=auth_self` (you authenticate as yourself), `allow_inactive`/`allow_any=no`
- `/usr/share/polkit-1/actions/thumbturn.policy` — the gate arm/disarm actions (unchanged)

It then asks polkit to reload (`systemctl try-restart polkit`, non-fatal if unavailable). It does **not** create any accounts, touch `~/.ssh`, load systemd units, nor does it modify sudoers. Without it, the app's Setup buttons refuse to run and the Setup tab explains how to install it.

Why the bootstrap exists at all: pkexec matches actions by the executed binary's path. The app's privileged helper is `/usr/local/sbin/thumbturn-admin` precisely so polkit can authorize it with one narrow action (`thumbturn.admin`, `auth_self` — your own password). The alternative — pointing pkexec straight at `/usr/bin/python3 …/admin.py` — cannot be authorized this way, because the matching rule would then apply to every pkexec'd Python program on your system. And with no matching action at all, polkit falls back to its built-in default (`auth_admin`), which on stock Debian 13 prompts for the **root** password, which is locked by default, so every Setup button would fail no matter what you typed.

### Alternative: prepare the system without the bootstrap

If you would rather not install any root-owned helper at all, you can prepare the machine yourself with one command:

```sh
sudo ./install_requirements_as_sudo_instead_of_bootstrap.sh
```

This runs, in order, and as root, exactly what the Thumbturn's six Setup steps would do (via the same `thumbturn/admin.py` code): create the `ssh-for-ai` linux account, install required packages, install the helper scripts and polkit gate policy, install and enable the systemd units, and create the SSH key pair. You can re-run it any time as every step is idempotent. Pass a different linux account name as the only argument if you don't want `ssh-for-ai`:

```sh
sudo ./install_requirements_as_sudo_instead_of_bootstrap.sh some-key-holding-linux-account
```

Differences from the bootstrap route, so you know what you are opting out of:

- The GUI **Setup** buttons will never authorize (they talk to the bootstrap helper through a dedicated polkit action, which does not exist in this setup). That is harmless once the checks are green: the buttons disappear, and the "Privileged helper not installed" banner on the Setup tab is informational, you can ignore it.
- Everything else works fully: the six checks all pass, the **Remotes** tab manages the block in `~/.ssh/config`, and the **Gate** tab and tray menu arm and disarm normally (arming asks for *your* password via polkit, disarming doesn't).
- Nothing else is different: same files installed, same units, same key pair. The Uninstall section below applies unchanged.
- You still need `sudo` for this script (of course), and you still must have [PySide6](https://pypi.org/project/PySide6/) and `pkexec` available to run the app.

### Run
Requires Debian 13 (or similar), Python 3.11+, PySide6, and `pkexec`. On Debian/Ubuntu install it with `apt install pkexec` (it is its own package and is not installed by default); on Fedora/Arch/openSUSE pkexec ships inside the `polkit` package. One-time preparation before the first run (choose one): `sudo ./bootstrap.sh` (recommended — enables the GUI's Setup buttons with your own password) or `sudo ./install_requirements_as_sudo_instead_of_bootstrap.sh` (prepares everything without the helper; see the section above).

From a checkout of this repository:

```sh
QT_QPA_PLATFORM=offscreen python3 -m thumbturn --smoke-test   # sanity check, exits 0
python3 -m thumbturn
```

or install it first:

```sh
python3 -m pip install -e .
thumbturn
```

(Equivalently `PYTHONPATH=. python3 -m thumbturn` without installing.)

The first launch starts on the **Setup** tab, locked until all six checks pass. Setup is privileged work: with the bootstrap in place, the buttons call `pkexec` on the bootstrapped helper, so polkit asks for **your** password (`auth_self`). After `install_requirements_as_sudo_instead_of_bootstrap.sh` instead of the bootstrap, all checks are already green on first launch and the buttons have nothing to do. 

Either way, completing Setup creates the `ssh-for-ai` system account (default; changeable in the UI), a dedicated `thumbturn_ed25519` key pair that lives in that account, the `thumbturn-agent`, `thumbturn-gate` and `thumbturn-log` systemd units, helper scripts in `/usr/local/sbin`, and `/etc/thumbturn.env`. Nothing is installed until you click through the steps.

Once Setup is green, the **Remotes** tab manages the hosts that will be exported to `~/.ssh/config` (a marked managed block; your own entries are preserved, and a one-time backup is kept at `~/.ssh/config.thumbturn-bak`).

Each remote is a block. On the left is its number: click it to select the row (the row is tinted, click again to deselect). Next to it are the **Remark** and, under it, **ON** / **OFF** (lit ON when the remote is on, that is, gets an entry in `~/.ssh/config` at Apply; click to switch; a remote that is OFF has its other fields dimmed, though they stay editable) and **Test**. To the right, the first line says where to connect (host alias, host address, port, username) and the key's **IP limit** and the second shows the key and what was found there: the key status, **Send key**, **Check key** and **Remove key**, then the SSH server. There is no header line: hover over a field to see its name.

Select rows to work on them: **Remove selected**, **Move up** and **Move down** act on the selected rows only. Moving rows changes their order in `~/.ssh/config` once you Apply, which matters because ssh uses the first matching Host entry. 

**Save** only stores the table; **Apply** stores it and writes it to `~/.ssh/config`. While the two differ, **Apply** writes the Remotes table's state to your `~/.ssh/config`.
 
**IP limit** (optional, blank by default) limits the key on that remote to connections from one source address, which would prevent anyone who could steal the key to use it from their own computer. Type the address the remote sees you coming from (behind NAT, your public address; through a jump host, the jump host's), or several, comma-separated; CIDR networks such as `198.51.100.0/24` work too. When used, **Send key** writes the key line as

```
from="203.0.113.7",restrict,pty ssh-ed25519 AAAA... thumbturn_ed25519
```

`from=` is the limit; `restrict` also turns off port, agent and X11 forwarding and `~/.ssh/rc` for this key, and `pty` keeps interactive terminals working. These options need OpenSSH 7.2 or newer on the remote (other SSH servers may reject the line, so the key stops working: run **Test** after sending). Send key keeps exactly one line for this machine's key: if one is there already with other options (or none), it is replaced, with a backup in `~/.ssh/authorized_keys.thumbturn-bak`. If you set the IP limit blank again, it goes back to a plain line. **Check key** also tells whether the key there carries the row's IP limit. Thumbturn remembers which limit the key on each remote has, and **Send key** starts flashing if the key is there but the row's IP limit says otherwise. Click it to bring the remote in line. The IP limit is saved with the remote and exported.

Each row's **Test** button opens a terminal (Konsole) with `ssh user@alias`, so the alias's entry in `~/.ssh/config` applies exactly as it does for an AI agent: with the gate open you should get in without a password, and with it closed ssh should ask for the remote password. The message `Load key "...": error in libcrypto` is expected when the gate is closed.


The read-only **SSH server** field shows which SSH server each remote runs, such as `OpenSSH 9.6p1`. Hover over it for the rest: the full identification string (`SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`), the software and version, the lineage (for example OpenSSH portable, packaged by Ubuntu), the SSH protocol, and when and how it was read. Every SSH server sends this string first, before any login, so reading it needs no password. It is read on:

- **Check key**, straight from the row's address and port
- every time the gate opens and every time it closes, for every enabled remote, right before the tamper check reads its `authorized_keys` (see [When the gate closes](#when-the-gate-closes)).

The last reading of each remote is saved in the config, written to exported files and read back on import. It is what the server says about itself, and a server can announce anything, so it is information, not proof. Reading it connects directly to the address and port, so a remote reachable only through a jump host shows "—".

Top right, next to the **SSH Remotes** title, is the same information for this machine: its SSH client, the `ssh` that the connections to the remotes start from (for example `This machine: OpenSSH 10.0p2`, with the details on hover, plus the crypto library it was built with). It is read once, with `ssh -V`, when Thumbturn starts, and logged; it is not saved.

The **Gate** tab (also in the tray icon menu) arms/disarms password-less access, permanently or on a 1–1800 minute timer. Below its status banner is one row of large buttons: **STOP** (closes the gate at once, no confirmation and no password, then ends the connections it let in and checks the remotes), **START: 5m**, **START: 30m**, **START: 3h**, a minutes field with its own **START**, and **OPEN** (no time limit; asks to confirm). A successful action shows only in the banner, and a failure is shown in red under the buttons. They are greyed out until Setup is complete and while a gate command is running. Arming authenticates as the desktop user via polkit (`auth_self` — your own password), while disarming needs no password (fail-closed). Under the buttons, a line sums up what the last close found; **Details…** lists it.

Run the tests with:

```sh
python3 -m unittest discover
```

</details>



## Audit log
Everything Thumbturn does is appended to one audit log, `/var/log/thumbturn.log` by default on Debian 13 (the path is `LOG_FILE` in `/etc/thumbturn.env`). Each line reads:

```
YYYY-MM-DD HH:MM:SS: [component] message
```

The components are:

- `thumbturn-app`: the desktop app. It logs start and exit, options, remotes saved or applied, setup steps, arm and disarm requests, key actions and their results, SSH servers read on Check key (and any new identification string it is told about), and gate state changes it notices (such as a timer that expired).
- `thumbturn-admin`: the privileged Setup helper. It logs each step and each file or system change it makes.
- `thumbturn-arm`, `thumbturn-disarm`, `thumbturn-grant-socket` and `thumbturn-agent-run`: the helper scripts.
- `thumbturn-gate-track`: which network connections were recorded for a signature, signatures withheld, and the connections ended when the gate closed (see [When the gate closes](#when-the-gate-closes)).
- `thumbturn-tamper-check`: the remotes' `authorized_keys` read when the gate opened and compared when it closed, with every key added or removed meanwhile (by fingerprint) and what was done about it, and each remote's SSH server identification string (or why it could not be read).
- `thumbturn-logd`: entries it refused (see below).
- `thumbturn-gate`: one entry when a connection through the open gate opens and one when it closes. The open entry names who connected: process ID, user, command line and parent process, for example `ssh pc@host` started by your AI agent. The close entry gives the duration and which agent requests passed, such as `list keys ×1, sign ×1` and `signature ×1`. Only message types are logged, never their contents. A connection cut by a gate disarm is marked as cut. Requests the gate refuses get a `refused:` entry (see [Gate allow-list](#gate-allow-list)).
- `thumbturn-agent.service` and `thumbturn-gate.service`: the systemd units, which log when they start and stop, with the result.
- `thumbturn-key-send`, `thumbturn-key-check`, `thumbturn-key-remove` and `thumbturn-ssh-test`: the Remotes tab's terminal commands (the key buttons and Test), which log the start and the exit status.
- `bootstrap.sh` and `install_requirements_as_sudo_instead_of_bootstrap.sh`.

Each component logs when it starts and when it exits or finishes, and every action in between. Key contents are never logged; key fingerprints are.

The bootstrap or the first Setup step creates the file:

- **Ownership and mode:** `root:adm`, `0640`.
- **ACL:** you get read only, and the key account (the gate's relay) gets append only.
- **Append-only:** the file is marked append-only (`chattr +a`). Nothing running as you, an AI agent included, can rewrite or truncate it.

You cannot write to the file, so nothing running as you can add lines that look like they came from the gate or the helper scripts. The app and the terminals it opens send their entries to the socket `/run/thumbturn/log.sock` instead (`thumbturn-log.socket`, listening for your account only). For each connection systemd runs `thumbturn-logd` as root. It checks with the kernel who connected, accepts only your account, and only the component names your programs use (`thumbturn-app`, `thumbturn-key-*`, `thumbturn-ssh-test`). It writes each entry on one line with its own time stamp. It refuses anything else and logs the refusal as `thumbturn-logd`. Something running as you can still write entries under those names, so read them as "something running as you said this".

The Setup check for the helper scripts fails if the file is missing, if you cannot read it, or if you can write to it (set up by an older version; run **Install scripts** again). Thumbturn does not rotate the log (logrotate cannot rename an append-only file); it grows by a few lines per action. `uninstall.sh` removes it.

## Gate allow-list
The gate does not pass everything to the key's ssh-agent. Only these requests reach it:

| Request | Message number | Used by |
|---|---|---|
| list keys | 11 | `ssh`, `ssh-add -l`, `ssh-keygen -Y sign` |
| sign | 13 | `ssh` logging in (see the note below) |
| extension `session-bind@openssh.com` | 27 | `ssh` (OpenSSH 8.9 and later) ties each signature to the host it is logging in to |
| extension `query` | 27 | clients asking which extensions the agent supports |

A signature also passes only if the gate can end the session it is for. Before a sign request reaches the agent, the gate looks up the network (TCP) connections held by the program that asked and by the programs it started, such as the `ssh` that is logging in or the jump host `ssh` of a `ProxyJump`. It records them so that closing the gate can end them. A program holding no network connection, such as `ssh-keygen -Y sign` or a tool that only relays the agent to another program, gets a refusal: `refused: sign (no network connection the gate could end at STOP)`.

The gate answers every other request itself with the same "failure" reply the agent gives for a request it does not support. It writes a line such as this to the [audit log](#audit-log):

```
2026-12-28 18:02:11: [thumbturn-gate] connection 2782072 refused: remove all keys (not on the gate's allow-list)
```

### What it prevents
While the gate is open, anything running as you can talk to the agent, including an AI agent and any tool it starts. The gate is there to let it sign with the key, and nothing else. Without the allow-list, it could also:

- **Remove the key from the agent** (`ssh-add -D`, `ssh-add -d`). Logins with the key then fail until `thumbturn-agent.service` restarts.
- **Lock the agent with a passphrase of its choosing** (`ssh-add -x`). The agent then refuses to sign until it is unlocked with that passphrase or restarted.
- **Add its own keys or load a smartcard provider into the agent** (`ssh-add`, `ssh-add -s`). The key account's agent would then hold keys and code that Thumbturn did not put there.

None of these could read the private key, which the agent never hands out, but they are ways to disrupt or tamper with the agent, and the allow-list fixes that.

It does not limit signing. While the gate is open, anything that reaches it can sign with the key and log in to your remotes. That is what the gate is for, so keep it closed when it is not needed and use the timer when it is.

### If a tool hits a snag
A tool that needs a request not on the list fails when it talks to the agent. ssh-add shows "Failed to …", and ssh shows "agent refused operation" or falls back to a password. To find out why:

1. Look for `refused:` entries from `thumbturn-gate` in `/var/log/thumbturn.log`. The line just before them, `connection … opened:`, says which program asked. The entry names the request, for example `lock agent`, `type 30` for an unknown message number, or `extension some-name@example.com`.
2. Decide whether the tool really needs that request through the gate. Most do not: adding, removing and locking keys are setup tasks for you, not for an AI agent. If you want them, run them against the agent directly as the key account, not through the gate.

To allow a request:

1. Edit `thumbturn/assets/scripts/thumbturn-gate-conn` in this repository:
   - **For a message type**, add its number to `ALLOWED`. The `REQUESTS` table in the same file lists the numbers and their names, and the full list is in the ssh-agent protocol draft (draft-ietf-sshm-ssh-agent).
   - **For an extension**, add its exact name, as shown in the `refused:` entry, to `ALLOWED_EXTENSIONS`.
   - Add a comment saying which tool needs it and why.
2. Update `test_allow_list` in `tests/test_audit.py` to match, then run the tests:
   ```bash
   python3 -B -m unittest discover -s tests
   ```
3. Install the new version. Either click **Install scripts** on the Setup tab, which shows that step as out of date after the edit, or re-run:
   ```bash
   sudo ./bootstrap.sh
   ```
4. Open the gate, try the tool again, and check the log: the request should now be counted in the `closed` entry and no longer show as `refused`.

The installed copy in `/usr/local/sbin` belongs to root, so an AI agent working through the gate cannot change the allow-list itself. If an AI agent reports that the gate refused something, treat widening the list as your decision: check the `refused:` entry, and allow only the request it names.

## When the gate closes
Closing the gate happens in three steps, in this order:

1. **Close.** The gate socket is removed at once, so no new signature can be made.
2. **Sever.** Every process that still holds a network connection the gate gave a signature for is ended (SIGTERM, then SIGKILL after 3 s). Logging in is not all a signature can buy: an ssh with `ControlMaster`/`ControlPersist` keeps a master connection open in the background, so new sessions can use it without a new signature, and `ssh -f` forks a copy that keeps a tunnel open. Each of these holds the same network connection as the ssh that logged in, so it is found and ended too. Ending a master ends every session using it. This includes ssh sessions you opened yourself while the gate was open.
3. **Check.** When the gate opened, before anyone could use the key, `thumbturn-tamper-check` read `~/.ssh/authorized_keys` and `~/.ssh/authorized_keys2` on every enabled remote, each right after reading the SSH server's identification string. With nothing from the open window left running, it reads both again and compares:
   - A key added while the gate was open, other than Thumbturn's own, is treated as tampering. It is **removed**. A copy of the file as it was, `authorized_keys.thumbturn-tamper-bak.<date>`, stays next to it on the remote. The app shows a dialog and a desktop notification.
   - A key removed meanwhile is reported, not put back.
   - A remote that cannot be reached now is reported as not checked.
   - An SSH server that now identifies itself differently (upgraded, or replaced) is reported and logged. This alone raises no alert.
   - Otherwise the app shows a short "remotes unchanged" note.

   The check signs in as the key account with the key file itself, not through the gate. It uses no ssh config, and accepts only the host keys in your `~/.ssh/known_hosts` as they were when the gate opened. Every finding goes to the audit log by key fingerprint. Opening an already open gate (a new deadline) keeps the first reading. If the computer restarted while the gate was open, the next opening checks the old window first.

What this does not cover:

- **Remote startup files.** An agent that changed `~/.bashrc` or similar on a remote can make the check see a clean file. The check runs a fixed command, but the remote's shell starts first. Look at the remote yourself if in doubt.
- **Other remote changes.** Only `authorized_keys` and `authorized_keys2` are compared: not other accounts, not `sshd_config`, not cron jobs or programs left running on the remote. An SSH key is the usual way back in, but not the only one.
- **Programs that hide where they are.** A program that runs as you can still do much that a gate cannot see: relay the agent socket through a process that holds an unrelated network connection, or take over another process (ptrace, `LD_PRELOAD`). The tracking sees through the common cases: ssh's own background copies, `ProxyJump`, `ProxyCommand`. It is not a sandbox. Run AI agents as you would run any program you do not fully trust.
- **Remotes that are not enabled, or whose Host is a pattern** (such as `*.lan`), are not checked. Neither is any host you reach in other ways, such as through a jump host the check cannot reach directly.

## Options
The **Options** tab (after Gate) holds the per-user preferences. Every change is saved immediately to `~/.config/Thumbturn/thumbturn.config.json` (under an `options` object). The settings:

- **Start Thumbturn on login** — writes `~/.config/autostart/thumbturn.desktop` when enabled (and removes it when unchecked). The checkbox always reflects the actual state of that file; Thumbturn never enables autostart on its own.
- **Window on start** — `Hidden to tray`, `Minimized` or `Shown` (default). Controls whether the window appears at launch or starts hidden with only the tray icon. It defaults to `Shown` because you need the window for Setup; switch to `Hidden to tray` once you are used to the app.
- **Default tab on start** — `Remotes` (default) or `Gate`. Which tab is selected when the window opens. Until Setup is complete, the app always starts on the Setup tab instead.
- **Color scheme** — `System` (default), `Light` or `Dark`. Applies immediately and on every start. `Light`/`Dark` use the Breeze Light/Breeze Dark color schemes for this app only (like KDE's per-app color scheme); `System` follows the desktop's color scheme.
- **Interface zoom** — `/4`, `/2`, `1:1` (default), `x2`, `x4`. Sets `QT_SCALE_FACTOR` (0.25 / 0.5 / 1 / 2 / 4) before the GUI starts; **applies after a restart** and cannot be changed live.
- **Sounds**: plays a sound when the gate is armed (`sfx/gate_on.wav`) or disarmed (`sfx/gate_off.wav`). On by default. The sound plays whenever the app sees the gate change: from the Gate tab, the tray, a terminal, or the timer running out (seen within 5 seconds). It does not play when the app starts. **Volume** (0–100 %, default 70) plays a preview when you let go of the slider, and **Play armed** / **Play disarmed** preview either sound. Playback goes through `pw-play` (PipeWire, standard on Debian 13), falling back to `paplay`. With neither installed the gate works silently, and the audit log notes it once.

The **About** tab (last tab) shows the Thumbturn logo, which is the tray icon and changes with the gate state as the tray icon does, over background rays crossing behind it. Beside the logo are the title, subtitle and punchline, followed by the credits, the version number (defined only in `thumbturn/__init__.py`) and a link to https://github.com/AtmanActive/Thumbturn. Below them is the collapsible **Environment** section: a read-only view of `/etc/thumbturn.env`, closed by default, with Reload and Copy all.

## Uninstall
There is no uninstall button (removing the helper must not be possible from the app itself). To remove everything the bootstrap, Setup and the app installed, run this from the repository as yourself, the desktop user (review it first):

```bash
./uninstall.sh
```

It asks for your sudo password for the system parts. `sudo ./uninstall.sh` also works: it re-runs itself as you, so that `~` is your home and not root's. It removes, in order:

- **The app:** quits it if it is running.
- **The gate and units:** closes the gate and its timer, then stops and removes `thumbturn-agent.service`, `thumbturn-gate.service`, `thumbturn-log.socket` and `thumbturn-log@.service`.
- **System files:** the helper scripts in `/usr/local/sbin`, `/usr/local/lib/thumbturn`, the polkit actions and rule, the audit log, `/etc/thumbturn.env`, `/run/thumbturn` (the lock, the gate's session records, the last tamper report and the SSH servers read when the gate opened and closed) and `/var/lib/thumbturn` (the tamper check's reading of the remotes).
- **The key account:** only if you type `yes` when it asks (see below).
- **Your ssh config:** Thumbturn's managed block only. The rest of `~/.ssh/config` stays as it was, and a timestamped backup of the old file is kept next to it as `config.thumbturn-uninstall-bak.<date>`.
- **Your own files:** `~/.config/Thumbturn`, `~/.cache/Thumbturn`, `~/.local/state/Thumbturnstaterc` (the file dialog's recent folders), the runtime folder `/run/user/<uid>/Thumbturn`, the autostart and menu entries, the icon, and `~/.ssh/config.thumbturn-bak`.

**Deleting the linux account holding the key** (`ssh-for-ai` by default) deletes `/var/lib/ssh-for-ai`, including the private key, and cannot be undone. The script asks before doing it, and keeps the account if you answer anything but `yes` or run it without a terminal. Before you delete it, use **Remove key** on the Remotes tab for each destination host: once the key is gone, nothing can sign in to remove it. Thumbturn's public key stays in the `authorized_keys` of any host you did not remove it from.

It is safe to run again; parts that are already gone are skipped. It leaves the packages Setup installed (`socat`, `acl` and the like), which other software may use.

Finally, you can remove the repository checkout (or, if you installed the package, `sudo apt remove thumbturn`). The `pkexec` package itself can stay; polkit is used by the system.

## Other platforms
If you would like to adjust Thumbturn to make it work on more platforms and environments, your pull requests are always welcome.


## License
Developed by AtmanActive 2026.
License: MIT.
