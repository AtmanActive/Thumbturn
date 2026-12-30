#!/bin/bash
# install_requirements_as_sudo_instead_of_bootstrap.sh
#
# Alternative to `sudo ./bootstrap.sh` + clicking through the Setup tab.
#
# What this does: runs, as root, the same six privileged steps the Setup
# buttons would run (via thumbturn/admin.py — the exact code paths the GUI
# uses), in the correct order:
#
#   1. create-account     system account for the key, locked, nologin shell
#   2. install-packages   socat, acl, openssh-client, pkexec (distro-aware)
#   3. install-scripts    helper scripts in /usr/local/sbin, polkit actions,
#                         /etc/thumbturn.env
#   4. install-systemd    thumbturn-agent/thumbturn-gate units, agent enabled
#   5. create-key         ed25519 key pair owned by the account; the agent
#                         is (re)started afterwards
#   6. config reconciliation: if the app has no config yet, one is written
#                         naming this key account; if it has one and it
#                         names a different account, you are warned (never
#                         overwritten silently).
#
# What this does NOT do:
#   - It does NOT install /usr/local/sbin/thumbturn-admin or the
#     thumbturn-admin polkit action — that is what bootstrap.sh is for.
#     Consequence: the Setup tab buttons in the GUI will never authorize
#     (they talk to the helper through polkit). That is fine once all six
#     checks are green: the buttons hide themselves. The "Privileged helper
#     not installed" banner on the Setup tab stays visible; it is
#     informational only, you can ignore it.
#   - Everything else works fully: the Remotes tab (managed ~/.ssh/config
#     block), the Gate tab and tray menu. Arming asks for YOUR password via
#     polkit (auth_self); disarming asks for none.
#
# Safe to re-run: every step is idempotent.
#
# Every step is recorded in the audit log (LOG_FILE in /etc/thumbturn.env,
# default /var/log/thumbturn.log); admin.py logs its own actions there too.
#
# Usage:
#   sudo ./install_requirements_as_sudo_instead_of_bootstrap.sh [key-account]
#
# The key account defaults to "ssh-for-ai" (override with the first argument).

set -euo pipefail

if [[ "$(id -u)" -ne 0 ]]; then
    printf 'error: run me with sudo: sudo %s [key-account]\n' "$0" >&2
    exit 1
fi

# Audit log: LOG_FILE from /etc/thumbturn.env (Debian 13 default
# /var/log/thumbturn.log). Lines: "YYYY-MM-DD HH:MM:SS: [component] message".
# "|| true": on a fresh system there is no env file yet, and under pipefail
# the failing sed would end the script here.
LOG_FILE="$(sed -n 's/^LOG_FILE=//p' /etc/thumbturn.env 2>/dev/null | tail -n 1 | tr -d "'\"" || true)"
LOG_FILE="${LOG_FILE:-/var/log/thumbturn.log}"
audit() {
    # Created 0640 if missing; admin.py ensure-log then sets its group,
    # ACL and append-only flag. Logging never stops the script.
    (umask 027; printf '%s: [install_requirements_as_sudo_instead_of_bootstrap.sh] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "${*//$'\n'/ | }" \
        >> "$LOG_FILE") 2>/dev/null || true
}
audit "started (args: ${*:-none}; by uid ${SUDO_UID:-$EUID}${SUDO_USER:+ ($SUDO_USER) via sudo})"
trap 'audit "exited (status $?)"' EXIT

KEY_USER="${1:-ssh-for-ai}"

DESKTOP_USER="${SUDO_USER:-}"
if [[ -z "$DESKTOP_USER" || "$DESKTOP_USER" == "root" ]]; then
    printf 'error: run via sudo from your desktop account (SUDO_USER is unset or root).\n' >&2
    exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="$(command -v python3 || true)"

if [[ ! -f "$REPO_ROOT/thumbturn/admin.py" ]]; then
    printf 'error: %s not found — run this from the Thumbturn repository.\n' "$REPO_ROOT/thumbturn/admin.py" >&2
    exit 1
fi
if [[ -z "$PYTHON" ]]; then
    printf 'error: python3 not found.\n' >&2
    exit 1
fi

printf 'Thumbturn manual preparation (no bootstrap)\n'
printf '  repository : %s\n' "$REPO_ROOT"
printf '  key account: %s\n' "$KEY_USER"
printf '  desktop    : %s\n\n' "$DESKTOP_USER"

run() {
    printf '\n==> %s\n' "$*"
    audit "running: $*"
    "$@"
}

cd "$REPO_ROOT"

run "$PYTHON" thumbturn/admin.py create-account   --keyuser "$KEY_USER" --desktop-user "$DESKTOP_USER"
run "$PYTHON" thumbturn/admin.py install-packages --keyuser "$KEY_USER" --desktop-user "$DESKTOP_USER"
run "$PYTHON" thumbturn/admin.py install-scripts  --keyuser "$KEY_USER" --desktop-user "$DESKTOP_USER"
run "$PYTHON" thumbturn/admin.py install-systemd  --keyuser "$KEY_USER" --desktop-user "$DESKTOP_USER"
run "$PYTHON" thumbturn/admin.py create-key       --keyuser "$KEY_USER" --desktop-user "$DESKTOP_USER"

# ---------------------------------------------------------------------------
# Make sure the app will look for the same account we just created.
# The app reads $XDG_CONFIG_HOME/Thumbturn/thumbturn.config.json
# (default ~/.config/Thumbturn/thumbturn.config.json, XDG is not visible
# through sudo, so we use the invoking user's home).
# If no config exists yet, create one naming $KEY_USER so the app's default
# (which is always "ssh-for-ai") can't point at the wrong account.
# If a config exists, only the embedded account name is relevant here; if it
# does not match what we installed, say so loudly but don't overwrite it.
# ---------------------------------------------------------------------------

DESKTOP_HOME="$(getent passwd "$DESKTOP_USER" | cut -d: -f6)"
CFG_DIR="$DESKTOP_HOME/.config/Thumbturn"
CFG_FILE="$CFG_DIR/thumbturn.config.json"

if [[ ! -d "$DESKTOP_HOME" ]]; then
    printf 'warning: cannot resolve home for %s; the app will default to ssh-for-ai — set the account name in the app if you used a custom one.\n' "$DESKTOP_USER" >&2
else
    if [[ -f "$CFG_FILE" ]]; then
        existing="$(python3 - "$CFG_FILE" <<'PY'
import json, sys
try:
    with open(sys.argv[1]) as fh:
        print(json.load(fh).get("linux_account_for_ssh_key", ""))
except Exception as exc:
    print(f"unreadable: {exc}")
PY
)"
        if [[ "$existing" == "$KEY_USER" ]]; then
            printf 'config already names %s — nothing to change in %s\n' "$KEY_USER" "$CFG_FILE"
            audit "app config $CFG_FILE already names $KEY_USER; unchanged"
        else
            printf 'WARNING: %s already contains linux_account_for_ssh_key=%s, but this script installed account %s.\n' "$CFG_FILE" "$existing" "$KEY_USER" >&2
            printf '         The app will use %s. To make them match, either re-run this script with that name,\n' "$existing" >&2
            printf '         or set the SSH key account in the app Setup tab and click Save.\n' >&2
            audit "warning: app config $CFG_FILE names $existing, not $KEY_USER; unchanged"
        fi
    else
        install -d -m 700 -o "$DESKTOP_USER" -g "$(id -gn "$DESKTOP_USER")" "$CFG_DIR"
        printf '{\n  "version": 1,\n  "linux_account_for_ssh_key": "%s",\n  "hosts": [],\n  "gate": { "mode": "off", "armed_at": null, "expires_at": null, "minutes": null }\n}\n' "$KEY_USER" > "$CFG_FILE"
        chown "$DESKTOP_USER:$(id -gn "$DESKTOP_USER")" "$CFG_FILE"
        chmod 600 "$CFG_FILE"
        printf 'wrote %s (account: %s)\n' "$CFG_FILE" "$KEY_USER"
        audit "wrote app config $CFG_FILE (account: $KEY_USER)"
    fi
fi

printf '\nDone. Open the app and check the Setup tab — all six checks should be green.\n'
printf 'The Setup buttons will stay unauthorized without bootstrap.sh (see README); ignore the banner.\n'
printf 'Remotes and Gate tabs (and the tray icon) work without bootstrap.\n'
printf 'Audit log: %s\n' "$LOG_FILE"
audit "finished"

