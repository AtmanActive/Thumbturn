#!/bin/bash

# This script removes all the bits and pieces that Thumbturn needed to run.
# For what was installed and how, please inspect scripts
# bootstrap.sh and install_requirements_as_sudo_instead_of_bootstrap.sh
# in this repository.
#
# Run it as yourself, the desktop user:  ./uninstall.sh
# It calls sudo for the system parts. Started with sudo, it re-runs itself
# as the user who called sudo, so that ~ means your home, not root's.
#
# It is safe to run again: whatever is already gone is skipped.
#
# Not removed: the packages Setup installed (socat, acl, openssh-client,
# policykit-1/pkexec), which other software may use, and Thumbturn's public
# key on your destination hosts (see step 6).
#
# https://github.com/AtmanActive/Thumbturn

if [ "$(id -u)" -eq 0 ]; then
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        echo "uninstall: re-running as $SUDO_USER (it uses sudo for the system parts)."
        exec sudo -u "$SUDO_USER" -- /bin/bash "$0" "$@"
    fi
    echo "uninstall: run this as the desktop user that used Thumbturn, not as root." >&2
    exit 1
fi

ENV_FILE=/etc/thumbturn.env
env_value() { sed -n "s/^$1=//p" "$ENV_FILE" 2>/dev/null | tail -n 1 | tr -d "'\""; }
KEY_USER="$(env_value KEY_USER)"; KEY_USER="${KEY_USER:-ssh-for-ai}"
LOG_FILE="$(env_value LOG_FILE)"; LOG_FILE="${LOG_FILE:-/var/log/thumbturn.log}"
LOCK_FILE="$(env_value LOCK_FILE)"; LOCK_FILE="${LOCK_FILE:-/run/thumbturn/thumbturn.lock}"
CONFIG_HOME="${XDG_CONFIG_HOME:-$HOME/.config}"
DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
CACHE_HOME="${XDG_CACHE_HOME:-$HOME/.cache}"
STATE_HOME="${XDG_STATE_HOME:-$HOME/.local/state}"
RUNTIME_HOME="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"

echo "uninstall: removing Thumbturn for $(id -un) (key account: $KEY_USER)."
sudo -v || { echo "uninstall: sudo is needed for the system parts." >&2; exit 1; }

# 0. Quit the app if it is running, so it cannot write its files again
#    after they are removed. It quits cleanly on SIGTERM.
APP_PATTERN='(^|/)python3[.0-9]* (-[^ ]+ )*(-m thumbturn|[^ ]*/bin/thumbturn)( |$)'
if pkill -TERM -u "$(id -u)" -f "$APP_PATTERN"; then
    for _ in $(seq 50); do
        pgrep -u "$(id -u)" -f "$APP_PATTERN" >/dev/null || break
        sleep 0.1
    done
    if pgrep -u "$(id -u)" -f "$APP_PATTERN" >/dev/null; then
        echo "uninstall: the Thumbturn app is still running; quit it from the tray and run this again." >&2
        exit 1
    fi
    echo "uninstall: quit the Thumbturn app"
fi

# 1. Close the gate first (also stops the timer). If the disarm helper is
#    already gone, stop the units directly.
if [ -x /usr/local/sbin/thumbturn-disarm ]; then
    sudo /usr/local/sbin/thumbturn-disarm
fi
sudo systemctl stop thumbturn-off.timer thumbturn-gate.service 2>/dev/null

# 2. Stop and disable the agent unit and the audit log socket, remove the
#    units, reload systemd
sudo systemctl disable --now thumbturn-agent.service thumbturn-log.socket 2>/dev/null
sudo rm -f /etc/systemd/system/thumbturn-agent.service /etc/systemd/system/thumbturn-gate.service \
           /etc/systemd/system/thumbturn-log.socket /etc/systemd/system/thumbturn-log@.service
sudo systemctl daemon-reload
sudo systemctl reset-failed thumbturn-agent.service thumbturn-gate.service \
    thumbturn-off.service thumbturn-off.timer thumbturn-log.socket 2>/dev/null

# 3. Remove the helper scripts and the installed library
#    (thumbturn-admin and /usr/local/lib/thumbturn exist only if bootstrap.sh was used)
sudo rm -f /usr/local/sbin/thumbturn-agent-run /usr/local/sbin/thumbturn-arm \
           /usr/local/sbin/thumbturn-disarm /usr/local/sbin/thumbturn-grant-socket \
           /usr/local/sbin/thumbturn-log /usr/local/sbin/thumbturn-logd \
           /usr/local/sbin/thumbturn-gate-conn /usr/local/sbin/thumbturn-gate-track \
           /usr/local/sbin/thumbturn-tamper-check /usr/local/sbin/thumbturn-admin
sudo rm -rf /usr/local/lib/thumbturn

# 4. Remove polkit actions and the desktop-user rule
sudo rm -f /usr/share/polkit-1/actions/thumbturn.policy \
           /usr/share/polkit-1/actions/thumbturn-admin.policy \
           /etc/polkit-1/rules.d/thumbturn.rules

# 5. Remove the audit log (LOG_FILE in /etc/thumbturn.env; Debian 13 default
#    /var/log/thumbturn.log). It is append-only (chattr +a), so clear that first.
if [ -e "$LOG_FILE" ]; then
    sudo chattr -a "$LOG_FILE" 2>/dev/null
    sudo rm -f "$LOG_FILE"
fi

# 5b. Remove the environment file, the lock file, the runtime directory
#     (lock, gate session records, the last tamper report) and the tamper
#     check's state (the authorized_keys read when the gate last opened)
sudo rm -f "$ENV_FILE" "$LOCK_FILE"
sudo rm -rf /run/thumbturn /var/lib/thumbturn

# 6. Delete the key-owning account — DESTRUCTIVE: this deletes
#    /var/lib/<account>, including the private key. Do this only if you will
#    never need the key again. Remove the matching public key from every
#    destination host's authorized_keys first (the app's Remotes tab,
#    Remove key), because without the key nothing can sign in to remove it.
#    It asks first; without a terminal to ask on, it keeps the account.
if getent passwd "$KEY_USER" >/dev/null; then
    key_home="$(getent passwd "$KEY_USER" | cut -d: -f6)"
    key_uid="$(id -u "$KEY_USER")"
    if ! [[ "$KEY_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] || [ "$KEY_USER" = root ] \
            || [ "$KEY_USER" = "$(id -un)" ] || [ "$key_uid" -ge 1000 ] \
            || [ "$key_home" != "/var/lib/$KEY_USER" ]; then
        echo "uninstall: $KEY_USER (uid $key_uid, home $key_home) does not look like Thumbturn's key account; not deleting it." >&2
    elif [ -t 0 ]; then
        echo
        echo "Delete the account $KEY_USER and its home $key_home, including the private key?"
        echo "Its public key stays on any destination host you sent it to."
        read -r -p "Type yes to delete, anything else to keep it: " answer
        if [ "$answer" = yes ]; then
            sudo pkill -KILL -u "$KEY_USER" 2>/dev/null
            sudo userdel -r "$KEY_USER" 2>&1 | grep -v 'mail spool .* not found'
            if getent group "$KEY_USER" >/dev/null; then
                sudo groupdel "$KEY_USER"
            fi
            if getent passwd "$KEY_USER" >/dev/null; then
                echo "uninstall: could not delete $KEY_USER." >&2
            else
                echo "uninstall: deleted the account $KEY_USER and $key_home"
            fi
        else
            echo "uninstall: kept the account $KEY_USER and its key."
        fi
    else
        echo "uninstall: no terminal to ask on; kept the account $KEY_USER and its key." >&2
    fi
fi



# 7. Remove Thumbturn's managed block from ~/.ssh/config.
#    Delete only the managed block: everything between the lines
#    "# BEGIN thumbturn (managed; do not edit)" and
#    "# END thumbturn (managed; do not edit)" inclusive.
#    Everything else in the file is kept verbatim. A timestamped backup is
#    written to ~/.ssh/config.thumbturn-uninstall-bak.<date> before editing.
SSH_CONFIG="$HOME/.ssh/config"
if [ -f "$SSH_CONFIG" ] && ! grep -q '^# BEGIN thumbturn (managed; do not edit)' "$SSH_CONFIG"; then
    echo "uninstall: no Thumbturn block in $SSH_CONFIG — nothing to do."
elif [ -f "$SSH_CONFIG" ]; then
    BACKUP="$SSH_CONFIG.thumbturn-uninstall-bak.$(date +%Y%m%d-%H%M%S)"
    if ! cp -p "$SSH_CONFIG" "$BACKUP"; then
        echo "uninstall: could not back up $SSH_CONFIG to $BACKUP — leaving it untouched." >&2
    else
        TMP_CONFIG="$SSH_CONFIG.thumbturn-uninstall.$$"
        # Drop the managed block; tolerate CRLF line endings. Keep everything else.
        awk '
            { line = $0; sub(/\r$/, "", line) }
            line == "# BEGIN thumbturn (managed; do not edit)" { inblock = 1; next }
            line == "# END thumbturn (managed; do not edit)"   { inblock = 0; next }
            !inblock { print }
        ' "$SSH_CONFIG" | awk 'NF { found = 1 } found' > "$TMP_CONFIG"
        chmod 600 "$TMP_CONFIG"
        if [ ! -s "$TMP_CONFIG" ]; then
            # Nothing but the managed block was in the file: leave an empty
            # (but valid) config rather than deleting the file.
            : > "$TMP_CONFIG"
            chmod 600 "$TMP_CONFIG"
        fi
        if command -v ssh >/dev/null 2>&1 && ! ssh -G -F "$TMP_CONFIG" localhost >/dev/null 2>&1; then
            echo "uninstall: $SSH_CONFIG failed to parse after removing the managed block;" >&2
            echo "           your original was kept at $BACKUP — not touching $SSH_CONFIG." >&2
            rm -f "$TMP_CONFIG"
        else
            mv "$TMP_CONFIG" "$SSH_CONFIG"
            chmod 600 "$SSH_CONFIG"
            echo "uninstall: removed Thumbturn's managed block from $SSH_CONFIG (backup: $BACKUP)"
        fi
    fi
else
    echo "uninstall: no $SSH_CONFIG — nothing to do."
fi



# 8. Remove Thumbturn's own state and its Qt cache, the KDE file dialog's
#    memory of Export/Import folders, and the runtime scratch dir (terminal
#    scripts and key-check results; tmpfs, so it would go at logout anyway).
rm -rf "$CONFIG_HOME/Thumbturn" "$CACHE_HOME/Thumbturn" "$RUNTIME_HOME/Thumbturn"
rm -f "$STATE_HOME/Thumbturnstaterc"

# 8b. Remove the desktop integration the app installs for itself: the
#     autostart entry, the menu entry and the icon.
rm -f "$CONFIG_HOME/autostart/thumbturn.desktop" \
      "$DATA_HOME/applications/thumbturn.desktop" \
      "$DATA_HOME/icons/hicolor/scalable/apps/thumbturn.svg"
if command -v update-desktop-database >/dev/null 2>&1 && [ -d "$DATA_HOME/applications" ]; then
    update-desktop-database "$DATA_HOME/applications" 2>/dev/null
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1 && [ -f "$DATA_HOME/icons/hicolor/icon-theme.cache" ]; then
    gtk-update-icon-cache -q -t "$DATA_HOME/icons/hicolor" 2>/dev/null
fi
# systemd turns autostart entries into app-thumbturn@autostart.service under
# /run/user/<uid>; reloading the user manager drops it now, not at next login.
systemctl --user daemon-reload 2>/dev/null

# 9. Remove ssh config backup, if any
rm -f "$HOME/.ssh/config.thumbturn-bak"

echo "uninstall: done."
