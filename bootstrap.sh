#!/bin/bash
# Thumbturn bootstrap. Installs the root-owned privileged helper and the
# polkit policy so the app's buttons can authenticate as YOU (not root).
#
# Run once, as root, from the repository root:
#
#     sudo ./bootstrap.sh
#
# Idempotent: safe to re-run to update an existing installation. It:
#   1. copies thumbturn/admin.py and thumbturn/assets/ into /usr/local/lib/thumbturn/
#   2. installs /usr/local/sbin/thumbturn-admin (root-owned 0755 wrapper)
#   3. installs /usr/share/polkit-1/actions/thumbturn.policy (gate arm/disarm)
#   4. installs /usr/share/polkit-1/actions/thumbturn-admin.policy
#      (setup actions, allow_active=auth_self: you authenticate as yourself)
#   5. asks polkit to reload the policies (best effort)
#   6. creates the audit log (admin.py ensure-log) and records every step in it
#
# It does NOT create the ssh-for-ai account or touch sudoers, /etc/sudoers.d,
# ~/.ssh or systemd units. Those are the app's Setup steps, driven from the GUI.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
    echo "error: run as root: sudo ./bootstrap.sh" >&2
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
    (umask 027; printf '%s: [bootstrap.sh] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "${*//$'\n'/ | }" \
        >> "$LOG_FILE") 2>/dev/null || true
}
audit "started (by uid ${SUDO_UID:-$EUID}${SUDO_USER:+ ($SUDO_USER) via sudo})"
trap 'audit "exited (status $?)"' EXIT

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${HERE}/thumbturn"

if [[ ! -f "${SRC}/admin.py" ]]; then
    echo "error: ${SRC}/admin.py not found; run this from the repository root" >&2
    audit "error: ${SRC}/admin.py not found"
    exit 1
fi
if [[ ! -d "${SRC}/assets" ]]; then
    echo "error: ${SRC}/assets not found; run this from the repository root" >&2
    audit "error: ${SRC}/assets not found"
    exit 1
fi

LIB=/usr/local/lib/thumbturn
SBIN=/usr/local/sbin
POLKIT_DIR=/usr/share/polkit-1/actions
WRAPPER="${SBIN}/thumbturn-admin"

echo "Thumbturn bootstrap"
echo "  source: ${SRC}"
echo "  lib:    ${LIB}"
echo "  sbin:   ${WRAPPER}"
echo "  polkit: ${POLKIT_DIR}/thumbturn{,-admin}.policy"
echo

# 1. Library tree: root-owned, 0755 dirs, 0644 files. Rebuilt from scratch so
#    re-runs also clear out files removed upstream.
if [[ "$LIB" == /usr/local/lib/thumbturn ]]; then
    rm -rf -- "$LIB"
fi
install -d -o root -g root -m 0755 "$LIB"
(cd "$SRC/assets" && find . -type d -print0) | while IFS= read -r -d '' dir; do
    install -d -o root -g root -m 0755 "${LIB}/assets/${dir}"
done
(cd "$SRC/assets" && find . -type f -print0) | while IFS= read -r -d '' file; do
    install -o root -g root -m 0644 "${SRC}/assets/${file}" "${LIB}/assets/${file}"
done
install -o root -g root -m 0644 "${SRC}/admin.py" "${LIB}/admin.py"
echo "installed ${LIB}/admin.py and ${LIB}/assets/"
audit "installed ${LIB}/admin.py and ${LIB}/assets/ from ${SRC} (root:root, 0755/0644)"

# 2. Wrapper: fixed path, root-owned, what polkit authorizes -----------------
install -d -o root -g root -m 0755 "$SBIN"   # base-files makes it; be sure
cat > "${WRAPPER}" <<'EOF'
#!/bin/sh
exec /usr/bin/python3 /usr/local/lib/thumbturn/admin.py "$@"
EOF
chmod 0755 "${WRAPPER}"
chown root:root "${WRAPPER}"
echo "installed ${WRAPPER}"
audit "installed ${WRAPPER} (0755 root:root)"

# 3. Gate arm/disarm policy (unchanged; same file the app installs) ---------
install -o root -g root -m 0644 "${SRC}/assets/polkit/thumbturn.policy" "${POLKIT_DIR}/thumbturn.policy"
echo "installed ${POLKIT_DIR}/thumbturn.policy"
audit "installed ${POLKIT_DIR}/thumbturn.policy (0644 root:root)"

# 4. Admin policy: the setup actions, authenticated as the calling user ------
cat > "${POLKIT_DIR}/thumbturn-admin.policy" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1.0/policyconfig.dtd">
<policyconfig>
  <vendor>Thumbturn</vendor>
  <vendor_url>https://github.com/AtmanActive/Thumbturn</vendor_url>
  <action id="thumbturn.admin">
    <description>Configure the Thumbturn SSH gate</description>
    <message>Authentication is required to configure the Thumbturn SSH gate</message>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>auth_self</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/local/sbin/thumbturn-admin</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
EOF
chmod 0644 "${POLKIT_DIR}/thumbturn-admin.policy"
chown root:root "${POLKIT_DIR}/thumbturn-admin.policy"
echo "installed ${POLKIT_DIR}/thumbturn-admin.policy"
audit "installed ${POLKIT_DIR}/thumbturn-admin.policy (0644 root:root)"

# 5. Ask polkit to reload its policies (best effort) --------------------------
if systemctl try-restart polkit.service >/dev/null 2>&1; then
    echo "polkit reloaded"
    audit "reloaded polkit.service"
else
    echo "note: could not reload polkit via systemctl (continuing; policies are read on demand)"
    audit "could not reload polkit.service (policies are read on demand)"
fi

# 6. Audit log: create it with its permissions, so the app can log too -------
if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != root ]]; then
    if /usr/bin/python3 "${LIB}/admin.py" ensure-log --desktop-user "${SUDO_USER}"; then
        :
    else
        echo "note: could not prepare the audit log ${LOG_FILE} (the Setup steps will retry)"
    fi
else
    echo "note: run through sudo from your desktop account to prepare the audit log now;"
    echo "      otherwise the first Setup step creates it."
    audit "audit log permissions left to the Setup steps (no SUDO_USER)"
fi

echo
echo "Done. Next steps:"
echo "  1. Run the app:  python3 -m thumbturn"
echo "  2. On the Setup tab, click the buttons — polkit will ask for YOUR password."
echo "  3. Re-run this bootstrap any time you update the repository; it is idempotent."
echo "Audit log: ${LOG_FILE}"
audit "finished"
