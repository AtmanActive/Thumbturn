#!/bin/bash
# Build the Thumbturn Debian package.
#
#     packaging/deb/build-deb.sh ARCH [OUTDIR]
#
# ARCH is a Debian architecture (amd64, arm64, ...). Thumbturn is pure
# Python, so the package contents are the same for every architecture; only
# the control file's Architecture field differs. OUTDIR defaults to dist/.
#
# Needs only dpkg-deb, gzip, python3 and coreutils: no root, no debhelper.
# Environment (optional):
#   DEB_REVISION     Debian revision, default 1 (version is <app>-<revision>)
#   DEB_MAINTAINER   "Name <email>" for the Maintainer field
#   SOURCE_DATE_EPOCH  timestamp for the changelog and file times
#                      (default: now), for reproducible builds
#
# Layout of the package:
#   /usr/bin/thumbturn                       launcher (python3 -m thumbturn)
#   /usr/share/thumbturn/thumbturn/          the application (Python + QML + assets)
#   /usr/share/thumbturn/bootstrap.sh        run by postinst: installs the
#                                            root-owned helper and polkit actions
#   /usr/share/thumbturn/uninstall.sh        removes everything Setup installed
#   /usr/share/applications/thumbturn.desktop, hicolor icon, docs
set -euo pipefail

ARCH="${1:-}"
if [[ -z "$ARCH" ]]; then
    echo "usage: $0 ARCH [OUTDIR]   (ARCH: amd64, arm64, ...)" >&2
    exit 2
fi
if ! [[ "$ARCH" =~ ^[a-z0-9-]+$ ]]; then
    echo "error: not a Debian architecture name: $ARCH" >&2
    exit 2
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUTDIR="$(mkdir -p "${2:-$ROOT/dist}" && cd "${2:-$ROOT/dist}" && pwd)"

PACKAGE=thumbturn
# The one place the version lives: thumbturn/__init__.py (read without
# importing, so building needs no PySide6).
VERSION="$(sed -n 's/^__version__ *= *"\([^"]*\)".*/\1/p' "$ROOT/thumbturn/__init__.py")"
if ! [[ "$VERSION" =~ ^[0-9][0-9A-Za-z.+~]*$ ]]; then
    echo "error: could not read a valid __version__ from thumbturn/__init__.py (got '$VERSION')" >&2
    exit 1
fi
REVISION="${DEB_REVISION:-1}"
if ! [[ "$REVISION" =~ ^[0-9A-Za-z.+~]+$ ]]; then
    echo "error: not a valid Debian revision: $REVISION" >&2
    exit 1
fi
DEB_VERSION="${VERSION}-${REVISION}"
MAINTAINER="${DEB_MAINTAINER:-AtmanActive <atmanactive@users.noreply.github.com>}"
HOMEPAGE="https://github.com/AtmanActive/Thumbturn"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(date +%s)}"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/$PACKAGE"
SHARE="$PKG/usr/share/thumbturn"
DOC="$PKG/usr/share/doc/$PACKAGE"

echo "Building ${PACKAGE}_${DEB_VERSION}_${ARCH}.deb"

# --- the application -------------------------------------------------------
install -d -m 0755 "$SHARE"
# Copy the package without caches; tests and repo-only files stay out.
(cd "$ROOT" && find thumbturn -type d -name __pycache__ -prune -o -type d -print) |
    while IFS= read -r dir; do install -d -m 0755 "$SHARE/$dir"; done
(cd "$ROOT" && find thumbturn -type d -name __pycache__ -prune -o -type f ! -name '*.py[co]' -print) |
    while IFS= read -r file; do install -m 0644 "$ROOT/$file" "$SHARE/$file"; done

# gfx/ and sfx/ are the source of truth (a source checkout uses them in
# preference to the packaged copies, see paths.py): take any file they have
# over the copy under thumbturn/assets/, so the package looks and sounds the
# same as the checkout.
overlay() {  # overlay SOURCE_DIR PACKAGED_DIR
    local rel
    (cd "$SHARE/$2" && find . -type f -print) | while IFS= read -r rel; do
        if [[ -f "$ROOT/$1/$rel" ]] && ! cmp -s "$ROOT/$1/$rel" "$SHARE/$2/$rel"; then
            install -m 0644 "$ROOT/$1/$rel" "$SHARE/$2/$rel"
            echo "  using $1/${rel#./} for $2/${rel#./}"
        fi
    done
}
overlay gfx thumbturn/assets/icons
overlay sfx thumbturn/assets/sfx

install -m 0755 "$ROOT/bootstrap.sh" "$SHARE/bootstrap.sh"
install -m 0755 "$ROOT/uninstall.sh" "$SHARE/uninstall.sh"

install -d -m 0755 "$PKG/usr/bin"
install -m 0755 "$HERE/thumbturn.sh" "$PKG/usr/bin/thumbturn"

# --- desktop integration ---------------------------------------------------
install -d -m 0755 "$PKG/usr/share/applications" "$PKG/usr/share/icons/hicolor/scalable/apps"
install -m 0644 "$ROOT/thumbturn.desktop" "$PKG/usr/share/applications/thumbturn.desktop"
ICON="$ROOT/gfx/thumbturn.svg"
[[ -f "$ICON" ]] || ICON="$ROOT/thumbturn/assets/icons/thumbturn.svg"
install -m 0644 "$ICON" "$PKG/usr/share/icons/hicolor/scalable/apps/thumbturn.svg"

# --- documentation ---------------------------------------------------------
install -d -m 0755 "$DOC"
install -m 0644 "$ROOT/README.md" "$DOC/README.md"
{
    echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
    echo "Upstream-Name: Thumbturn"
    echo "Source: $HOMEPAGE"
    echo
    echo "Files: *"
    echo "Copyright: $(sed -n 's/^Copyright (c) *//p' "$ROOT/LICENSE" | head -n 1)"
    echo "License: MIT"
    sed -n '/^Permission is hereby granted/,$p' "$ROOT/LICENSE" | sed 's/^$/./; s/^/ /'
} > "$DOC/copyright"
chmod 0644 "$DOC/copyright"
{
    echo "$PACKAGE ($DEB_VERSION) unstable; urgency=medium"
    echo
    echo "  * Release $VERSION. Changes: $HOMEPAGE/releases"
    echo
    echo " -- $MAINTAINER  $(LC_ALL=C date -u -R -d "@$SOURCE_DATE_EPOCH")"
} | gzip -9n > "$DOC/changelog.Debian.gz"
chmod 0644 "$DOC/changelog.Debian.gz"

# --- control files ---------------------------------------------------------
install -d -m 0755 "$PKG/DEBIAN"
for script in postinst prerm postrm; do
    install -m 0755 "$HERE/$script" "$PKG/DEBIAN/$script"
done

INSTALLED_SIZE="$(du -sk --exclude=DEBIAN "$PKG" | cut -f1)"
cat > "$PKG/DEBIAN/control" <<EOF
Package: $PACKAGE
Version: $DEB_VERSION
Architecture: $ARCH
Maintainer: $MAINTAINER
Installed-Size: $INSTALLED_SIZE
Depends: python3 (>= 3.11), python3-pyside6.qtcore, python3-pyside6.qtgui, python3-pyside6.qtwidgets, python3-pyside6.qtqml, qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-layouts, qml6-module-qtquick-dialogs, qml6-module-qtquick-templates, qml6-module-qtqml-workerscript, qt6-svg-plugins, pkexec, polkitd, socat, acl, openssh-client, e2fsprogs
Recommends: konsole | x-terminal-emulator, pipewire-bin | pulseaudio-utils
Section: admin
Priority: optional
Homepage: $HOMEPAGE
Description: on-demand SSH gate for AI agents
 Thumbturn lets AI agents and other local tools use password-less SSH to
 your remote hosts only while you allow it. The private key lives in a
 separate locked account; its ssh-agent is reachable through a gate that
 you open (for a set time or until you close it) from the app or its tray
 icon. Closing the gate ends the connections and checks the
 remotes for keys added meanwhile.
 .
 Installing the package also installs the privileged helper and polkit
 actions that the app's Setup tab uses (what would bootstrap.sh run from a source
 checkout). The key account, gate services and key itself are created from
 the Setup tab.
EOF

# Every file and directory: root-owned (--root-owner-group), time clamped.
find "$PKG" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

OUT="$OUTDIR/${PACKAGE}_${DEB_VERSION}_${ARCH}.deb"
dpkg-deb --root-owner-group -Zxz --build "$PKG" "$OUT" >/dev/null
echo "$OUT"
dpkg-deb --info "$OUT" | sed -n '/Package:/,/Description:/p'
