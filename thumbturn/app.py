"""Application entry point: QApplication + tray + QML engine."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from . import appearance, audit, paths


def _prepare_smoke_environment() -> str | None:
    """Redirect config into a temp dir for --smoke-test; return the dir."""
    tmp = tempfile.mkdtemp(prefix="thumbturn-smoke-")
    os.environ["XDG_CONFIG_HOME"] = tmp
    return tmp


def _install_desktop_integration() -> None:
    """Best-effort: make the desktop entry and icon resolvable.

    Copies the main icon (thumbturn.svg) into ~/.local/share/icons/hicolor and writes
    ~/.local/share/applications/thumbturn.desktop with StartupWMClass=thumbturn
    (matching QGuiApplication's desktopFileName). Never raises; the app must
    start even if this fails. Skipped when the Debian package's system-wide
    entry and icon are installed: a per-user copy would shadow them and stay
    in the menu after the package is removed.
    """
    if paths.SYSTEM_DESKTOP_ENTRY.is_file():
        return
    try:
        home = Path.home()
        icon_dir = home / ".local" / "share" / "icons" / "hicolor" / "scalable" / "apps"
        icon_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(paths.ICON_MAIN, icon_dir / "thumbturn.svg")

        apps_dir = home / ".local" / "share" / "applications"
        apps_dir.mkdir(parents=True, exist_ok=True)

        from . import desktop

        (apps_dir / "thumbturn.desktop").write_text(
            desktop.desktop_entry_text(autostart=False), encoding="utf-8"
        )

        audit.log(f"installed desktop entry {apps_dir / 'thumbturn.desktop'} "
                  f"and icon {icon_dir / 'thumbturn.svg'}")

        for tool, target in (
            ("update-desktop-database", apps_dir),
            ("gtk-update-icon-cache", icon_dir.parent.parent),  # .../hicolor
        ):
            exe = shutil.which(tool)
            if not exe:
                continue
            try:
                subprocess.run(
                    [exe, str(target)],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=10,
                )
            except Exception:
                pass
    except Exception as exc:
        # Best effort only; never block startup on desktop integration.
        audit.log(f"desktop integration skipped: {exc}")


def _username() -> str:
    try:
        from . import desktop

        return desktop.current_username()
    except Exception:
        return str(os.getuid())


def _quit_on_signals(app) -> None:
    """Quit cleanly on SIGTERM/SIGINT/SIGHUP, so "exited" is logged.

    Python runs signal handlers only between bytecodes; the timer gives it
    that chance while Qt's event loop is idle.
    """
    import signal

    from PySide6.QtCore import QTimer

    def _handler(signum, _frame):
        audit.log(f"received {signal.Signals(signum).name}; quitting")
        app.quit()

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        try:
            signal.signal(sig, _handler)
        except (OSError, ValueError):
            pass
    timer = QTimer(app)
    timer.timeout.connect(lambda: None)
    timer.start(500)


TAB_INDEX = {"setup": 0, "remotes": 1, "gate": 2}


def startup_tab_index(default_tab: str, setup_ready: bool) -> int:
    """Setup until Setup is complete, whatever the option says; then the
    chosen default tab (Remotes if the option is unknown)."""
    if not setup_ready:
        return TAB_INDEX["setup"]
    return TAB_INDEX.get(str(default_tab), TAB_INDEX["remotes"])


# Tray gate actions, in the Gate tab's order (its minutes field + START is
# left out). Each entry: menu text, then minutes, "stop" or "open".
TRAY_GATE_ACTIONS = (
    ("STOP", "stop"),
    ("START: 5m", 5),
    ("START: 30m", 30),
    ("START: 3h", 180),
    ("OPEN…", "open"),
)

OPEN_CONFIRM_TEXT = ("The gate will stay open until you disarm it or reboot. Any program "
                     "running as you will be able to use the password-less SSH "
                     "until then. Continue?")


def add_tray_gate_actions(menu, backend, confirm_open) -> list:
    """Add the gate actions to the tray ``menu``. STOP and the STARTs act at
    once; OPEN acts only if ``confirm_open()`` returns True (as on the Gate
    tab). Returns the QActions, to enable or disable them together."""
    from PySide6.QtGui import QAction

    actions = []
    for text, what in TRAY_GATE_ACTIONS:
        action = QAction(text, menu)
        if what == "stop":
            def run():
                audit.log("tray menu: STOP")
                backend.disarmGate()
        elif what == "open":
            def run():
                if confirm_open():
                    audit.log("tray menu: OPEN (confirmed)")
                    backend.armGatePermanent()
        else:
            def run(minutes=what, text=text):
                audit.log(f"tray menu: {text}")
                backend.armGate(minutes)
        action.triggered.connect(lambda checked=False, run=run: run())
        menu.addAction(action)
        actions.append(action)
    return actions


def _load_options():
    """Read options without touching the backend (safe before QApplication)."""
    try:
        from .config import ThumbturnConfig, load_config

        return load_config().options
    except Exception:
        from .config import OptionsState

        return OptionsState()


def main() -> int:
    smoke_test = "--smoke-test" in sys.argv
    argv = [a for a in sys.argv if a != "--smoke-test"]

    if smoke_test:
        _prepare_smoke_environment()
    else:
        # Only the real app writes to the audit log (not the smoke test).
        audit.enable()
        audit.log(f"started (pid {os.getpid()}, user {_username()})")

    options = _load_options()
    if options.zoom != 1.0:
        # QT_SCALE_FACTOR must be set before the application is created.
        os.environ["QT_SCALE_FACTOR"] = f"{options.zoom:g}"

    from PySide6.QtCore import QObject, QTimer, QUrl
    from PySide6.QtGui import QAction, QGuiApplication, QIcon
    from PySide6.QtQml import QQmlApplicationEngine
    from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

    if not smoke_test:
        _install_desktop_integration()

    app = QApplication(argv)
    appearance.apply_color_scheme(app, options.color_scheme)
    app.setApplicationName("Thumbturn")
    app.setOrganizationName("Thumbturn")
    app.setDesktopFileName("thumbturn")
    app.setWindowIcon(
        QIcon(str(paths.ICON_MAIN)) if paths.ICON_MAIN.is_file() else QIcon()
    )
    # Closing the window keeps the tray alive; only Quit really exits.
    app.setQuitOnLastWindowClosed(False)
    app.aboutToQuit.connect(lambda: audit.log("exited"))
    _quit_on_signals(app)

    from .backend import Backend

    backend = Backend()

    def icon(name: str) -> QIcon:
        icon_path = getattr(paths, name)
        if icon_path.is_file():
            return QIcon(str(icon_path))
        return QIcon.fromTheme("preferences-system-network")

    icon_main = icon("ICON_MAIN")
    icon_locked = icon("ICON_LOCKED")
    icon_unlocked = icon("ICON_UNLOCKED")

    engine = QQmlApplicationEngine()
    engine.rootContext().setContextProperty("backend", backend)
    qml_file = paths.PACKAGE_DIR / "qml" / "Main.qml"
    engine.load(QUrl.fromLocalFile(str(qml_file)))
    roots = engine.rootObjects()
    if not roots:
        print("error: failed to load QML (see messages above)", file=sys.stderr)
        audit.log("exited: failed to load QML")
        return 1
    window = roots[0]

    # Apply the startup window state and default tab before (possibly) showing.
    tab_bar = window.findChild(QObject, "tabBar")
    if tab_bar is not None:
        tab_index = startup_tab_index(options.default_tab, backend.setupReady)
        if not backend.setupReady:
            audit.log("setup not complete: starting on the Setup tab")
        tab_bar.setProperty("currentIndex", tab_index)

    window_state = str(getattr(options, "window_state", "shown"))
    if window_state == "shown":
        window.show()
        window.raise_()
        window.requestActivate()
    elif window_state == "minimized":
        window.showMinimized()
    # else: "tray" — keep the window hidden; the tray icon opens it.

    # ---------------- tray ----------------
    tray = QSystemTrayIcon(icon_main, app)
    tray.setToolTip("Thumbturn — SSH gate")

    menu = QMenu()
    open_action = QAction("Show Thumbturn", menu)
    open_action.triggered.connect(lambda: _toggle_window(window))
    # The tray actions below are audited where they act (Backend).
    menu.addAction(open_action)
    menu.addSeparator()
    def _confirm_open() -> bool:
        from PySide6.QtWidgets import QMessageBox

        answer = QMessageBox.question(None, "Arm permanently?", OPEN_CONFIRM_TEXT,
                                      QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        return answer == QMessageBox.Yes

    gate_actions = add_tray_gate_actions(menu, backend, _confirm_open)
    menu.addSeparator()
    quit_action = QAction("Quit", menu)
    def _quit_from_tray() -> None:
        audit.log("quit requested from the tray menu")
        app.quit()

    quit_action.triggered.connect(_quit_from_tray)
    menu.addAction(quit_action)
    tray.setContextMenu(menu)

    def _refresh_tray() -> None:
        mode = backend.gateMode
        # Same choice as the About tab's logo (paths.gate_icon).
        tray.setIcon({paths.ICON_UNLOCKED: icon_unlocked, paths.ICON_LOCKED: icon_locked}
                     .get(paths.gate_icon(mode), icon_main))
        usable = backend.setupReady and not backend.busy
        for action in gate_actions:
            action.setEnabled(usable)
        state = {"off": "off", "permanent": "armed", "timed": "armed (timed)"}.get(mode, "unknown")
        tray.setToolTip(f"Thumbturn — gate {state}")

    def _toggle_window(win) -> None:
        if win.isVisible():
            win.hide()
        else:
            win.show()
            win.raise_()
            win.requestActivate()

    backend.gateChanged.connect(_refresh_tray)
    backend.setupReadyChanged.connect(_refresh_tray)
    backend.busyChanged.connect(_refresh_tray)

    def _tray_activated(reason):
        if reason == QSystemTrayIcon.Trigger:
            _toggle_window(window)

    tray.activated.connect(_tray_activated)
    # A tamper report with findings also reaches the desktop's notifications
    # (the window may be hidden in the tray).
    backend.tamperAlert.connect(
        lambda title, details: tray.showMessage(
            f"Thumbturn: {title}", details.splitlines()[0] if details else title,
            QSystemTrayIcon.Warning, 15000))
    tray.show()
    _refresh_tray()

    if smoke_test:
        def _finish():
            print("Thumbturn smoke test: started OK", flush=True)
            app.quit()

        QTimer.singleShot(1000, _finish)

    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
