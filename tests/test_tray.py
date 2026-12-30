import os
import unittest
from unittest import mock

from thumbturn import app as app_module


class TrayGateActionsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication

        cls.app = QApplication.instance() or QApplication([])

    def build(self, confirm=True):
        from PySide6.QtWidgets import QMenu

        backend = mock.Mock()
        menu = QMenu()
        self.addCleanup(menu.deleteLater)
        confirm_open = mock.Mock(return_value=confirm)
        actions = app_module.add_tray_gate_actions(menu, backend, confirm_open)
        return menu, backend, confirm_open, actions

    def test_order_matches_gate_tab_without_custom_start(self):
        menu, _, _, actions = self.build()
        self.assertEqual([a.text() for a in actions],
                         ["STOP", "START: 5m", "START: 30m", "START: 3h", "OPEN…"])
        self.assertEqual(menu.actions(), actions)

    def test_actions_call_the_backend(self):
        _, backend, confirm_open, actions = self.build()
        with mock.patch.object(app_module.audit, "log") as log:
            for action in actions:
                action.trigger()
        backend.disarmGate.assert_called_once_with()
        self.assertEqual([c.args for c in backend.armGate.call_args_list], [(5,), (30,), (180,)])
        confirm_open.assert_called_once_with()
        backend.armGatePermanent.assert_called_once_with()
        self.assertEqual([c.args[0] for c in log.call_args_list],
                         ["tray menu: STOP", "tray menu: START: 5m", "tray menu: START: 30m",
                          "tray menu: START: 3h", "tray menu: OPEN (confirmed)"])

    def test_open_needs_confirmation(self):
        _, backend, confirm_open, actions = self.build(confirm=False)
        with mock.patch.object(app_module.audit, "log"):
            actions[-1].trigger()
        confirm_open.assert_called_once_with()
        backend.armGatePermanent.assert_not_called()


if __name__ == "__main__":
    unittest.main()
