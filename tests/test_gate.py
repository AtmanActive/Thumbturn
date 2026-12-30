import unittest

from thumbturn import gate


class DurationParseTest(unittest.TestCase):
    def test_minutes(self):
        self.assertEqual(gate.parse_duration_left("29min left"), 29 * 60)

    def test_hours_and_minutes(self):
        self.assertEqual(gate.parse_duration_left("1h 2min left"), 3600 + 120)

    def test_days(self):
        self.assertEqual(gate.parse_duration_left("2 days left"), 2 * 86400)

    def test_seconds(self):
        self.assertEqual(gate.parse_duration_left("45 seconds left"), 45)

    def test_garbage(self):
        self.assertIsNone(gate.parse_duration_left(""))
        self.assertIsNone(gate.parse_duration_left("left"))


class ListTimersParseTest(unittest.TestCase):
    LINE = (
        "Tue 2026-12-29 10:00:00 UTC 29min left "
        "Tue 2026-12-29 09:30:00 UTC 1min ago       thumbturn-off.timer "
        "thumbturn-off.service"
    )

    def test_typical_output(self):
        seconds = gate.parse_list_timers(self.LINE)
        self.assertEqual(seconds, 29 * 60)

    def test_hour_minute_format(self):
        line = (
            "Sat 2026-12-26 23:59:00 EET  2h 15min left "
            "Sat 2026-12-26 21:44:00 EET 1min ago thumbturn-off.timer x"
        )
        self.assertEqual(gate.parse_list_timers(line), 2 * 3600 + 15 * 60)

    def test_empty_output(self):
        self.assertIsNone(gate.parse_list_timers(""))

    def test_unrelated_timer_ignored(self):
        line = "Sat 2026-12-26 23:59:00 EET  5min left x baz.timer baz.service"
        self.assertIsNone(gate.parse_list_timers(line))

    def test_line_without_left(self):
        self.assertIsNone(gate.parse_list_timers("thumbturn-off.timer n/a n/a"))

    def test_no_legend_format_with_dash_dash(self):
        # Exactly what "systemctl list-timers --no-pager --no-legend" prints
        # on the VM: no "left" marker, columns separated by " - ".
        line = (
            "Sat 2026-12-26 23:36:28 UTC 2min 59s - - "
            "thumbturn-off.timer thumbturn-off.service"
        )
        self.assertEqual(gate.parse_list_timers(line), 2 * 60 + 59)

    def test_left_marker_case_insensitive(self):
        line = (
            "Tue 2026-12-29 10:00:00 UTC 29MIN LEFT "
            "Tue 2026-12-29 09:30:00 UTC 1min ago thumbturn-off.timer thumbturn-off.service"
        )
        self.assertEqual(gate.parse_list_timers(line), 29 * 60)


class MonotonicParseTest(unittest.TestCase):
    def test_minutes_seconds_value(self):
        self.assertAlmostEqual(gate.parse_monotonic("40min 46.873815s"), 40 * 60 + 46.873815)

    def test_hours_minutes(self):
        self.assertAlmostEqual(gate.parse_monotonic("1h 2min 3.5s"), 3600 + 120 + 3.5)

    def test_bare_seconds(self):
        self.assertAlmostEqual(gate.parse_monotonic("42.5s"), 42.5)

    def test_empty_and_infinity(self):
        self.assertIsNone(gate.parse_monotonic(""))
        self.assertIsNone(gate.parse_monotonic("Infinity"))
        self.assertIsNone(gate.parse_monotonic("n/a"))
        self.assertIsNone(gate.parse_monotonic("   "))

    def test_garbage(self):
        self.assertIsNone(gate.parse_monotonic("not a duration"))


def _runner_factory(active_units, timer_output="", show_value=""):
    def runner(argv, **kwargs):
        class Result:
            def __init__(self, stdout="", returncode=0):
                self.stdout = stdout
                self.returncode = returncode
                self.stderr = ""

        if argv[:2] == ["systemctl", "is-active"]:
            unit = argv[2]
            return Result("active\n" if unit in active_units else "inactive\n")
        if argv[:2] == ["systemctl", "show"]:
            return Result(show_value + "\n")
        if argv[:2] == ["systemctl", "list-timers"]:
            return Result(timer_output)
        raise AssertionError(f"unexpected argv: {argv}")

    return runner


class QueryGateStateTest(unittest.TestCase):
    TIMER_LINE = (
        "Tue 2026-12-29 10:00:00 UTC 29min left "
        "Tue 2026-12-29 09:30:00 UTC 1min ago       thumbturn-off.timer "
        "thumbturn-off.service"
    )

    def test_off_when_gate_inactive(self):
        runner = _runner_factory({"thumbturn-agent.service"})
        status = gate.query_gate_state(runner=runner, now=1000.0)
        self.assertEqual(status.mode, "off")
        self.assertFalse(status.gate_active)
        self.assertTrue(status.agent_active)
        self.assertIsNone(status.expires_at)

    def test_permanent_when_gate_active_without_timer(self):
        runner = _runner_factory({"thumbturn-agent.service", "thumbturn-gate.service"}, "")
        status = gate.query_gate_state(runner=runner, now=1000.0)
        self.assertEqual(status.mode, "permanent")
        self.assertTrue(status.gate_active)
        self.assertIsNone(status.expires_at)

    def test_timed_when_gate_and_timer_active(self):
        runner = _runner_factory(
            {"thumbturn-agent.service", "thumbturn-gate.service", "thumbturn-off.timer"},
            self.TIMER_LINE,
        )
        status = gate.query_gate_state(runner=runner, now=1000.0)
        self.assertEqual(status.mode, "timed")
        self.assertEqual(status.seconds_left, 29 * 60)
        self.assertEqual(status.expires_at, 1000.0 + 29 * 60)

    def test_timed_via_monotonic_clock(self):
        runner = _runner_factory(
            {"thumbturn-agent.service", "thumbturn-gate.service", "thumbturn-off.timer"},
            "anything",
            show_value="40min 46.873815s",
        )
        status = gate.query_gate_state(runner=runner, now=1000.0, monotonic=1000.0)
        self.assertEqual(status.mode, "timed")
        self.assertEqual(status.seconds_left, int(40 * 60 + 46.873815 - 1000))
        self.assertAlmostEqual(status.expires_at, 1000.0 + (40 * 60 + 46.873815 - 1000.0))

    def test_empty_monotonic_falls_back_to_list_timers(self):
        runner = _runner_factory(
            {"thumbturn-agent.service", "thumbturn-gate.service", "thumbturn-off.timer"},
            "Sat 2026-12-26 23:36:28 UTC 2min 59s - - thumbturn-off.timer thumbturn-off.service",
            show_value="",
        )
        status = gate.query_gate_state(runner=runner, now=1000.0, monotonic=1000.0)
        self.assertEqual(status.mode, "timed")
        self.assertEqual(status.seconds_left, 179)

    def test_infinity_monotonic_falls_back_to_list_timers(self):
        runner = _runner_factory(
            {"thumbturn-agent.service", "thumbturn-gate.service", "thumbturn-off.timer"},
            "Sat 2026-12-26 23:36:28 UTC 2min 59s - - thumbturn-off.timer thumbturn-off.service",
            show_value="Infinity",
        )
        status = gate.query_gate_state(runner=runner, now=1000.0, monotonic=1000.0)
        self.assertEqual(status.mode, "timed")
        self.assertEqual(status.seconds_left, 179)

    def test_monotonic_preferred_over_list_timers(self):
        runner = _runner_factory(
            {"thumbturn-agent.service", "thumbturn-gate.service", "thumbturn-off.timer"},
            "Sat 2026-12-26 23:36:28 UTC 9min 9s - - thumbturn-off.timer thumbturn-off.service",
            show_value="20min 0s",
        )
        status = gate.query_gate_state(runner=runner, now=1000.0, monotonic=1000.0)
        self.assertEqual(status.seconds_left, 200)  # monotonic path wins, not 549

    def test_systemctl_failure_is_off_not_crash(self):
        def broken(argv, **kwargs):
            raise OSError("systemctl missing")

        status = gate.query_gate_state(runner=broken, now=1000.0)
        self.assertEqual(status.mode, "off")
        self.assertFalse(status.agent_active)


class ArmCommandTest(unittest.TestCase):
    def test_arm_minutes(self):
        cmd = gate.arm_command(30)
        self.assertEqual(cmd, ["pkexec", "/usr/local/sbin/thumbturn-arm", "30"])

    def test_arm_permanent(self):
        cmd = gate.arm_command("permanent")
        self.assertEqual(cmd, ["pkexec", "/usr/local/sbin/thumbturn-arm", "permanent"])

    def test_arm_bounds(self):
        for bad in (0, -1, 1801, 10000):
            with self.assertRaises(ValueError):
                gate.arm_command(bad)
        with self.assertRaises(ValueError):
            gate.arm_command("abc")

    def test_arm_accepts_valid_bounds(self):
        self.assertEqual(gate.arm_command(1)[-1], "1")
        self.assertEqual(gate.arm_command(1800)[-1], "1800")

    def test_disarm_command(self):
        self.assertEqual(gate.disarm_command(), ["pkexec", "/usr/local/sbin/thumbturn-disarm"])


if __name__ == "__main__":
    unittest.main()
