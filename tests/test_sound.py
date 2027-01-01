import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from thumbturn import backend, config, gate, paths, sound


def which_only(*names):
    return lambda name: f"/usr/bin/{name}" if name in names else None


class PlayerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wav = Path(self.tmp.name) / "x.wav"
        self.wav.write_bytes(b"RIFF")

    def tearDown(self):
        self.tmp.cleanup()

    def test_pw_play_preferred_with_cubic_volume(self):
        argv = sound.player_argv(self.wav, 50, which=which_only("pw-play", "paplay"))
        self.assertEqual(argv, ["/usr/bin/pw-play", "--volume=0.1250", str(self.wav)])
        argv = sound.player_argv(self.wav, 100, which=which_only("pw-play"))
        self.assertEqual(argv[1], "--volume=1.0000")

    def test_paplay_fallback(self):
        argv = sound.player_argv(self.wav, 50, which=which_only("paplay"))
        self.assertEqual(argv, ["/usr/bin/paplay", "--volume=32768", str(self.wav)])

    def test_nothing_to_play(self):
        self.assertIsNone(sound.player_argv(self.wav, 0, which=which_only("pw-play")))
        self.assertIsNone(sound.player_argv(self.wav, 50, which=which_only()))
        self.assertIsNone(sound.player_argv(self.wav.with_name("no.wav"), 50,
                                            which=which_only("pw-play")))
        self.assertEqual(sound.play(self.wav, 0, start_detached=mock.Mock()), "volume is 0")
        self.assertIn("no sound player", sound.play(self.wav, 50, start_detached=mock.Mock(),
                                                    which=which_only()))

    def test_play_starts_detached(self):
        start = mock.Mock(return_value=(True, 123))
        self.assertEqual(sound.play(self.wav, 70, start_detached=start,
                                    which=which_only("pw-play")), "")
        start.assert_called_once_with("/usr/bin/pw-play", ["--volume=0.3430", str(self.wav)])
        start = mock.Mock(return_value=(False, 0))
        self.assertIn("could not start pw-play",
                      sound.play(self.wav, 70, start_detached=start, which=which_only("pw-play")))

    def test_volume_is_clamped(self):
        argv = sound.player_argv(self.wav, 250, which=which_only("pw-play"))
        self.assertEqual(argv[1], "--volume=1.0000")

    def test_shipped_sounds_exist(self):
        for path in (paths.SOUND_GATE_ON, paths.SOUND_GATE_OFF):
            self.assertTrue(path.is_file(), path)
            self.assertEqual(path.read_bytes()[:4], b"RIFF")
        packaged = paths.ASSETS_DIR / "sfx"
        for name in ("gate_on.wav", "gate_off.wav"):
            self.assertTrue((packaged / name).is_file(), name)


class SoundOptionsTest(unittest.TestCase):
    def test_defaults_and_round_trip(self):
        opts = config.OptionsState()
        self.assertTrue(opts.sound_enabled)
        self.assertEqual(opts.sound_volume, 70)
        opts.sound_enabled, opts.sound_volume = False, 35
        back = config.OptionsState.from_dict(opts.to_dict())
        self.assertEqual((back.sound_enabled, back.sound_volume), (False, 35))
        self.assertEqual(config.OptionsState.from_dict({}).sound_volume, 70)

    def test_bad_volumes(self):
        for raw, expected in ((-5, 0), (150, 100), ("40", 40), (12.6, 13), ("x", 70),
                              (None, 70), (True, 70), (float("inf"), 70), (float("nan"), 70)):
            self.assertEqual(config._pick_volume(raw), expected, raw)


class GateSoundTest(unittest.TestCase):
    def fake(self, seen, enabled=True, volume=70):
        conf = config.ThumbturnConfig()
        conf.options.sound_enabled = enabled
        conf.options.sound_volume = volume
        fake = SimpleNamespace(_config=conf, _gate_seen=seen, _gate=None,
                               _persist=mock.Mock(return_value=True),
                               _persist_gate_state=mock.Mock(return_value=False),
                               gateChanged=mock.Mock(), _sound_error_logged="",
                               _refresh_tamper_report=mock.Mock(),
                               _refresh_ssh_servers=mock.Mock())
        fake._play_gate_sound = lambda armed: backend.Backend._play_gate_sound(fake, armed)
        return fake

    def observe(self, fake, mode, played):
        status = gate.GateStatus(mode=mode, agent_active=True, gate_active=mode != "off", timer_active=mode == "timed",
                                 seconds_left=None, expires_at=None, detail="")
        with mock.patch.object(backend.gate, "query_gate_state", return_value=status), \
                mock.patch.object(backend.sound, "play", return_value="") as play, \
                mock.patch.object(backend.audit, "log"):
            backend.Backend.refreshGateState(fake)
        self.assertEqual([c.args for c in play.call_args_list], played)

    def test_transitions(self):
        on, off = (paths.SOUND_GATE_ON, 70), (paths.SOUND_GATE_OFF, 70)
        fake = self.fake(None)
        self.observe(fake, "off", [])              # at start: silent
        self.observe(fake, "timed", [on])          # armed
        self.observe(fake, "timed", [])            # no change
        self.observe(fake, "permanent", [])        # still armed
        self.observe(fake, "off", [off])           # disarmed (e.g. timer ran out)
        fake = self.fake(None)
        self.observe(fake, "permanent", [])        # armed at start: silent

    def test_disabled_is_silent(self):
        fake = self.fake("off", enabled=False)
        self.observe(fake, "timed", [])

    def test_failure_logged_once(self):
        fake = self.fake("off")
        with mock.patch.object(backend.sound, "play", return_value="no sound player found"), \
                mock.patch.object(backend.audit, "log") as log:
            backend.Backend._play_gate_sound(fake, True)
            backend.Backend._play_gate_sound(fake, False)
        log.assert_called_once()
        self.assertIn("no sound player found", log.call_args[0][0])


if __name__ == "__main__":
    unittest.main()
