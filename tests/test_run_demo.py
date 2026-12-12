"""run_demo.py: --reset only sets up; the waves come from later runs."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import run_demo


class RunDemoTests(unittest.TestCase):
    def run_demo(self, folder, *argv):
        calls = []

        def recorder(name, creates=None):
            def call(args):
                calls.append((name, args))
                if creates:
                    Path(args[args.index("--db") + 1]).touch()
                return 0
            return call

        with mock.patch.object(run_demo.requests, "get"), \
                mock.patch.object(run_demo.requests, "delete"), \
                mock.patch.object(run_demo.generator, "main", recorder("faker", creates=True)), \
                mock.patch.object(run_demo.SendMail, "main", recorder("send")), \
                mock.patch.object(run_demo.CatchMail, "main", recorder("catch")), \
                mock.patch.object(run_demo.DetectSource, "main", recorder("detect")), \
                redirect_stdout(io.StringIO()):
            code = run_demo.main(["--dir", str(folder), *argv])
        self.assertEqual(code, 0)
        return calls

    @staticmethod
    def phishing(calls):
        return [args[args.index("--wave") + 1] for name, args in calls if name == "send" and "--wave" in args]

    def test_reset_sends_only_legitimate_notices(self):
        with tempfile.TemporaryDirectory() as directory:
            calls = self.run_demo(Path(directory) / "demo", "--reset")
        self.assertEqual([name for name, _ in calls], ["faker", "send", "catch"])
        self.assertIn("--notices", calls[1][1])
        self.assertEqual(self.phishing(calls), [])

    def test_waves_after_setup_send_no_more_notices(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory) / "demo"
            self.run_demo(folder, "--reset")
            first = self.run_demo(folder)
            second = self.run_demo(folder, "--wave", "2")
        for calls, wave in ((first, "1"), (second, "2")):
            self.assertEqual(self.phishing(calls), [wave])
            self.assertFalse(any("--notices" in args for _, args in calls))
            self.assertEqual(calls[-1][0], "detect")

    def test_first_run_without_setup_sets_up_then_sends_wave_1(self):
        with tempfile.TemporaryDirectory() as directory:
            calls = self.run_demo(Path(directory) / "demo")
        self.assertEqual(calls[0][0], "faker")
        self.assertTrue(any("--notices" in args for _, args in calls))
        self.assertEqual(self.phishing(calls), ["1"])

    def test_reset_with_wave_all_sends_both_waves(self):
        with tempfile.TemporaryDirectory() as directory:
            calls = self.run_demo(Path(directory) / "demo", "--reset", "--wave", "all")
        self.assertEqual(self.phishing(calls), ["1", "2"])


if __name__ == "__main__":
    unittest.main()
