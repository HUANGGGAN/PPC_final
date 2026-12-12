"""Experiment.py runs every condition and writes a table."""

from contextlib import redirect_stderr, redirect_stdout
import io
from pathlib import Path
import tempfile
import unittest

import Experiment
import vendors


class ExperimentTests(unittest.TestCase):
    def tearDown(self):
        vendors.reset_registry()

    def test_every_condition_runs_and_evidence_never_rules_out_the_truth(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "EXPERIMENT.md"
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(Experiment.main(["--runs", "3", "--out", str(out)]), 0)
            text = out.read_text(encoding="utf-8")
        rows = [line for line in text.splitlines() if line.startswith("| ") and "條件" not in line]
        self.assertEqual(len(rows), len(Experiment.CONDITIONS))
        self.assertTrue(all(line.rstrip().endswith("| 0 次 |") for line in rows))

    def test_a_lower_mail_rate_never_mails_more_canaries(self):
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            customers = Experiment.make_canaries(2, directory)
        full = Experiment.run_condition(customers, 5, 1.0, 1)
        none = Experiment.run_condition(customers, 5, 0.0, 1)
        self.assertEqual(full["not reached"], 0)
        self.assertEqual(none["not reached"], none["leaks"])

    def test_bad_runs_is_rejected(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            Experiment.main(["--runs", "0"])


if __name__ == "__main__":
    unittest.main()
