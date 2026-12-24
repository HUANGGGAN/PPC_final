"""BrandsExperiment.py grows the number of brands and scores every simulated leak."""

from contextlib import redirect_stdout
import io
import tempfile
import unittest

import BrandsExperiment
import vendors


class BrandsExperimentTests(unittest.TestCase):
    def tearDown(self):
        vendors.reset_registry()

    def test_extra_brands_get_canaries_and_every_leak_is_scored(self):
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            customers = BrandsExperiment.make_world(7, directory)
            self.assertEqual(len({record["vendor"] for record in customers}), 7)
            self.assertEqual(len(customers), 7 * BrandsExperiment.CANARIES_PER_BRAND)
            total = BrandsExperiment.run(customers, 3, 2)
        self.assertEqual(sum(total.values()), 3 * 2)
        self.assertTrue({kind for kind, _ in total} <= {"brand", "supplier"})

    def test_table_has_one_row_per_setting(self):
        results = [((5, 2), {("supplier", "top"): 3, ("supplier", "wrong"): 1, ("brand", "top"): 2})]
        text = BrandsExperiment.table(results, 3)
        self.assertIn("| 5 | 2 | 75%（4 起） | 100%（2 起） |", text)


if __name__ == "__main__":
    unittest.main()
