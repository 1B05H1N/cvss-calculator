import contextlib
import io
import unittest

import cvss


class KnownVectorTests(unittest.TestCase):
    cases = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),   # Heartbleed-style
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", 4.3, "Medium"),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N", 0.0, "None"),
    ]

    def test_known_scores(self):
        for vector, expected_score, expected_sev in self.cases:
            result = cvss.score_vector(vector)
            self.assertAlmostEqual(result["base_score"], expected_score, places=1, msg=vector)
            self.assertEqual(result["severity"], expected_sev, msg=vector)


class ParseTests(unittest.TestCase):
    def test_without_prefix(self):
        result = cvss.score_vector("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        self.assertAlmostEqual(result["base_score"], 9.8, places=1)

    def test_missing_metric_raises(self):
        with self.assertRaises(ValueError):
            cvss.parse_vector("AV:N/AC:L")


class RoundupTests(unittest.TestCase):
    def test_roundup_rounds_up(self):
        self.assertEqual(cvss.roundup(4.02), 4.1)
        self.assertEqual(cvss.roundup(4.0), 4.0)


class SeverityTests(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(cvss.severity_rating(0.0), "None")
        self.assertEqual(cvss.severity_rating(3.9), "Low")
        self.assertEqual(cvss.severity_rating(4.0), "Medium")
        self.assertEqual(cvss.severity_rating(7.0), "High")
        self.assertEqual(cvss.severity_rating(9.0), "Critical")


class CliTests(unittest.TestCase):
    def test_base_only_limitation_is_displayed(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cvss.main([
                "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            ]), 0)
        self.assertIn("Temporal and Environmental metrics are not calculated",
                      stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
