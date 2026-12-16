import tempfile
import unittest
from pathlib import Path

from src.parser import calculate_risk_score, structure_data
from src.reporter import generate_visualization, write_summary_report


class ParserReporterTests(unittest.TestCase):
    def test_email_api_error_has_unknown_score(self):
        report = structure_data("person@example.com", {
            "target_type": "email",
            "breaches": {"status": "error", "details": [], "message": "API temporarily unavailable"},
            "profiles": {},
        })
        self.assertIsNone(calculate_risk_score(report))
        self.assertEqual(report["exposure_level"], "UNKNOWN")
        self.assertEqual(report["scan_coverage"]["error_sources"], ["xposedornot"])

    def test_breach_and_profile_score_is_capped_and_explained(self):
        report = structure_data("analyst", {
            "target_type": "username",
            "breaches": {"status": "not_applicable", "details": []},
            "profiles": {
                "github": {"status": "found", "url": "https://github.com/analyst"},
                "reddit": {"status": "found", "url": "https://reddit.com/user/analyst"},
            },
        })
        self.assertEqual(calculate_risk_score(report), 10)
        self.assertEqual(report["exposure_level"], "MODERATE")
        self.assertIn("Heuristic", report["scoring"]["note"])

    def test_failed_checks_are_not_counted_as_clean(self):
        report = structure_data("person@example.com", {
            "target_type": "email",
            "breaches": {"status": "error", "details": [], "message": "Bad key"},
            "profiles": {},
        })
        self.assertIsNone(calculate_risk_score(report))
        self.assertEqual(report["scan_coverage"]["status"], "partial")

    def test_summary_mentions_coverage_and_limitation(self):
        report = structure_data("person@example.com", {
            "target_type": "email",
            "breaches": {"status": "clear", "details": [], "message": "No records"},
            "profiles": {},
        })
        calculate_risk_score(report)
        summary = write_summary_report(report)
        self.assertIn("Provider: XposedOrNot", summary)
        self.assertIn("Scan coverage: COMPLETE", summary)
        self.assertIn("does not prove that no exposure exists", summary)

    def test_visualization_is_created(self):
        report = structure_data("analyst", {
            "target_type": "username",
            "breaches": {"status": "not_applicable", "details": []},
            "profiles": {"github": {"status": "found", "url": "https://github.com/analyst"}},
        })
        calculate_risk_score(report)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "chart.png"
            generate_visualization(report, output)
            self.assertTrue(output.exists())
            self.assertGreater(output.stat().st_size, 0)


if __name__ == "__main__":
    unittest.main()
