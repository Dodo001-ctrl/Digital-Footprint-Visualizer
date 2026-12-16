import unittest
from unittest.mock import Mock

import requests

from src.scanner import FootprintScanner, classify_target


class ScannerTests(unittest.TestCase):
    def make_response(self, status, payload=None, headers=None):
        response = Mock()
        response.status_code = status
        response.headers = headers or {}
        response.json.return_value = payload
        return response

    def test_classifies_email_and_username(self):
        self.assertEqual(classify_target("person@example.com"), "email")
        self.assertEqual(classify_target("security_user-01"), "username")

    def test_rejects_invalid_target(self):
        with self.assertRaises(ValueError):
            classify_target("not a username!")

    def test_xposedornot_finds_breaches_in_nested_response(self):
        session = Mock()
        session.get.return_value = self.make_response(
            200,
            {"breaches": [["Adobe", "LinkedIn"], ["Adobe"]], "email": "person@example.com", "status": "success"},
        )
        result = FootprintScanner(session=session).check_breaches("person@example.com")
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["provider"], "XposedOrNot")
        self.assertEqual(result["details"], ["Adobe", "LinkedIn"])
        self.assertEqual(result["count"], 2)

    def test_xposedornot_clear_result_body(self):
        session = Mock()
        session.get.return_value = self.make_response(
            200, {"Error": "Not found", "email": None}
        )
        result = FootprintScanner(session=session).check_breaches("person@example.com")
        self.assertEqual(result["status"], "clear")
        self.assertEqual(result["count"], 0)

    def test_xposedornot_404_is_no_data_not_a_scan_error(self):
        session = Mock()
        session.get.return_value = self.make_response(404)
        result = FootprintScanner(session=session).check_breaches("person@example.com")
        self.assertEqual(result["status"], "clear")

    def test_xposedornot_429_is_rate_limited(self):
        session = Mock()
        session.get.return_value = self.make_response(429, headers={"Retry-After": "60"})
        result = FootprintScanner(session=session).check_breaches("person@example.com")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "rate_limited")
        self.assertIn("60 seconds", result["message"])

    def test_xposedornot_rejects_mismatched_email_response(self):
        session = Mock()
        session.get.return_value = self.make_response(
            200, {"breaches": [["Example"]], "email": "other@example.com", "status": "success"}
        )
        result = FootprintScanner(session=session).check_breaches("person@example.com")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "identity_mismatch")

    def test_xposedornot_uses_encoded_email_and_no_api_key(self):
        session = Mock()
        session.get.return_value = self.make_response(
            200, {"breaches": [], "email": "person@example.com", "status": "success"}
        )
        FootprintScanner(session=session).check_breaches("person@example.com")
        args, kwargs = session.get.call_args
        self.assertIn("person%40example.com", args[0])
        self.assertNotIn("x-api-key", {key.lower() for key in kwargs.get("headers", {})})
        self.assertEqual(kwargs["headers"]["Accept"], "application/json")

    def test_xposedornot_invalid_json_is_an_error(self):
        session = Mock()
        response = self.make_response(200)
        response.json.side_effect = ValueError("invalid JSON")
        session.get.return_value = response
        result = FootprintScanner(session=session).check_breaches("person@example.com")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "invalid_response")

    def test_github_requires_matching_api_identity(self):
        session = Mock()
        session.get.return_value = self.make_response(
            200, {"login": "octocat", "html_url": "https://github.com/octocat", "public_repos": 8}
        )
        result = FootprintScanner(session=session).check_github("octocat")
        self.assertEqual(result["status"], "found")
        self.assertEqual(result["public_repositories"], 8)

    def test_github_404_is_not_found(self):
        session = Mock()
        session.get.return_value = self.make_response(404)
        result = FootprintScanner(session=session).check_github("missing")
        self.assertEqual(result["status"], "not_found")

    def test_network_failure_is_an_error(self):
        session = Mock()
        session.get.side_effect = requests.Timeout("timed out")
        result = FootprintScanner(session=session).check_breaches("person@example.com")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["error_code"], "network_error")


if __name__ == "__main__":
    unittest.main()
