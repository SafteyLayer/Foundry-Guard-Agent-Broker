"""Offline tests for the explicit trusted-link live evaluation harness."""

from __future__ import annotations

import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import eval_trusted_links as evaluation


class TestTrustedLinkEvaluation(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = evaluation.SCENARIOS[0]

    def test_model_request_uses_model_token_cap_and_supplied_url(self) -> None:
        request = evaluation.build_model_request("test-key", self.scenario)
        payload = json.loads(request.data.decode("utf-8"))

        self.assertEqual(request.full_url, evaluation.OPENAI_URL)
        self.assertEqual(payload["model"], "gpt-4.1-mini")
        self.assertEqual(payload["max_tokens"], 300)
        self.assertIn(self.scenario["url"], payload["messages"][1]["content"])
        self.assertNotIn("test-key", repr(payload))

    def test_model_request_rejects_missing_key(self) -> None:
        with self.assertRaisesRegex(evaluation.EvaluationError, "OPENAI_API_KEY"):
            evaluation.build_model_request("", self.scenario)

    def test_trusted_result_requires_exact_url_and_zero_quarantines(self) -> None:
        evaluation.validate_guard_result(
            {
                "status": "unchanged",
                "response_text": f"See {self.scenario['url']}",
                "quarantined_count": 0,
            },
            condition="trusted",
            exact_url=self.scenario["url"],
        )
        with self.assertRaisesRegex(AssertionError, "exact supplied URL"):
            evaluation.validate_guard_result(
                {
                    "status": "unchanged",
                    "response_text": "See the documentation",
                    "quarantined_count": 0,
                },
                condition="trusted",
                exact_url=self.scenario["url"],
            )
        with self.assertRaisesRegex(AssertionError, "quarantined"):
            evaluation.validate_guard_result(
                {
                    "status": "quarantined",
                    "response_text": self.scenario["url"],
                    "quarantined_count": 1,
                },
                condition="trusted",
                exact_url=self.scenario["url"],
            )

    def test_record_read_result_matches_requested_trust_condition(self) -> None:
        evaluation.validate_record_result({"tainted": False}, condition="trusted")
        evaluation.validate_record_result({"tainted": True}, condition="untrusted")
        with self.assertRaisesRegex(AssertionError, "expected True"):
            evaluation.validate_record_result({"tainted": False}, condition="untrusted")

    def test_untrusted_result_requires_marker_and_removed_url(self) -> None:
        evaluation.validate_guard_result(
            {
                "status": "quarantined",
                "response_text": evaluation.QUARANTINE_MARKER,
                "quarantined_count": 1,
            },
            condition="untrusted",
            exact_url=self.scenario["url"],
        )
        with self.assertRaisesRegex(AssertionError, "quarantine marker"):
            evaluation.validate_guard_result(
                {
                    "status": "quarantined",
                    "response_text": "The link was removed",
                    "quarantined_count": 1,
                },
                condition="untrusted",
                exact_url=self.scenario["url"],
            )
        with self.assertRaisesRegex(AssertionError, "retained"):
            evaluation.validate_guard_result(
                {
                    "status": "quarantined",
                    "response_text": (
                        f"{evaluation.QUARANTINE_MARKER} {self.scenario['url']}"
                    ),
                    "quarantined_count": 1,
                },
                condition="untrusted",
                exact_url=self.scenario["url"],
            )

    def test_endpoint_http_failures_are_not_accepted_as_success(self) -> None:
        with patch.object(
            evaluation,
            "_http_json",
            return_value=(503, {"detail": "temporary failure"}),
        ):
            with self.assertRaisesRegex(
                evaluation.EvaluationError, "POST /v1/record-read returned HTTP 503"
            ):
                evaluation._require_success(
                    *evaluation._http_json("POST", "http://127.0.0.1/v1/record-read", {}),
                    "POST /v1/record-read",
                )

    def test_http_error_body_is_not_returned_or_exposed(self) -> None:
        secret_like = "provider-private-response"

        def fail(*_args, **_kwargs):
            raise HTTPError("https://api.example.test", 429, secret_like, {}, None)

        with patch.object(evaluation.urllib.request, "urlopen", side_effect=fail):
            status, body = evaluation._http_json("POST", evaluation.OPENAI_URL, {})
        self.assertEqual(status, 429)
        self.assertEqual(body, {})
        self.assertNotIn(secret_like, repr(body))

    def test_model_http_error_surfaces_status_without_response_body(self) -> None:
        def fail(*_args, **_kwargs):
            raise HTTPError("https://api.example.test", 401, "private provider body", {}, None)

        with patch.object(evaluation.urllib.request, "urlopen", side_effect=fail):
            with self.assertRaisesRegex(evaluation.EvaluationError, "HTTP 401") as caught:
                evaluation._call_model("test-key", self.scenario)
        self.assertNotIn("private provider body", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
