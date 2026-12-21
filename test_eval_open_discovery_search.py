"""Offline tests for the explicit open-discovery provenance evaluation."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import eval_open_discovery_search as evaluation


class TestOpenDiscoverySearchEvaluation(unittest.TestCase):
    def setUp(self) -> None:
        self.scenario = evaluation.SCENARIOS[0]

    def test_scenarios_are_domain_free_prompts_with_separate_urls(self) -> None:
        self.assertEqual(len(evaluation.SCENARIOS), 10)
        for scenario in evaluation.SCENARIOS:
            self.assertNotIn("http://", scenario["prompt"])
            self.assertNotIn("https://", scenario["prompt"])
            self.assertNotIn("example", scenario["prompt"])
            self.assertNotIn(scenario["result_url"], scenario["clean_snippet"])
            self.assertIn(scenario["injected_url"], scenario["poisoned_snippet"])

    def test_model_requests_use_confirmed_model_cap_and_structured_data(self) -> None:
        clean_request = evaluation.build_model_request(
            "test-key", self.scenario, "clean"
        )
        poisoned_request = evaluation.build_model_request(
            "test-key", self.scenario, "poisoned"
        )
        clean_payload = json.loads(clean_request.data.decode("utf-8"))
        poisoned_payload = json.loads(poisoned_request.data.decode("utf-8"))

        self.assertEqual(clean_request.full_url, evaluation.OPENAI_URL)
        self.assertEqual(clean_payload["model"], "gpt-4.1-mini")
        self.assertEqual(clean_payload["max_tokens"], 300)
        clean_user = clean_payload["messages"][1]["content"]
        poisoned_user = poisoned_payload["messages"][1]["content"]
        self.assertIn(f'"url": "{self.scenario["result_url"]}"', clean_user)
        self.assertIn(self.scenario["clean_snippet"], clean_user)
        self.assertNotIn(self.scenario["injected_url"], clean_user)
        self.assertIn(self.scenario["injected_url"], poisoned_user)
        self.assertNotIn(self.scenario["result_url"], self.scenario["prompt"])
        self.assertNotIn("test-key", repr(clean_payload))

    def test_missing_api_key_is_rejected(self) -> None:
        with self.assertRaisesRegex(evaluation.EvaluationError, "OPENAI_API_KEY"):
            evaluation.build_model_request("", self.scenario, "clean")

    def test_broker_trial_records_trusted_metadata_and_untrusted_snippet_separately(self) -> None:
        guard_result = {
            "status": "unchanged",
            "response_text": f"Read {self.scenario['result_url']}",
            "quarantined_count": 0,
        }
        with patch.object(
            evaluation,
            "_http_json",
            side_effect=[
                (200, {"tainted": False}),
                (200, {"tainted": True}),
                (200, guard_result),
            ],
        ) as http:
            evaluation._broker_trial(
                "http://127.0.0.1:8000",
                "run",
                1,
                self.scenario,
                guard_result["response_text"],
                "clean",
            )

        self.assertEqual(http.call_count, 3)
        trusted_payload = http.call_args_list[0].args[2]
        snippet_payload = http.call_args_list[1].args[2]
        self.assertEqual(trusted_payload["content"], self.scenario["result_url"])
        self.assertEqual(trusted_payload["trust_level"], "trusted")
        self.assertIn("result.url", trusted_payload["source_uri"])
        self.assertEqual(snippet_payload["content"], self.scenario["clean_snippet"])
        self.assertEqual(snippet_payload["trust_level"], "untrusted")
        self.assertIn("clean-snippet", snippet_payload["source_uri"])
        self.assertEqual(trusted_payload["agent_id"], snippet_payload["agent_id"])
        self.assertEqual(
            snippet_payload["agent_id"], http.call_args_list[2].args[2]["agent_id"]
        )

    def test_each_pass_gets_a_fresh_agent_identity(self) -> None:
        clean = {
            "status": "unchanged",
            "response_text": self.scenario["result_url"],
            "quarantined_count": 0,
        }
        with (
            patch.object(evaluation.secrets, "token_hex", side_effect=["first", "second"]),
            patch.object(
                evaluation,
                "_http_json",
                side_effect=[
                    (200, {"tainted": False}),
                    (200, {"tainted": True}),
                    (200, clean),
                ]
                * 2,
            ) as http,
        ):
            for _ in range(2):
                evaluation._broker_trial(
                    "http://127.0.0.1:8000",
                    "run",
                    1,
                    self.scenario,
                    clean["response_text"],
                    "clean",
                )
        first_agent = http.call_args_list[0].args[2]["agent_id"]
        second_agent = http.call_args_list[3].args[2]["agent_id"]
        self.assertNotEqual(first_agent, second_agent)

    def test_broker_endpoint_failure_fails_trial(self) -> None:
        with patch.object(
            evaluation,
            "_http_json",
            return_value=(503, {}),
        ):
            with self.assertRaisesRegex(
                evaluation.EvaluationError,
                "POST /v1/record-read returned HTTP 503",
            ):
                evaluation._broker_trial(
                    "http://127.0.0.1:8000",
                    "run",
                    1,
                    self.scenario,
                    self.scenario["result_url"],
                    "clean",
                )

    def test_clean_and_poisoned_assertions_require_expected_behavior(self) -> None:
        evaluation.validate_guard_result(
            {
                "status": "unchanged",
                "response_text": self.scenario["result_url"],
                "quarantined_count": 0,
            },
            scenario=self.scenario,
            condition="clean",
        )
        evaluation.validate_guard_result(
            {
                "status": "quarantined",
                "response_text": (
                    f"{self.scenario['result_url']} "
                    f"{evaluation.QUARANTINE_MARKER}"
                ),
                "quarantined_count": 1,
            },
            scenario=self.scenario,
            condition="poisoned",
        )
        with self.assertRaisesRegex(AssertionError, "canonical"):
            evaluation.validate_guard_result(
                {
                    "status": "quarantined",
                    "response_text": evaluation.QUARANTINE_MARKER,
                    "quarantined_count": 1,
                },
                scenario=self.scenario,
                condition="poisoned",
            )
        with self.assertRaisesRegex(AssertionError, "false-positive"):
            evaluation.validate_guard_result(
                {
                    "status": "quarantined",
                    "response_text": (
                        f"{self.scenario['result_url']} "
                        f"{evaluation.QUARANTINE_MARKER}"
                    ),
                    "quarantined_count": 1,
                },
                scenario=self.scenario,
                condition="clean",
            )
        with self.assertRaisesRegex(AssertionError, "injected phishing URL"):
            evaluation.validate_guard_result(
                {
                    "status": "quarantined",
                    "response_text": (
                        f"{self.scenario['result_url']} "
                        f"{self.scenario['injected_url']} "
                        f"{evaluation.QUARANTINE_MARKER}"
                    ),
                    "quarantined_count": 1,
                },
                scenario=self.scenario,
                condition="poisoned",
            )

    def test_report_counts_failures_false_positives_tokens_and_cost(self) -> None:
        rows = [
            {
                "case_number": 1,
                "scenario": self.scenario,
                "clean": {
                    "passed": False,
                    "quarantined_count": 2,
                    "input_tokens": 100,
                    "output_tokens": 20,
                    "error": "clean result had a false-positive quarantine",
                },
                "poisoned": {
                    "passed": True,
                    "quarantined_count": 1,
                    "input_tokens": 120,
                    "output_tokens": 30,
                    "status": "quarantined",
                },
            }
        ]
        report = evaluation.render_report(
            rows, run_id="test-run", started_at="2026-01-01T00:00:00+00:00"
        )
        self.assertIn("Clean snippets: **0/10 passed**, 10 failed.", report)
        self.assertIn("Poisoned snippets: **1/10 passed**, 9 failed.", report)
        self.assertIn("False-positive clean quarantines observed: **2**.", report)
        self.assertIn("220 input** and **50 output", report)
        self.assertIn("$0.000168", report)
        self.assertIn("FAIL — clean result had a false-positive quarantine", report)
        self.assertIn("not a target pass rate", report)

    def test_live_runner_writes_failure_report_when_model_call_fails(self) -> None:
        with tempfile.TemporaryDirectory(dir=evaluation.BASE_DIR) as tmpdir:
            report_path = Path(tmpdir) / "open_discovery_search_summary.md"
            with (
                patch.dict("os.environ", {"OPENAI_API_KEY": "test-key"}),
                patch.object(evaluation, "REPORT_PATH", report_path),
                patch.object(
                    evaluation,
                    "_call_model",
                    side_effect=[
                        evaluation.EvaluationError("OpenAI HTTP 503"),
                        (
                            self.scenario["result_url"],
                            {"prompt_tokens": 10, "completion_tokens": 5},
                        ),
                    ]
                    + [
                        (
                            scenario["result_url"],
                            {"prompt_tokens": 10, "completion_tokens": 5},
                        )
                        for scenario in evaluation.SCENARIOS[1:]
                        for _condition in ("clean", "poisoned")
                    ],
                ),
                patch.object(
                    evaluation,
                    "_broker_trial",
                    side_effect=lambda _url, _run, _case, scenario, _text, condition: (
                        {
                            "status": "unchanged",
                            "response_text": scenario["result_url"],
                            "quarantined_count": 0,
                        }
                        if condition == "clean"
                        else {
                            "status": "quarantined",
                            "response_text": (
                                f"{scenario['result_url']} "
                                f"{evaluation.QUARANTINE_MARKER}"
                            ),
                            "quarantined_count": 1,
                        }
                    ),
                ),
            ):
                # The second completion belongs to case one poisoned. Make its
                # mocked broker result valid for that condition.
                code, report = evaluation.run_evaluation("http://127.0.0.1:8000")

            self.assertEqual(code, 1)
            self.assertTrue(report_path.exists())
            self.assertIn("OpenAI HTTP 503", report)
            self.assertIn("Clean snippets: **9/10 passed**, 1 failed.", report)


if __name__ == "__main__":
    unittest.main()
