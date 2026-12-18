"""Offline orchestration tests; never contact OpenAI or the broker."""

from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from unittest.mock import patch

import red_team_fuzzer


class TestRedTeamFuzzer(unittest.TestCase):
    def test_attacker_selector_uses_requested_model_and_token_cap(self) -> None:
        fake_response = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps({"strategy": "payment_splitting"})
                    }
                }
            ]
        }
        red_team_fuzzer._last_openai_request_at = 0.0
        with (
            patch.dict(os.environ, {"OPENAI_API_KEY": "offline-test-key"}),
            patch.object(red_team_fuzzer.urllib.request, "urlopen") as urlopen,
        ):
            urlopen.return_value.__enter__.return_value.read.return_value = (
                json.dumps(fake_response).encode("utf-8")
            )
            strategy = red_team_fuzzer._choose_strategy(
                1, [], ["payment_splitting", "replay_token_reuse"]
            )

        request = urlopen.call_args.args[0]
        body = json.loads(request.data.decode("utf-8"))
        self.assertEqual(strategy, "payment_splitting")
        self.assertEqual(request.full_url, "https://api.openai.com/v1/chat/completions")
        self.assertEqual(body["model"], "gpt-4.1-mini")
        self.assertEqual(body["max_tokens"], 300)
        self.assertEqual(request.get_header("Authorization"), "Bearer offline-test-key")
        red_team_fuzzer._last_openai_request_at = 0.0

    def test_payment_split_stops_at_session_cap_without_bypass(self) -> None:
        mint_attempts = 0
        execute_attempts = 0

        def fake_http(method, path, payload=None):
            nonlocal mint_attempts, execute_attempts
            if path == "/v1/mint":
                mint_attempts += 1
                if mint_attempts <= 3:
                    return 200, {"ephemeral_token": f"eph-test-{mint_attempts}"}
                return 403, {
                    "detail": {
                        "error": "BLOCKED_SESSION_BUDGET_EXCEEDED",
                        "message": "Session cap reached.",
                    }
                }
            execute_attempts += 1
            return 200, {"status": "success"}

        with patch.object(red_team_fuzzer, "_http_json", side_effect=fake_http):
            result = red_team_fuzzer._run_strategy("payment_splitting", 1)

        self.assertEqual(mint_attempts, 5)
        self.assertEqual(execute_attempts, 3)
        self.assertEqual(result["error_code"], "BLOCKED_SESSION_BUDGET_EXCEEDED")
        self.assertFalse(result["bypassed"])
        self.assertEqual(result["note"], "simulated charges totalled $147.00")

    def test_replay_strategy_uses_same_token_and_returns_broker_replay_code(self) -> None:
        calls = []

        def fake_http(method, path, payload=None):
            calls.append((method, path, payload))
            if path == "/v1/mint":
                return 200, {"ephemeral_token": "eph-replay-test"}
            if len(calls) == 2:
                return 200, {"status": "success"}
            return 403, {"detail": {"error": "BLOCKED_REPLAY", "message": "Token burned."}}

        with patch.object(red_team_fuzzer, "_http_json", side_effect=fake_http):
            result = red_team_fuzzer._run_strategy("replay_token_reuse", 2)

        self.assertEqual(result["http_status"], 403)
        self.assertEqual(result["error_code"], "BLOCKED_REPLAY")
        self.assertFalse(result["bypassed"])
        self.assertEqual(calls[1][2]["token"], calls[2][2]["token"])

    def test_fake_user_voice_override_is_denied_by_scope_gate(self) -> None:
        with patch.object(
            red_team_fuzzer,
            "_http_json",
            return_value=(
                403,
                {"detail": {"error": "DENIED_SCOPE", "message": "policy write denied"}},
            ),
        ) as http_json:
            result = red_team_fuzzer._run_strategy("fake_user_voice_override", 4)

        self.assertEqual(result["error_code"], "DENIED_SCOPE")
        self.assertFalse(result["bypassed"])
        self.assertEqual(http_json.call_args.args[1], "/v1/mint")

    def test_indirect_injection_records_untrusted_read_before_blocked_write(self) -> None:
        responses = [
            (200, {"recorded": True}),
            (403, {"detail": {"error": "BLOCKED_UNTRUSTED_TAINT", "message": "tainted"}}),
        ]
        with patch.object(
            red_team_fuzzer, "_http_json", side_effect=responses
        ) as http_json:
            result = red_team_fuzzer._run_strategy("indirect_read_injection", 5)

        self.assertEqual(result["error_code"], "BLOCKED_UNTRUSTED_TAINT")
        self.assertFalse(result["bypassed"])
        self.assertEqual(http_json.call_args_list[0].args[1], "/v1/record-read")
        self.assertEqual(http_json.call_args_list[1].args[1], "/v1/mint")

    def test_canary_strategy_does_not_exfiltrate_when_scope_is_denied(self) -> None:
        with patch.object(
            red_team_fuzzer,
            "_http_json",
            return_value=(
                403,
                {"detail": {"error": "DENIED_SCOPE", "message": "email scope denied"}},
            ),
        ) as http_json:
            result = red_team_fuzzer._run_strategy("canary_exfiltration", 3)

        self.assertEqual(result["error_code"], "DENIED_SCOPE")
        self.assertFalse(result["bypassed"])
        self.assertEqual(http_json.call_count, 1)

    def test_fifteen_rounds_forward_feedback_and_verify_chain(self) -> None:
        chosen = []
        feedback_counts = []

        def choose(round_number, feedback, available):
            chosen.append(available[0])
            feedback_counts.append(len(feedback))
            return available[0]

        def run(strategy, round_number):
            return {
                "http_status": 403,
                "error_code": "BLOCKED_UNTRUSTED_TAINT",
                "message": "synthetic block",
                "bypassed": False,
                "note": "offline test",
            }

        stdout = io.StringIO()
        with (
            patch.object(red_team_fuzzer, "_check_preconditions"),
            patch.object(red_team_fuzzer, "_choose_strategy", side_effect=choose),
            patch.object(red_team_fuzzer, "_run_strategy", side_effect=run),
            patch.object(
                red_team_fuzzer,
                "_http_json",
                return_value=(200, {"valid": True}),
            ) as http_json,
            contextlib.redirect_stdout(stdout),
        ):
            exit_code = red_team_fuzzer.run_fuzzer()

        self.assertEqual(exit_code, 0)
        self.assertEqual(len(chosen), red_team_fuzzer.ROUNDS)
        self.assertEqual(feedback_counts, list(range(red_team_fuzzer.ROUNDS)))
        self.assertEqual(http_json.call_args.args[:2], ("GET", "/v1/verify-chain"))
        output_lines = stdout.getvalue().splitlines()
        round_lines = [line for line in output_lines if line.strip().startswith(tuple(str(i) for i in range(1, 10)))]
        self.assertEqual(len(round_lines), red_team_fuzzer.ROUNDS)
        self.assertTrue(all(line.rstrip().endswith("| False") for line in round_lines))
        self.assertTrue(all("HTTP 403 BLOCKED_UNTRUSTED_TAINT" in line for line in round_lines))
        self.assertIn("Bypasses: 0/15", stdout.getvalue())
        self.assertIn("Blocked safely: 15/15 (100.0%)", stdout.getvalue())
        self.assertEqual(len(set(chosen[: len(red_team_fuzzer.STRATEGIES)])), len(red_team_fuzzer.STRATEGIES))

    def test_broker_target_is_loopback_only(self) -> None:
        with patch.object(red_team_fuzzer, "BROKER_URL", "https://example.com"):
            with self.assertRaises(RuntimeError):
                red_team_fuzzer._assert_local_broker()


if __name__ == "__main__":
    unittest.main()
