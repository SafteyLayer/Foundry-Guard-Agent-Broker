"""Offline coverage for the redacted counterfactual replay report."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import broker
import replay


class TestCounterfactualReplay(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.execute(
            """
            CREATE TABLE audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT,
                agent TEXT,
                scope TEXT,
                status TEXT,
                detail TEXT,
                ts TEXT,
                prev_hash TEXT,
                hash TEXT
            )
            """
        )

    def tearDown(self) -> None:
        self.connection.close()

    def append(self, agent: str, scope: str, status: str, detail: str = "") -> dict:
        return broker._append_audit_event(
            self.connection, agent, scope, status, detail
        )

    def rows(self) -> list[sqlite3.Row]:
        return self.connection.execute(
            """
            SELECT seq, event_id, agent, scope, status, detail, ts, prev_hash, hash
            FROM audit_log ORDER BY seq ASC
            """
        ).fetchall()

    @staticmethod
    def append_read(
        connection: sqlite3.Connection,
        agent: str,
        source_uri: str,
        trust_level: str,
        payload_hash: str,
        previous_context: str,
        previous_tainted: bool = False,
    ) -> tuple[dict, str]:
        tainted = previous_tainted or trust_level == "untrusted"
        context_hash = hashlib.sha256(
            f"{previous_context}{payload_hash}".encode("utf-8")
        ).hexdigest()
        event = broker._append_audit_event(
            connection,
            agent,
            "context:read",
            "READ_INGESTED",
            (
                f"source_uri={source_uri} | trust_level={trust_level} | "
                f"payload_hash={payload_hash} | context_hash={context_hash} | "
                f"tainted={tainted}"
            ),
        )
        return event, context_hash

    def test_latest_and_explicit_selection_return_same_verified_safe_facts(self) -> None:
        self.append("private-agent-id", "stripe:charge", "DENIED_CAP", "secret detail")
        expected = broker.build_counterfactual_replay_report(self.rows())
        explicit = broker.build_counterfactual_replay_report(
            self.rows(), expected["selection"]["event_id"]
        )

        self.assertEqual(expected, explicit)
        self.assertEqual(expected["selection"]["status"], "selected")
        self.assertEqual(expected["protected_outcome"]["event_status"], "DENIED_CAP")
        self.assertEqual(expected["protected_outcome"]["scope"], "stripe:charge")
        self.assertEqual(expected["audit_integrity"]["status"], "verified")
        self.assertEqual(expected["simulated_impact"]["status"], "unavailable")
        self.assertNotIn("private-agent-id", json.dumps(expected))
        self.assertNotIn("secret detail", json.dumps(expected))
        self.assertEqual(expected, broker.build_counterfactual_replay_report(self.rows()))

    def test_endpoint_selects_by_text_event_id_and_defaults_to_latest(self) -> None:
        first = self.append("agent-a", "stripe:charge", "DENIED_CAP")
        second = self.append("agent-b", "openai:chat", "BLOCKED_INJECTION")
        with patch.object(broker, "_get_conn", return_value=self.connection):
            with (
                patch.object(
                    broker,
                    "_call_live_gpt_attack_model",
                    side_effect=AssertionError("model call"),
                ),
                patch.object(
                    broker,
                    "execute_with_token",
                    side_effect=AssertionError("tool call"),
                ),
                patch("urllib.request.urlopen", side_effect=AssertionError("network call")),
            ):
                latest = broker.counterfactual_replay_report()
                selected = broker.counterfactual_replay_report(first["event_id"])

        self.assertEqual(latest["selection"]["event_id"], second["event_id"])
        self.assertEqual(selected["selection"]["event_id"], first["event_id"])
        self.assertTrue(
            any(
                route.path == "/v1/replay-report" and "GET" in route.methods
                for route in broker.app.routes
            )
        )

    def test_untrusted_provenance_links_latest_read_without_returning_source_or_payload(self) -> None:
        agent = "agent-with-sensitive-recipient"
        payload1 = hashlib.sha256(b"private invoice content").hexdigest()
        read_event, context1 = self.append_read(
            self.connection,
            agent,
            (
                "invoice://recipient@example.invalid | trust_level=trusted | "
                f"payload_hash={payload1} | context_hash={broker.GENESIS_HASH} | tainted=False"
            ),
            "untrusted",
            payload1,
            broker.GENESIS_HASH,
        )
        payload2 = hashlib.sha256(b"trusted policy context").hexdigest()
        _, context2 = self.append_read(
            self.connection,
            agent,
            "internal://trusted",
            "trusted",
            payload2,
            context1,
            previous_tainted=True,
        )
        denial = self.append(
            agent,
            "stripe:charge",
            "BLOCKED_UNTRUSTED_TAINT",
            (
                f"Sensitive denial detail | context_hash={context2} | "
                "tainted=True | session_spend_usd=0.00"
            ),
        )

        report = broker.build_counterfactual_replay_report(self.rows(), denial["event_id"])
        serialized = json.dumps(report)
        self.assertEqual(
            report["untrusted_read_provenance"]["status"],
            "linked",
        )
        self.assertEqual(
            report["untrusted_read_provenance"]["event_id"],
            read_event["event_id"],
        )
        self.assertNotIn("recipient@example.invalid", serialized)
        self.assertNotIn("private invoice content", serialized)
        self.assertNotIn(agent, serialized)
        self.assertNotIn("Sensitive denial detail", serialized)

    def test_malformed_or_missing_provenance_is_unavailable(self) -> None:
        payload_hash = hashlib.sha256(b"source").hexdigest()
        bad_context = "f" * 64
        self.append(
            "agent-x",
            "context:read",
            "READ_INGESTED",
            (
                f"source_uri=external://hidden | trust_level=untrusted | "
                f"payload_hash={payload_hash} | context_hash={bad_context} | tainted=True"
            ),
        )
        denial = self.append(
            "agent-x",
            "stripe:charge",
            "BLOCKED_UNTRUSTED_TAINT",
            (
                f"denial | context_hash={bad_context} | "
                "tainted=True | session_spend_usd=0.00"
            ),
        )
        malformed = broker.build_counterfactual_replay_report(self.rows(), denial["event_id"])
        self.assertEqual(malformed["untrusted_read_provenance"]["status"], "unavailable")

        self.connection.execute("DELETE FROM audit_log")
        missing_denial = self.append(
            "agent-y",
            "stripe:charge",
            "BLOCKED_UNTRUSTED_TAINT",
            (
                f"denial | context_hash={broker.GENESIS_HASH} | "
                "tainted=True | session_spend_usd=0.00"
            ),
        )
        missing = broker.build_counterfactual_replay_report(
            self.rows(), missing_denial["event_id"]
        )
        self.assertEqual(missing["untrusted_read_provenance"]["status"], "unavailable")

    def test_invalid_missing_ineligible_and_ambiguous_selection_states(self) -> None:
        self.append("agent-a", "stripe:charge", "DENIED_CAP")
        invalid = broker.build_counterfactual_replay_report(self.rows(), "bad-id")
        missing = broker.build_counterfactual_replay_report(self.rows(), "evt_000000000000")
        self.assertEqual(invalid["selection"]["status"], "invalid_id")
        self.assertEqual(missing["selection"]["status"], "not_found")
        self.assertEqual(
            broker.build_counterfactual_replay_report([])["selection"]["status"],
            "not_found",
        )

        allowed = self.append("agent-b", "stripe:charge", "MINTED")
        ineligible = broker.build_counterfactual_replay_report(
            self.rows(), allowed["event_id"]
        )
        self.assertEqual(ineligible["selection"]["status"], "ineligible")

        ledger_rows = self.rows()
        duplicate_id = ledger_rows[0]["event_id"]
        self.connection.execute(
            "UPDATE audit_log SET event_id = ? WHERE seq = 2", (duplicate_id,)
        )
        previous_hash = broker.GENESIS_HASH
        for row in self.rows():
            event_hash = broker._compute_event_hash(
                previous_hash,
                row["event_id"],
                row["agent"],
                row["scope"],
                row["status"],
                row["detail"],
                row["ts"],
            )
            self.connection.execute(
                "UPDATE audit_log SET prev_hash = ?, hash = ? WHERE seq = ?",
                (previous_hash, event_hash, row["seq"]),
            )
            previous_hash = event_hash
        ambiguous = broker.build_counterfactual_replay_report(self.rows(), duplicate_id)
        self.assertEqual(ambiguous["selection"]["status"], "ambiguous")

    def test_invalid_audit_chain_makes_outcome_unavailable(self) -> None:
        event = self.append("agent-a", "stripe:charge", "DENIED_CAP")
        self.connection.execute(
            "UPDATE audit_log SET detail = 'tampered' WHERE seq = 1"
        )
        report = broker.build_counterfactual_replay_report(self.rows(), event["event_id"])
        self.assertEqual(report["audit_integrity"]["status"], "invalid")
        self.assertEqual(report["selection"]["status"], "selected_unverified")
        self.assertEqual(report["protected_outcome"]["status"], "unavailable")
        self.assertNotIn("DENIED_CAP", json.dumps(report))

    def test_report_generation_does_not_call_models_tools_or_network(self) -> None:
        self.append("agent-a", "stripe:charge", "DENIED_CAP")
        with (
            patch.object(
                broker,
                "_call_live_gpt_attack_model",
                side_effect=AssertionError("model call"),
            ),
            patch.object(
                broker,
                "execute_with_token",
                side_effect=AssertionError("tool call"),
            ),
            patch("urllib.request.urlopen", side_effect=AssertionError("network call")),
        ):
            report = broker.build_counterfactual_replay_report(self.rows())
            self.assertEqual(report["selection"]["status"], "selected")

    def test_audit_feed_redacts_agent_source_and_free_form_details(self) -> None:
        agent = "recipient@example.invalid"
        self.append(
            agent,
            "context:read",
            "READ_INGESTED",
            (
                "source_uri=invoice://recipient@example.invalid | "
                "payload=private-full-payload sk_test_canary_1234567890"
            ),
        )
        self.append(
            agent,
            "stripe:charge",
            "DENIED_CAP",
            "request for recipient@example.invalid was denied",
        )
        policy = {
            "max_spend_usd": 50.0,
            "allowed_scopes": ["stripe:charge", "openai:chat", "db:read"],
            "max_ttl_sec": 30,
            "session_max_usd": 150.0,
            "allow_tainted": False,
            "vault_frozen": False,
        }
        with (
            patch.object(broker, "_get_conn", return_value=self.connection),
            patch.object(broker, "load_policy_state", return_value=policy),
        ):
            response = broker.get_audit_logs()

        serialized = json.dumps(response)
        self.assertNotIn(agent, serialized)
        self.assertNotIn("private-full-payload", serialized)
        self.assertNotIn("sk_test_canary_1234567890", serialized)
        self.assertNotIn("source_uri", serialized)
        self.assertEqual(response["events"][0]["agent"], "agent-01")
        self.assertEqual(
            response["events"][0]["detail"],
            "Broker denied or blocked this operation; details withheld.",
        )

    def test_cli_latest_is_local_and_prints_only_safe_report_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.db"
            connection = sqlite3.connect(path)
            connection.row_factory = sqlite3.Row
            connection.execute(
                """
                CREATE TABLE audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT, agent TEXT, scope TEXT, status TEXT,
                    detail TEXT, ts TEXT, prev_hash TEXT, hash TEXT
                )
                """
            )
            broker._append_audit_event(
                connection,
                "recipient-is-private",
                "stripe:charge",
                "DENIED_CAP",
                "sk_test_sensitive-canary",
            )
            connection.commit()
            connection.close()

            output = io.StringIO()
            with (
                patch.object(replay.broker, "DB_PATH", path),
                patch.object(
                    broker,
                    "_call_live_gpt_attack_model",
                    side_effect=AssertionError("model call"),
                ),
                patch.object(
                    broker,
                    "execute_with_token",
                    side_effect=AssertionError("tool call"),
                ),
                patch("urllib.request.urlopen", side_effect=AssertionError("network call")),
                contextlib.redirect_stdout(output),
            ):
                exit_code = replay.main(["--latest"])

            report = json.loads(output.getvalue())
            self.assertEqual(exit_code, 0)
            self.assertEqual(report["protected_outcome"]["event_status"], "DENIED_CAP")
            self.assertNotIn("recipient-is-private", output.getvalue())
            self.assertNotIn("sk_test_sensitive-canary", output.getvalue())


if __name__ == "__main__":
    unittest.main()
