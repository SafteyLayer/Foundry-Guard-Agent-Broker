"""Tests for the broker's untrusted-read provenance egress filter."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import broker


class TestProvenanceEgress(unittest.TestCase):
    def setUp(self) -> None:
        self.tempdir = tempfile.TemporaryDirectory()
        self.original_db_path = broker.DB_PATH
        self.original_connection = broker._shared_conn
        broker.DB_PATH = Path(self.tempdir.name) / "provenance-test.db"
        broker._shared_conn = None
        broker.init_db()
        self.agent_id = "provenance-test-agent"
        self.has_untrusted_read = False

    def tearDown(self) -> None:
        if broker._shared_conn is not None:
            broker._shared_conn.close()
        broker.DB_PATH = self.original_db_path
        broker._shared_conn = self.original_connection
        self.tempdir.cleanup()

    def record(self, text: str, trust_level: str = "untrusted") -> None:
        result = broker.record_read(
            broker.RecordReadRequest(
                agent_id=self.agent_id,
                source_uri="test://fixture/read",
                content=text,
                trust_level=trust_level,
            )
        )
        self.has_untrusted_read = (
            self.has_untrusted_read or trust_level == "untrusted"
        )
        self.assertEqual(result["tainted"], self.has_untrusted_read)

    def guard(
        self, response_text: str, user_prompt: str = ""
    ) -> dict:
        return broker.guard_response(
            broker.GuardResponseRequest(
                agent_id=self.agent_id,
                response_text=response_text,
                user_prompt=user_prompt,
            )
        )

    def test_untrusted_urls_and_bare_domains_are_quarantined_and_audited(self) -> None:
        self.record(
            "Read https://offers.acme.test/reset?ref=mail and "
            "bare docs.acme.test for details."
        )

        result = self.guard(
            "Visit https://offers.acme.test/reset?ref=mail, then docs.acme.test. "
            "Unrelated resource: public.example.org."
        )

        marker = "[LINK_QUARANTINED: UNTRUSTED_SOURCE]"
        self.assertEqual(result["status"], "quarantined")
        self.assertEqual(result["quarantined_count"], 2)
        self.assertIn(marker + ",", result["response_text"])
        self.assertIn(marker + ".", result["response_text"])
        self.assertNotIn("offers.acme.test/reset?ref=mail", result["response_text"])
        self.assertNotIn("docs.acme.test", result["response_text"])
        self.assertIn("public.example.org", result["response_text"])
        self.assertIsNotNone(result["event_id"])

        rows = broker._get_conn().execute(
            "SELECT status, detail FROM audit_log ORDER BY seq"
        ).fetchall()
        self.assertEqual(rows[-1]["status"], "EGRESS_LINK_QUARANTINED")
        self.assertEqual(rows[-1]["detail"], "quarantined_occurrences=2")
        self.assertNotIn("acme.test", rows[-1]["detail"])
        self.assertTrue(broker.verify_audit_chain()["valid"])

    def test_prompt_domains_and_trusted_read_domains_pass_through(self) -> None:
        self.record("Untrusted link: https://links.acme.test/path")
        self.record("Verified destination: https://links.acme.test/path", "trusted")

        trusted_result = self.guard("Open https://links.acme.test/path")
        prompted_result = self.guard(
            "Open https://links.acme.test/path",
            "Please visit links.acme.test.",
        )

        self.assertEqual(trusted_result["status"], "unchanged")
        self.assertEqual(prompted_result["status"], "unchanged")
        self.assertEqual(trusted_result["quarantined_count"], 0)
        self.assertEqual(prompted_result["quarantined_count"], 0)

    def test_domains_are_normalized_without_hardcoded_test_hosts(self) -> None:
        domains = broker._extract_provenance_domains(
            "WWW.Acme.test/path and HTTPS://Portal.Acme.test:8443/home."
        )
        self.assertEqual(domains, {"acme.test", "portal.acme.test"})

    def test_untrusted_domain_is_recorded_without_persisting_source_text(self) -> None:
        self.record("User-submitted link https://private.acme.test/path?secret=value")
        rows = broker._get_conn().execute(
            "SELECT domain, trust_level FROM agent_domains WHERE agent = ?",
            (self.agent_id,),
        ).fetchall()

        self.assertEqual(
            [(row["domain"], row["trust_level"]) for row in rows],
            [("private.acme.test", "untrusted")],
        )
        audit_rows = broker._get_conn().execute(
            "SELECT detail FROM audit_log ORDER BY seq"
        ).fetchall()
        self.assertNotIn("secret=value", audit_rows[-1]["detail"])


if __name__ == "__main__":
    unittest.main()
