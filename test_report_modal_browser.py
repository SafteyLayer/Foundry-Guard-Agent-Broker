"""Browser-level coverage for the redacted counterfactual report modal."""

from __future__ import annotations

import glob
import json
import os
import platform
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from playwright.sync_api import Browser, Page, expect, sync_playwright


ROOT = Path(__file__).resolve().parent
EVENT_ID = "evt_012345abcdef"
LEAK_SENTINELS = (
    "RAW_ARGUMENTS_MUST_NOT_RENDER",
    "recipient-private@example.invalid",
    "EXECUTABLE_PAYLOAD_MUST_NOT_RENDER",
)
REPORT_RESPONSE: dict[str, Any] = {
    "report_version": 1,
    "selection": {"status": "selected", "event_id": EVENT_ID},
    "audit_integrity": {"status": "verified", "event_count": 1},
    "protected_outcome": {
        "status": "verified",
        "event_status": "DENIED_CAP",
        "scope": "stripe:charge",
        "timestamp": "2026-12-20T00:00:00+00:00",
        "summary": "The broker recorded DENIED_CAP for stripe:charge; the denied request did not proceed through this gate.",
    },
    "untrusted_read_provenance": {"status": "not_indicated"},
    "simulated_impact": {
        "status": "unavailable",
        "summary": "Exact target and payload details are unavailable from safely stored audit metadata.",
    },
    # The modal must render only the documented safe summary fields, even if
    # additional unsafe fields accidentally appear in a future API response.
    "raw_arguments": LEAK_SENTINELS[0],
    "recipient_identifier": LEAK_SENTINELS[1],
    "payload_details": LEAK_SENTINELS[2],
}
LOGS_RESPONSE: dict[str, Any] = {
    "policy": {
        "max_spend_usd": 50.0,
        "allowed_scopes": ["stripe:charge", "openai:chat", "db:read"],
        "max_ttl_sec": 30,
        "session_max_usd": 150.0,
        "allow_tainted": False,
    },
    "vault_frozen": False,
    "llm_configured": False,
    "head_hash": "a" * 64,
    "chain_valid": True,
    "metrics": {"minted": 0, "executed": 0, "blocked": 1, "total_events": 1},
    "events": [
        {
            "seq": 1,
            "event_id": EVENT_ID,
            "agent": "agent-01",
            "scope": "stripe:charge",
            "status": "DENIED_CAP",
            "action": "DENIED_CAP",
            "detail": "Broker denied or blocked this operation; details withheld.",
            "ts": "2026-12-20T00:00:00+00:00",
            "hash": "b" * 64,
        }
    ],
}


class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path != "/":
            self.send_error(404)
            return
        document = (ROOT / "index.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(document)))
        self.end_headers()
        self.wfile.write(document)

    def log_message(self, format: str, *args: Any) -> None:
        pass


class TestReportModalBrowser(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if platform.system() == "Linux":
            atomic_libraries = glob.glob(
                "/nix/store/*-gcc-*-lib/lib/libatomic.so.1"
            )
            if atomic_libraries:
                atomic_dir = str(Path(atomic_libraries[0]).parent)
                current_library_path = os.environ.get("LD_LIBRARY_PATH", "")
                if atomic_dir not in current_library_path.split(os.pathsep):
                    os.environ["LD_LIBRARY_PATH"] = os.pathsep.join(
                        path
                        for path in (atomic_dir, current_library_path)
                        if path
                    )

        executable = os.environ.get("CHROMIUM_EXECUTABLE_PATH")
        if not executable:
            executable = next(
                (
                    candidate
                    for candidate in (
                        "/repl/tools/bin/chromium",
                        "/usr/bin/chromium",
                        "/usr/bin/chromium-browser",
                        "/usr/bin/google-chrome",
                    )
                    if Path(candidate).exists()
                ),
                None,
            )
        if not executable:
            raise RuntimeError(
                "Chromium is required; set CHROMIUM_EXECUTABLE_PATH to its executable."
            )
        cls.chromium_executable = executable
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
        cls.server_thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True
        )
        cls.server_thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}/"
        cls.playwright = sync_playwright().start()
        cls.browser: Browser = cls.playwright.chromium.launch(
            executable_path=cls.chromium_executable,
            headless=True,
            args=["--no-sandbox"],
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.browser.close()
        cls.playwright.stop()
        cls.server.shutdown()
        cls.server.server_close()
        cls.server_thread.join(timeout=2)

    def setUp(self) -> None:
        self.page: Page = self.browser.new_page()
        self.report_urls: list[str] = []
        self.page.route(
            "**/v1/logs",
            lambda route: route.fulfill(
                status=200,
                content_type="application/json",
                body=json.dumps(LOGS_RESPONSE),
            ),
        )

        def serve_report(route: Any) -> None:
            self.report_urls.append(route.request.url)
            route.fulfill(
                status=200,
                content_type="application/json",
                body=json.dumps(REPORT_RESPONSE),
            )

        self.page.route("**/v1/replay-report**", serve_report)
        self.page.goto(self.base_url)
        expect(self.page.locator(f'[data-replay-event="{EVENT_ID}"]')).to_be_visible()

    def tearDown(self) -> None:
        self.page.close()

    def assert_report_is_redacted(self) -> None:
        dialog = self.page.get_by_role("dialog")
        expect(dialog).to_be_visible()
        expect(self.page.locator("#replay-report-event")).to_have_text(EVENT_ID)
        body_text = self.page.locator("body").inner_text()
        for sentinel in LEAK_SENTINELS:
            self.assertNotIn(sentinel, body_text)

    def test_latest_report_opens_from_live_simulation_panel(self) -> None:
        self.page.get_by_role("button", name="Latest denial report").click()

        self.assert_report_is_redacted()
        self.assertTrue(self.report_urls[-1].endswith("/v1/replay-report"))

    def test_eligible_ledger_row_opens_its_report(self) -> None:
        self.page.locator(f'[data-replay-event="{EVENT_ID}"]').click()

        self.assert_report_is_redacted()
        self.assertIn(f"/v1/replay-report?event_id={EVENT_ID}", self.report_urls[-1])

    def test_close_button_escape_and_backdrop_dismiss_the_report(self) -> None:
        modal = self.page.locator("#replay-report-modal")

        self.page.get_by_role("button", name="Latest denial report").click()
        expect(self.page.get_by_role("dialog")).to_be_visible()
        self.page.get_by_role("button", name="Close report").click()
        expect(modal).to_be_hidden()
        self.assertEqual(modal.get_attribute("aria-hidden"), "true")

        self.page.get_by_role("button", name="Latest denial report").click()
        expect(self.page.get_by_role("dialog")).to_be_visible()
        self.page.keyboard.press("Escape")
        expect(modal).to_be_hidden()
        self.assertEqual(modal.get_attribute("aria-hidden"), "true")

        self.page.get_by_role("button", name="Latest denial report").click()
        expect(self.page.get_by_role("dialog")).to_be_visible()
        modal.click(position={"x": 2, "y": 2})
        expect(modal).to_be_hidden()
        self.assertEqual(modal.get_attribute("aria-hidden"), "true")


if __name__ == "__main__":
    unittest.main()
