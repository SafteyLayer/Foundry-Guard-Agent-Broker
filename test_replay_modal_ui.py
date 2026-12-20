"""Static regression checks for the hidden counterfactual replay modal."""

from __future__ import annotations

import re
import unittest
from pathlib import Path


class TestReplayModalUi(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = Path(__file__).with_name("index.html").read_text(encoding="utf-8")
        modal_start = cls.html.index('id="replay-report-modal"')
        script_start = cls.html.index("<script", modal_start)
        cls.modal_html = cls.html[modal_start:script_start]

    def test_report_is_hidden_until_replay_is_opened(self) -> None:
        opening_tag = re.search(r'<div\s+id="replay-report-modal"(?P<attrs>[^>]*)>', self.html)
        self.assertIsNotNone(opening_tag)
        attrs = opening_tag.group("attrs")
        self.assertRegex(attrs, r"\bhidden\b")
        self.assertIn('style="display:none"', attrs)
        self.assertIn("Replay Counterfactual (Guardrails Off)", self.html)
        self.assertIn("modal.hidden = false;", self.html)
        self.assertIn("modal.hidden = true;", self.html)

    def test_only_modal_contains_the_split_screen_report(self) -> None:
        self.assertEqual(self.html.count("FOUNDRY-GUARD ACTIVE"), 1)
        self.assertEqual(self.html.count("UNPROTECTED COUNTERFACTUAL"), 1)
        self.assertIn("FOUNDRY-GUARD ACTIVE", self.modal_html)
        self.assertIn("UNPROTECTED COUNTERFACTUAL", self.modal_html)
        self.assertIn("md:grid-cols-2", self.modal_html)

    def test_modal_has_accessible_close_button_and_keyboard_dismissal(self) -> None:
        self.assertIn('aria-label="Close report"', self.modal_html)
        self.assertIn(">×</button>", self.modal_html)
        self.assertIn("event.key === 'Escape'", self.html)
        self.assertIn("closeReplayReport();", self.html)


if __name__ == "__main__":
    unittest.main()
