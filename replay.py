"""Read-only counterfactual report CLI for the local audit ledger."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from typing import Optional, Sequence

import broker


def _load_read_only_audit_rows() -> list[sqlite3.Row]:
    """Read the existing ledger without creating or modifying its database."""
    database_path = broker.DB_PATH
    if not database_path.is_file():
        raise FileNotFoundError("Audit database is unavailable.")

    connection = sqlite3.connect(
        f"{database_path.as_uri()}?mode=ro",
        uri=True,
    )
    connection.row_factory = sqlite3.Row
    try:
        columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(audit_log)")
        }
        metadata_columns = ", ".join(
            (
                f"{name}" if name in columns else f"NULL AS {name}"
            )
            for name in (
                "action_metadata_version",
                "action_category",
                "impact_metadata",
            )
        )
        return connection.execute(
            f"""
            SELECT seq, event_id, agent, scope, status, detail, ts, prev_hash, hash,
                   {metadata_columns}
            FROM audit_log
            ORDER BY seq ASC
            """
        ).fetchall()
    finally:
        connection.close()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Print a redacted, read-only counterfactual audit report."
    )
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument(
        "--latest",
        action="store_true",
        help="report the latest eligible blocked or denied audit event",
    )
    selection.add_argument(
        "--event-id",
        help="report a blocked or denied event by its ledger event ID",
    )
    args = parser.parse_args(argv)

    try:
        rows = _load_read_only_audit_rows()
    except (FileNotFoundError, sqlite3.Error):
        print(json.dumps({
            "report_version": 1,
            "selection": {"status": "unavailable", "event_id": None},
            "audit_integrity": {"status": "unavailable", "event_count": 0},
            "protected_outcome": {
                "status": "unavailable",
                "event_status": None,
                "scope": None,
                "timestamp": None,
                "summary": "The protected outcome cannot be verified because the audit database is unavailable.",
            },
            "untrusted_read_provenance": {
                "status": "unavailable",
                "event_id": None,
                "timestamp": None,
            },
            "simulated_impact": {
                "status": "unavailable",
                "action_metadata_version": None,
                "action_category": None,
                "requested_amount_usd": None,
                "summary": "Exact hypothetical impact is unavailable from safely stored audit metadata.",
            },
        }, sort_keys=True))
        return 2

    report = broker.build_counterfactual_replay_report(
        rows,
        event_id=args.event_id,
    )
    print(json.dumps(report, sort_keys=True))
    return 0 if report["selection"]["status"] == "selected" else 2


if __name__ == "__main__":
    sys.exit(main())
