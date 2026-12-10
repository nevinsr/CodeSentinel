"""SQLite persistence layer for cached scans, findings, and verified RAG patches."""

from __future__ import annotations

from contextlib import closing, contextmanager
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from src.config_loader import PROJECT_ROOT, load_config


class ScanDatabase:
    """Manages SQLite persistence for CodeSentinel scans, findings, and AI patches."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        config: dict[str, Any] | None = None,
    ) -> None:
        cfg = config or load_config()
        default_rel = cfg.get("paths", {}).get("cache_db", "data/cache/codesentinel.db")
        self.db_path = Path(db_path) if db_path else PROJECT_ROOT / default_rel
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(str(self.db_path))) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            with conn:
                yield conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    target_name TEXT NOT NULL,
                    input_mode TEXT NOT NULL,
                    commit_hash TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    git_time_bombs_json TEXT NOT NULL,
                    unresolved_calls_json TEXT NOT NULL,
                    graph_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scans_target_commit
                    ON scans (target_name, commit_hash);

                CREATE TABLE IF NOT EXISTS findings (
                    finding_id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    function_name TEXT NOT NULL,
                    start_line INTEGER NOT NULL,
                    end_line INTEGER NOT NULL,
                    is_reachable INTEGER NOT NULL,
                    hops INTEGER NOT NULL,
                    attack_path_json TEXT NOT NULL,
                    dl_vuln_prob REAL NOT NULL,
                    predicted_cwe TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    shap_drivers_json TEXT NOT NULL,
                    source_code TEXT NOT NULL,
                    patch_json TEXT,
                    verification_json TEXT,
                    FOREIGN KEY (scan_id) REFERENCES scans(scan_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_findings_scan_risk
                    ON findings (scan_id, risk_score DESC);
                """
            )

    def get_cached_scan(
        self, target_name: str, commit_hash: str
    ) -> dict[str, Any] | None:
        """Return newest cached scan matching (target_name, commit_hash), if any."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT scan_id FROM scans
                WHERE target_name = ? AND commit_hash = ?
                ORDER BY timestamp DESC
                LIMIT 1
                """,
                (target_name, commit_hash),
            ).fetchone()
        if row is None:
            return None
        return self.get_scan(str(row["scan_id"]))

    def save_scan(self, scan_record: dict[str, Any]) -> str:
        """Insert or replace a scan record and its associated findings."""
        scan_id = str(scan_record.get("scan_id") or uuid.uuid4().hex[:12])
        timestamp = str(
            scan_record.get("timestamp") or datetime.now(timezone.utc).isoformat()
        )
        findings = scan_record.get("findings", [])

        with self._connect() as conn:
            conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
            conn.execute(
                """
                INSERT INTO scans (
                    scan_id, target_name, input_mode, commit_hash, timestamp,
                    summary_json, git_time_bombs_json, unresolved_calls_json, graph_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    str(scan_record["target_name"]),
                    str(scan_record["input_mode"]),
                    str(scan_record.get("commit_hash", "no-git")),
                    timestamp,
                    json.dumps(scan_record.get("summary", {})),
                    json.dumps(scan_record.get("git_time_bombs", [])),
                    json.dumps(scan_record.get("unresolved_calls", [])),
                    json.dumps(scan_record.get("graph", {"nodes": [], "edges": []})),
                ),
            )

            for idx, item in enumerate(findings):
                finding_id = str(item.get("finding_id") or f"{scan_id}_f{idx:04d}")
                item["finding_id"] = finding_id
                item["scan_id"] = scan_id
                patch_data = item.get("patch")
                ver_data = item.get("verification")
                conn.execute(
                    """
                    INSERT INTO findings (
                        finding_id, scan_id, node_id, file_path, function_name,
                        start_line, end_line, is_reachable, hops, attack_path_json,
                        dl_vuln_prob, predicted_cwe, risk_score, severity,
                        shap_drivers_json, source_code, patch_json, verification_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        finding_id,
                        scan_id,
                        str(item["node_id"]),
                        str(item["file_path"]),
                        str(item.get("function_name", "")),
                        int(item.get("start_line", 1)),
                        int(item.get("end_line", 1)),
                        int(bool(item.get("is_reachable", False))),
                        int(item.get("hops", -1)),
                        json.dumps(item.get("attack_path", [])),
                        float(item.get("dl_vuln_prob", 0.0)),
                        str(item.get("predicted_cwe", "Other-CWE")),
                        float(item.get("risk_score", 0.0)),
                        str(item.get("severity", "LOW")),
                        json.dumps(item.get("shap_drivers", [])),
                        str(item.get("source_code", "")),
                        json.dumps(patch_data) if patch_data is not None else None,
                        json.dumps(ver_data) if ver_data is not None else None,
                    ),
                )
        return scan_id

    def list_scans(self) -> list[dict[str, Any]]:
        """List all cached scans ordered newest first for UI History Dropdown."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT scan_id, target_name, input_mode, commit_hash, timestamp, summary_json
                FROM scans
                ORDER BY timestamp DESC
                """
            ).fetchall()
        items: list[dict[str, Any]] = []
        for r in rows:
            items.append(
                {
                    "scan_id": r["scan_id"],
                    "target_name": r["target_name"],
                    "input_mode": r["input_mode"],
                    "commit_hash": r["commit_hash"],
                    "timestamp": r["timestamp"],
                    "summary": json.loads(r["summary_json"]),
                }
            )
        return items

    def get_scan(self, scan_id: str) -> dict[str, Any] | None:
        """Retrieve a full hydrated scan record including findings and graph."""
        with self._connect() as conn:
            scan_row = conn.execute(
                "SELECT * FROM scans WHERE scan_id = ?", (scan_id,)
            ).fetchone()
            if scan_row is None:
                return None

            finding_rows = conn.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY risk_score DESC, finding_id ASC",
                (scan_id,),
            ).fetchall()

        return {
            "scan_id": scan_row["scan_id"],
            "target_name": scan_row["target_name"],
            "input_mode": scan_row["input_mode"],
            "commit_hash": scan_row["commit_hash"],
            "timestamp": scan_row["timestamp"],
            "summary": json.loads(scan_row["summary_json"]),
            "git_time_bombs": json.loads(scan_row["git_time_bombs_json"]),
            "unresolved_calls": json.loads(scan_row["unresolved_calls_json"]),
            "graph": json.loads(scan_row["graph_json"]),
            "findings": [self._hydrate_finding(r) for r in finding_rows],
        }

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        """Retrieve a single finding record by finding_id."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return self._hydrate_finding(row) if row is not None else None

    def save_finding_patch(
        self,
        finding_id: str,
        patch_data: dict[str, Any],
        verification_data: dict[str, Any],
    ) -> bool:
        """Persist generated RAG patch and Dual Verification Gate results on a finding."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE findings
                SET patch_json = ?, verification_json = ?
                WHERE finding_id = ?
                """,
                (json.dumps(patch_data), json.dumps(verification_data), finding_id),
            )
            return cur.rowcount > 0

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and cascade-delete its findings."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM scans WHERE scan_id = ?", (scan_id,))
            return cur.rowcount > 0

    @staticmethod
    def _hydrate_finding(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "finding_id": row["finding_id"],
            "scan_id": row["scan_id"],
            "node_id": row["node_id"],
            "file_path": row["file_path"],
            "function_name": row["function_name"],
            "start_line": int(row["start_line"]),
            "end_line": int(row["end_line"]),
            "is_reachable": bool(row["is_reachable"]),
            "hops": int(row["hops"]),
            "attack_path": json.loads(row["attack_path_json"]),
            "dl_vuln_prob": float(row["dl_vuln_prob"]),
            "predicted_cwe": row["predicted_cwe"],
            "risk_score": float(row["risk_score"]),
            "severity": row["severity"],
            "shap_drivers": json.loads(row["shap_drivers_json"]),
            "source_code": row["source_code"],
            "patch": json.loads(row["patch_json"]) if row["patch_json"] else None,
            "verification": (
                json.loads(row["verification_json"]) if row["verification_json"] else None
            ),
        }

