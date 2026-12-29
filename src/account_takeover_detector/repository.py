"""SQLite persistence: assessments and operator lists (blocked IPs,
trusted networks). Profiles themselves rebuild from allowed logins; the
assessment log is the audit trail for a locked-out user dispute."""
from __future__ import annotations
import json
import sqlite3
import threading
from pathlib import Path
from .errors import ValidationError

class TakeoverRepository:
    def __init__(self, db_path: str = ":memory:") -> None:
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.executescript("""
                CREATE TABLE IF NOT EXISTS assessments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    account_id TEXT NOT NULL, ip TEXT NOT NULL,
                    score INTEGER NOT NULL, decision TEXT NOT NULL,
                    success INTEGER NOT NULL, signals_json TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (datetime('now')));
                CREATE INDEX IF NOT EXISTS idx_assessments_account
                    ON assessments(account_id, id);
                CREATE TABLE IF NOT EXISTS blocklisted_ips (
                    ip TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '');
                CREATE TABLE IF NOT EXISTS trusted_networks (
                    account_id TEXT NOT NULL, network_id TEXT NOT NULL,
                    PRIMARY KEY (account_id, network_id));
            """)

    def save_assessment(self, result: dict, event: dict) -> int:
        with self._lock, self._conn:
            cur = self._conn.execute(
                "INSERT INTO assessments(account_id, ip, score, decision, success,"
                " signals_json, event_json) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (result["account_id"], event["ip"], result["score"],
                 result["decision"], int(event["success"]),
                 json.dumps(result["signals"]), json.dumps(event)))
            return cur.lastrowid

    def list_assessments(self, *, account_id=None, decision=None,
                         limit=50, offset=0) -> dict:
        if limit < 1 or offset < 0:
            raise ValidationError("limit must be positive and offset non-negative")
        clauses, params = [], []
        if account_id is not None:
            clauses.append("account_id = ?"); params.append(account_id)
        if decision is not None:
            clauses.append("decision = ?"); params.append(decision)
        where = " AND ".join(clauses) or "1=1"
        with self._lock:
            total = self._conn.execute(
                f"SELECT COUNT(*) FROM assessments WHERE {where}", params).fetchone()[0]
            rows = self._conn.execute(
                f"SELECT * FROM assessments WHERE {where} ORDER BY id DESC"
                " LIMIT ? OFFSET ?", [*params, limit, offset]).fetchall()
        items = [{"id": r["id"], "account_id": r["account_id"], "ip": r["ip"],
                  "score": r["score"], "decision": r["decision"],
                  "success": bool(r["success"]),
                  "signals": json.loads(r["signals_json"]),
                  "event": json.loads(r["event_json"]),
                  "created_at": r["created_at"]} for r in rows]
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    def block_ip(self, ip: str, reason: str = "") -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO blocklisted_ips(ip, reason) VALUES (?, ?)"
                " ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason", (ip, reason))

    def unblock_ip(self, ip: str) -> bool:
        with self._lock, self._conn:
            cur = self._conn.execute("DELETE FROM blocklisted_ips WHERE ip = ?", (ip,))
            return cur.rowcount > 0

    def blocklisted_ips(self) -> list[str]:
        with self._lock:
            return [r["ip"] for r in self._conn.execute(
                "SELECT ip FROM blocklisted_ips ORDER BY ip")]

    def trust_network(self, account_id: str, network_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO trusted_networks(account_id, network_id)"
                " VALUES (?, ?)", (account_id, network_id))

    def trusted_networks(self) -> dict[str, list[str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT account_id, network_id FROM trusted_networks").fetchall()
        result: dict[str, list[str]] = {}
        for row in rows:
            result.setdefault(row["account_id"], []).append(row["network_id"])
        return result

    def stats(self) -> dict:
        with self._lock:
            by_decision = dict(self._conn.execute(
                "SELECT decision, COUNT(*) FROM assessments GROUP BY decision").fetchall())
            blocked_ips = self._conn.execute(
                "SELECT COUNT(*) FROM blocklisted_ips").fetchone()[0]
        return {"assessments_by_decision": by_decision, "blocklisted_ips": blocked_ips}

    def close(self):
        with self._lock:
            self._conn.close()
