import os
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional


class GatewayDatabase:
    """SQLite persistence layer using strictly parameterized queries."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or os.getenv("SENTINELGATE_DB_PATH", "sentinelgate.db")
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    client_ip TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    subject TEXT
                )
                """
            )
            conn.commit()

    def create_user(self, email: str, full_name: str, password_hash: str, role: str = "user") -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO users (email, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
                (email.lower().strip(), full_name.strip(), password_hash, role),
            )
            conn.commit()
            return int(cur.lastrowid)

    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, email, full_name, password_hash, role, created_at FROM users WHERE email = ?",
                (email.lower().strip(),),
            ).fetchone()
            return dict(row) if row else None

    def record_audit_log(
        self,
        request_id: str,
        client_ip: str,
        method: str,
        path: str,
        status_code: int,
        latency_ms: float,
        subject: Optional[str] = None,
    ) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs
                    (request_id, client_ip, method, path, status_code, latency_ms, subject)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (request_id, client_ip, method, path, status_code, round(latency_ms, 2), subject),
            )
            conn.commit()

    def list_audit_logs(self, limit: int = 50, status_code: Optional[int] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if status_code is not None:
                rows = conn.execute(
                    """
                    SELECT id, request_id, timestamp, client_ip, method, path, status_code, latency_ms, subject
                    FROM audit_logs
                    WHERE status_code = ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (status_code, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, request_id, timestamp, client_ip, method, path, status_code, latency_ms, subject
                    FROM audit_logs
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_metrics(self) -> Dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
            rate_limited = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE status_code = 429").fetchone()[0]
            unauthorized = conn.execute("SELECT COUNT(*) FROM audit_logs WHERE status_code = 401").fetchone()[0]
            avg_latency = conn.execute("SELECT AVG(latency_ms) FROM audit_logs").fetchone()[0] or 0.0
            users_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            return {
                "total_requests": total,
                "rate_limited_requests": rate_limited,
                "unauthorized_requests": unauthorized,
                "avg_latency_ms": round(float(avg_latency), 2),
                "registered_users": users_count,
            }
