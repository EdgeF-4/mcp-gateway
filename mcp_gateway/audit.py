"""Audit logging to a queryable SQLite store.

Every tool call the gateway handles is recorded: who made it, which server and
tool, the arguments (redacted), the outcome, and how long it took. Denied and
rate-limited calls are recorded too, so the log is a complete account of what
was attempted, not just what succeeded.

SQLite keeps the store self-contained and queryable with no external service.
The connection is shared across the server's worker threads behind a lock, which
is sufficient for an audit write path that is small relative to the upstream
call it accompanies.
"""

import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone

from .errors import AuditError

MAX_QUERY_LIMIT = 1000

_FILTER_COLUMNS = {
    "client": "client_id",
    "server": "server",
    "tool": "tool",
    "status": "status",
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    ts_epoch REAL NOT NULL,
    client_id TEXT,
    server TEXT,
    tool TEXT,
    status TEXT,
    latency_ms INTEGER,
    error TEXT,
    arguments TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_client ON audit_events(client_id);
CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_events(tool);
CREATE INDEX IF NOT EXISTS idx_audit_status ON audit_events(status);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts_epoch);
"""


class AuditLog:
    def __init__(self, database_path, redactor, admin_roles=("admin",), clock=time.time):
        self._redactor = redactor
        self._admin_roles = tuple(admin_roles)
        self._clock = clock
        self._lock = threading.Lock()

        self._conn = None
        try:
            if database_path != ":memory:":
                parent = os.path.dirname(os.path.abspath(database_path))
                os.makedirs(parent, exist_ok=True)
            self._conn = sqlite3.connect(database_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            with self._lock:
                self._conn.executescript(_SCHEMA)
                self._conn.commit()
        except (OSError, ValueError, sqlite3.Error) as exc:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
            self._conn = None
            raise AuditError(
                f"audit store could not be initialised: {exc}. Next: verify the audit "
                "database directory and audit.database_path point to a writable SQLite "
                "file, repair or move aside a corrupt database, then restart the gateway"
            ) from None

    def record(self, client_id, server, tool, arguments, status, latency_ms, error):
        redacted_args = self._redactor.redact(arguments)
        try:
            args_text = json.dumps(redacted_args, ensure_ascii=False, default=str)
        except (TypeError, ValueError):
            args_text = json.dumps(str(redacted_args))
        error_text = self._redactor.redact_text(error) if error else None

        now = self._clock()
        ts = datetime.fromtimestamp(now, timezone.utc).isoformat()
        try:
            with self._lock:
                if self._conn is None:
                    raise sqlite3.ProgrammingError("the audit store is closed")
                self._conn.execute(
                    "INSERT INTO audit_events "
                    "(ts, ts_epoch, client_id, server, tool, status, latency_ms, error, arguments) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (ts, now, client_id, server, tool, status, latency_ms, error_text, args_text),
                )
                self._conn.commit()
        except sqlite3.Error as exc:
            raise AuditError(
                f"audit store write failed: {exc}. Next: stop new requests, verify the "
                "database is writable and healthy, then restart the gateway before "
                "retrying; the upstream tool may already have run"
            ) from None

    def query(self, filters=None, limit=100):
        filters = filters or {}
        clauses = []
        params = []
        for key, column in _FILTER_COLUMNS.items():
            value = filters.get(key)
            if value:
                clauses.append(f"{column} = ?")
                params.append(value)
        if filters.get("since"):
            clauses.append("ts_epoch >= ?")
            params.append(_as_epoch(filters["since"], "since"))
        if filters.get("until"):
            clauses.append("ts_epoch <= ?")
            params.append(_as_epoch(filters["until"], "until"))

        limit = max(1, min(int(limit), MAX_QUERY_LIMIT))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = (
            "SELECT id, ts, client_id, server, tool, status, latency_ms, error, arguments "
            "FROM audit_events" + where + " ORDER BY id DESC LIMIT ?"
        )
        params.append(limit)

        try:
            with self._lock:
                if self._conn is None:
                    raise sqlite3.ProgrammingError("the audit store is closed")
                rows = self._conn.execute(sql, params).fetchall()
        except sqlite3.Error as exc:
            raise AuditError(
                f"audit store read failed: {exc}. Next: verify the database is readable "
                "and healthy, then restart the gateway and retry the audit query"
            ) from None
        return [_row_to_event(row) for row in rows]

    def is_admin(self, identity):
        return any(role in self._admin_roles for role in identity.roles)

    def close(self):
        try:
            with self._lock:
                if self._conn is None:
                    return
                self._conn.close()
                self._conn = None
        except sqlite3.Error as exc:
            raise AuditError(
                f"audit store close failed: {exc}. Next: check storage health and preserve "
                "the database before restarting the gateway"
            ) from None


def _as_epoch(value, field):
    try:
        return float(value)
    except (TypeError, ValueError):
        raise ValueError(f"'{field}' must be a number of seconds since the epoch")


def _row_to_event(row):
    arguments = row["arguments"]
    if arguments is not None:
        try:
            arguments = json.loads(arguments)
        except (TypeError, ValueError):
            pass
    return {
        "id": row["id"],
        "ts": row["ts"],
        "client_id": row["client_id"],
        "server": row["server"],
        "tool": row["tool"],
        "status": row["status"],
        "latency_ms": row["latency_ms"],
        "error": row["error"],
        "arguments": arguments,
    }
