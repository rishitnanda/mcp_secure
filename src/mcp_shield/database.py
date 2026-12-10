import asyncio
import os
import time
import sys
import aiosqlite

from mcp_shield.paths import TELEMETRY_DB
from typing import Dict, Any, Optional


async def _await_sqlite(awaitable, *, settle_seconds: float = 0.005):
    """Bridge aiosqlite's worker-thread futures on Python 3.14."""
    if sys.version_info < (3, 14):
        return await awaitable
    task = asyncio.ensure_future(awaitable)
    while not task.done():
        await asyncio.sleep(settle_seconds)
    return task.result()


async def _fetchall_sqlite(connection, query: str, parameters=()):
    cursor = await _await_sqlite(connection.execute(query, parameters))
    try:
        return await _await_sqlite(cursor.fetchall())
    finally:
        await _await_sqlite(cursor.close())

class DatabaseManager:
    def __init__(self, db_path: str = None):
        self.db_path = str(db_path or os.getenv("MCP_SHIELD_DB_PATH", TELEMETRY_DB))
        self._db: Optional[aiosqlite.Connection] = None
        self._initialized = False

    async def init_db(self):
        """Initializes a persistent aiosqlite connection and sets up the schema."""
        try:
            self._db = await _await_sqlite(aiosqlite.connect(self.db_path), settle_seconds=0.02)
            await _await_sqlite(self._db.execute("PRAGMA journal_mode=WAL;"))
            # NORMAL reduces sync cycles without compromising write durability in WAL mode
            await _await_sqlite(self._db.execute("PRAGMA synchronous=NORMAL;"))

            await _await_sqlite(self._db.execute(
                """
                CREATE TABLE IF NOT EXISTS logs (
                    id TEXT PRIMARY KEY,
                    timestamp REAL,
                    method TEXT,
                    payload TEXT,
                    status TEXT,
                    duration_ms REAL,
                    exit_code INTEGER,
                    server_id TEXT
                );
                """
            ))
            await _await_sqlite(self._db.execute("""
                CREATE TABLE IF NOT EXISTS session_history (
                    server_id TEXT NOT NULL,
                    method TEXT NOT NULL,
                    tool_name TEXT,
                    outcome TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    history_scope_id TEXT,
                    semantic_role TEXT
                );
            """))
            # Existing databases predate client-session history scopes.
            cursor = await _await_sqlite(self._db.execute("PRAGMA table_info(session_history)"))
            try:
                columns = {row[1] for row in await _await_sqlite(cursor.fetchall())}
            finally:
                await _await_sqlite(cursor.close())
            if "history_scope_id" not in columns:
                await _await_sqlite(self._db.execute("ALTER TABLE session_history ADD COLUMN history_scope_id TEXT"))
            if "semantic_role" not in columns:
                await _await_sqlite(self._db.execute("ALTER TABLE session_history ADD COLUMN semantic_role TEXT"))
            await _await_sqlite(self._db.execute(
                "CREATE INDEX IF NOT EXISTS idx_session_history_scope_time "
                "ON session_history(history_scope_id, timestamp)"
            ))
            await _await_sqlite(self._db.commit())
            self._initialized = True
        except Exception as e:
            print(f"Database initialization failed: {e}", file=sys.stderr)
            raise e

    async def close(self):
        """Closes the persistent database connection cleanly during lifespan shutdown."""
        if self._db:
            await _await_sqlite(self._db.close(), settle_seconds=0.5)
            self._db = None

    async def _write_log(
        self,
        request_id: str,
        method: str,
        payload: str,
        status: str,
        duration_ms: float,
        exit_code: Optional[int],
        server_id: str
    ):
        """Background worker to perform the actual write using the persistent connection."""
        if not self._db:
            return
        try:
            await _await_sqlite(self._db.execute(
                """
                INSERT INTO logs (id, timestamp, method, payload, status, duration_ms, exit_code, server_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (request_id, time.time(), method, payload, status, duration_ms, exit_code, server_id)
            ))
            await _await_sqlite(self._db.commit())
        except Exception as e:
            print(f"Async database write failed: {e}", file=sys.stderr)

    def log_event(
        self,
        request_id: str,
        method: str,
        payload: str,
        status: str,
        duration_ms: float,
        exit_code: Optional[int],
        server_id: str
    ) -> asyncio.Task:
        """Asynchronously dispatches a log write to the event loop.
        
        Returns the asyncio Task to allow waiting in tests, but in production 
        this is called without awaiting to keep the hot path non-blocking.

        Guard: if init_db has not completed (possible in test isolation), returns
        a no-op task to prevent unhandled task exceptions (Problem 3).
        """
        if not self._initialized:
            # No-op guard: DB not ready, swallow silently
            return asyncio.create_task(asyncio.sleep(0))
        # Fire-and-forget task registration to avoid slowing request proxy pathways
        task = asyncio.create_task(
            self._write_log(request_id, method, payload, status, duration_ms, exit_code, server_id)
        )
        return task

    async def get_metrics(self) -> Dict[str, int]:
        """Retrieves aggregation counts by status using the persistent connection."""
        metrics = {"SUCCESS": 0, "BLOCKED": 0, "TIMEOUT": 0, "SANITIZED": 0}
        if not self._db:
            return metrics
        try:
            rows = await _fetchall_sqlite(self._db, "SELECT status, COUNT(*) FROM logs GROUP BY status;")
            for status, count in rows:
                metrics[status] = count
        except Exception as e:
            print(f"Database metrics query failed: {e}", file=sys.stderr)
        return metrics

    async def get_logs(self, limit: int = 50) -> list:
        """Retrieves the last N logs from the database using the persistent connection."""
        if not self._db:
            return []
        try:
            self._db.row_factory = aiosqlite.Row
            rows = await _fetchall_sqlite(self._db,
                "SELECT id, timestamp, method, payload, status, duration_ms, exit_code, server_id FROM logs ORDER BY timestamp DESC LIMIT ?;",
                (limit,)
            )
            return [dict(row) for row in rows]
        except Exception as e:
            print(f"Database logs query failed: {e}", file=sys.stderr)
            return []

    async def _write_session_call(
        self,
        server_id: str,
        method: str,
        tool_name: Optional[str],
        outcome: str,
        timestamp: float,
        history_scope_id: Optional[str] = None,
        max_records: int = 100,
        semantic_role: Optional[str] = None,
    ):
        if not self._db:
            return
        try:
            await _await_sqlite(self._db.execute(
                """
                INSERT INTO session_history
                    (server_id, method, tool_name, outcome, timestamp, history_scope_id, semantic_role)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (server_id, method, tool_name, outcome, timestamp, history_scope_id or server_id, semantic_role)
            ))
            # Keep persisted history bounded as well as the in-memory view.
            # rowid works for both new and existing SQLite databases whose
            # session_history table predates an explicit primary key.
            limit = max(1, int(max_records))
            scope = history_scope_id or server_id
            await _await_sqlite(self._db.execute(
                """
                DELETE FROM session_history
                WHERE rowid IN (
                    SELECT rowid FROM session_history
                    WHERE history_scope_id = ?
                       OR (history_scope_id IS NULL AND server_id = ?)
                    ORDER BY timestamp DESC, rowid DESC
                    LIMIT -1 OFFSET ?
                );
                """,
                (scope, server_id, limit),
            ))
            await _await_sqlite(self._db.commit())
        except Exception as e:
            print(f"Async session history write failed: {e}", file=sys.stderr)

    def log_session_call(
        self,
        server_id: str,
        method: str,
        tool_name: Optional[str],
        outcome: str,
        history_scope_id: Optional[str] = None,
        max_records: int = 100,
        semantic_role: Optional[str] = None,
    ) -> Optional[asyncio.Task]:
        """Dispatches a session history log write to the event loop asynchronously."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # Handle synchronous contexts (like sync pytest benchmarks) where no loop is running
            if not self._initialized:
                return None
            try:
                # If the DB is fully initialized, execute the write on a temporary loop
                asyncio.run(self._write_session_call(
                    server_id, method, tool_name, outcome, time.time(), history_scope_id, max_records, semantic_role
                ))
            except Exception as e:
                print(f"Sync fallback session history write failed: {e}", file=sys.stderr)
            return None

        # Normal async path when an event loop is active
        if not self._initialized:
            return loop.create_task(asyncio.sleep(0))
        return loop.create_task(
            self._write_session_call(
                server_id, method, tool_name, outcome, time.time(), history_scope_id, max_records, semantic_role
            )
        )

    async def get_session_history(
        self, server_id: str, within_seconds: int, max_records: int = 100
    ) -> list:
        """Retrieves recent session history rows for restoration."""
        if not self._db:
            return []
        try:
            self._db.row_factory = aiosqlite.Row
            cutoff = time.time() - within_seconds
            rows = await _fetchall_sqlite(self._db,
                """
                SELECT server_id, method, tool_name, outcome, semantic_role, timestamp
                FROM session_history 
                WHERE (history_scope_id = ? OR (history_scope_id IS NULL AND server_id = ?))
                  AND timestamp > ?
                ORDER BY timestamp DESC, rowid DESC
                LIMIT ?;
                """,
                (server_id, server_id, cutoff, max(1, int(max_records)))
            )
            return [dict(row) for row in reversed(rows)]
        except Exception as e:
            print(f"Database session history query failed: {e}", file=sys.stderr)
            return []
