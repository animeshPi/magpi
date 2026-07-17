import time

from psycopg_pool import ConnectionPool

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    first_seen BIGINT NOT NULL,
    last_seen BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id BIGSERIAL PRIMARY KEY,
    agent_id TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    pid INTEGER NOT NULL,
    ppid INTEGER NOT NULL,
    uid INTEGER NOT NULL,
    comm TEXT NOT NULL,
    filename TEXT NOT NULL,
    timestamp_ns BIGINT NOT NULL,
    received_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_agent ON alerts(agent_id);
CREATE INDEX IF NOT EXISTS idx_alerts_received_at ON alerts(received_at);

CREATE TABLE IF NOT EXISTS command_results (
    id BIGSERIAL PRIMARY KEY,
    agent_id TEXT NOT NULL,
    command_id TEXT NOT NULL,
    status TEXT NOT NULL,
    error TEXT,
    completed_at BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_command_results_agent ON command_results(agent_id);
"""

_pool: ConnectionPool | None = None


def init_pool(conninfo: str) -> None:
    global _pool
    _pool = ConnectionPool(conninfo, min_size=1, max_size=10, open=True)
    with _pool.connection() as conn:
        conn.execute(SCHEMA)
        conn.commit()


def upsert_agent(agent_id: str, hostname: str) -> None:
    now = int(time.time())
    with _pool.connection() as conn:
        conn.execute(
            """
            INSERT INTO agents (agent_id, hostname, first_seen, last_seen)
            VALUES (%s, %s, %s, %s)
            ON CONFLICT (agent_id)
            DO UPDATE SET hostname = EXCLUDED.hostname, last_seen = EXCLUDED.last_seen
            """,
            (agent_id, hostname, now, now),
        )
        conn.commit()


def insert_alert(alert) -> None:
    with _pool.connection() as conn:
        conn.execute(
            """
            INSERT INTO alerts
                (agent_id, rule, severity, message, pid, ppid, uid, comm, filename, timestamp_ns, received_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (
                alert.agent_id,
                alert.rule,
                alert.severity,
                alert.message,
                alert.pid,
                alert.ppid,
                alert.uid,
                alert.comm,
                alert.filename,
                alert.timestamp_ns,
                int(time.time()),
            ),
        )
        conn.commit()


def insert_command_result(agent_id: str, result) -> None:
    with _pool.connection() as conn:
        conn.execute(
            """
            INSERT INTO command_results (agent_id, command_id, status, error, completed_at)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (
                agent_id,
                result.command_id,
                "SUCCESS" if result.status == 0 else "FAILED",
                result.error,
                result.completed_at,
            ),
        )
        conn.commit()
