use magpi_common::ProcessEvent;
use rusqlite::{params, Connection};

use crate::detection::Alert;

pub fn init_db(path: &str) -> rusqlite::Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS process_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pid INTEGER NOT NULL,
            ppid INTEGER NOT NULL,
            uid INTEGER NOT NULL,
            gid INTEGER NOT NULL,
            comm TEXT NOT NULL,
            filename TEXT NOT NULL,
            timestamp_ns INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_process_events_pid ON process_events(pid);
         CREATE INDEX IF NOT EXISTS idx_process_events_timestamp ON process_events(timestamp_ns);
         CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            pid INTEGER NOT NULL,
            ppid INTEGER NOT NULL,
            uid INTEGER NOT NULL,
            comm TEXT NOT NULL,
            filename TEXT NOT NULL,
            timestamp_ns INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);",
    )?;
    Ok(conn)
}

pub fn insert_events_batch(
    conn: &mut Connection,
    events: &[(String, String, ProcessEvent)],
) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    {
        let mut stmt = tx.prepare(
            "INSERT INTO process_events (pid, ppid, uid, gid, comm, filename, timestamp_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for (comm, filename, event) in events {
            stmt.execute(params![
                event.pid, event.ppid, event.uid, event.gid,
                comm, filename, event.timestamp_ns as i64,
            ])?;
        }
    }
    tx.commit()
}

pub fn insert_alert(conn: &Connection, alert: &Alert) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO alerts (rule, severity, message, pid, ppid, uid, comm, filename, timestamp_ns)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            alert.rule,
            alert.severity.as_str(),
            alert.message,
            alert.pid,
            alert.ppid,
            alert.uid,
            alert.comm,
            alert.filename,
            alert.timestamp_ns as i64,
        ],
    )?;
    Ok(())
}
