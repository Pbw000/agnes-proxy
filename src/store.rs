//! SQLite persistence: local users + request log. One connection guarded by a
//! mutex; all writes happen on a single background task (batched).

use parking_lot::Mutex;
use rusqlite::{Connection, params};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct Store {
    conn: Mutex<Connection>,
    keep_rows: i64,
    writes: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: i64,
    pub name: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub enabled: bool,
    pub created_at: i64,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct LogRow {
    pub ts: i64,
    pub user: String,
    pub path: String,
    pub model: String,
    pub slot: String,
    pub probe: u32,
    pub status: u16,
    pub latency_ms: u64,
    pub err: String,
}

impl Store {
    pub fn open(path: &str, keep_rows: i64) -> Result<Arc<Self>, String> {
        let conn = Connection::open(path).map_err(|e| format!("open db {path}: {e}"))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| e.to_string())?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| e.to_string())?;
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                key_prefix TEXT NOT NULL,
                key_hash TEXT NOT NULL UNIQUE,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                note TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS request_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                user TEXT NOT NULL,
                path TEXT NOT NULL,
                model TEXT NOT NULL,
                slot TEXT NOT NULL,
                probe INTEGER NOT NULL,
                status INTEGER NOT NULL,
                latency_ms INTEGER NOT NULL,
                err TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_log_ts ON request_log(ts DESC);
            "#,
        )
        .map_err(|e| e.to_string())?;
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            keep_rows: keep_rows.max(1000),
            writes: AtomicU64::new(0),
        }))
    }

    pub fn create_user(
        &self,
        name: &str,
        key: &str,
        key_hash: &str,
        note: &str,
    ) -> Result<i64, String> {
        let prefix: String = key.chars().take(14).collect();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO users(name, key_prefix, key_hash, enabled, created_at, note) VALUES (?1, ?2, ?3, 1, ?4, ?5)",
            params![name, format!("{prefix}…"), key_hash, crate::state::now_secs() as i64, note],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_users(&self) -> Result<Vec<UserRow>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT id, name, key_prefix, key_hash, enabled, created_at, note FROM users ORDER BY id")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(UserRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    key_prefix: r.get(2)?,
                    key_hash: r.get(3)?,
                    enabled: r.get::<_, i64>(4)? != 0,
                    created_at: r.get(5)?,
                    note: r.get(6)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    pub fn delete_user(&self, id: i64) -> Result<(), String> {
        self.conn
            .lock()
            .execute("DELETE FROM users WHERE id = ?1", params![id])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn set_user_enabled(&self, id: i64, enabled: bool) -> Result<(), String> {
        self.conn
            .lock()
            .execute(
                "UPDATE users SET enabled = ?1 WHERE id = ?2",
                params![enabled as i64, id],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn insert_logs(&self, rows: &[LogRow]) -> Result<(), String> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction().map_err(|e| e.to_string())?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO request_log(ts, user, path, model, slot, probe, status, latency_ms, err) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                )
                .map_err(|e| e.to_string())?;
            for r in rows {
                stmt.execute(params![
                    r.ts,
                    r.user,
                    r.path,
                    r.model,
                    r.slot,
                    r.probe as i64,
                    r.status,
                    r.latency_ms as i64,
                    r.err
                ])
                .map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())?;

        let n = self.writes.fetch_add(1, Ordering::Relaxed) + 1;
        if n % 50 == 0 {
            let _ = conn.execute(
                "DELETE FROM request_log WHERE id <= (SELECT id FROM request_log ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                params![self.keep_rows],
            );
        }
        Ok(())
    }

    pub fn recent_logs(&self, limit: i64) -> Result<Vec<LogRow>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT ts, user, path, model, slot, probe, status, latency_ms, err \
                 FROM request_log ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![limit.clamp(1, 1000)], |r| {
                Ok(LogRow {
                    ts: r.get(0)?,
                    user: r.get(1)?,
                    path: r.get(2)?,
                    model: r.get(3)?,
                    slot: r.get(4)?,
                    probe: r.get::<_, i64>(5)? as u32,
                    status: r.get::<_, i64>(6)? as u16,
                    latency_ms: r.get::<_, i64>(7)? as u64,
                    err: r.get(8)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }
}
