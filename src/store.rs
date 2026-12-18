//! SQLite persistence: local users + request log. One connection guarded by a
//! mutex; all writes happen on a single background task (batched).

use parking_lot::Mutex;
use rusqlite::{Connection, params};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub struct Store {
    conn: Mutex<Connection>,
    keep_rows: i64,
    /// Max stored Responses-API conversations kept (oldest pruned).
    resp_keep: i64,
    /// Max age of a stored response in seconds (0 = keep by count only).
    resp_ttl: i64,
    writes: AtomicU64,
    resp_writes: AtomicU64,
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
    /// 0 = unlimited
    pub rpm_limit: u32,
}

#[derive(Debug, Clone)]
pub struct SlotRow {
    pub id: i64,
    pub name: String,
    pub key_enc: String,
    pub enabled: bool,
    pub created_at: i64,
    pub note: String,
}

/// One stored Responses-API turn: the whole item list (input + output) is
/// denormalised so `previous_response_id` resolution is a single row read.
#[derive(Debug, Clone)]
pub struct ResponseRow {
    pub id: String,
    pub created_at: i64,
    pub user_id: i64,
    pub prev_id: Option<String>,
    pub model: String,
    /// JSON array: full item list for the next turn.
    pub items: String,
    /// JSON array: this turn's output items.
    pub output_items: String,
    /// JSON object: request echo fields (instructions/tools/temperature/...).
    pub meta: String,
    pub status: String,
    /// JSON object: `incomplete_details` (null when completed).
    pub incomplete: String,
    /// JSON object: usage.
    pub usage: String,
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
    pub fn open_with(
        path: &str,
        keep_rows: i64,
        resp_keep: i64,
        resp_ttl: i64,
    ) -> Result<Arc<Self>, String> {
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
            CREATE TABLE IF NOT EXISTS slots (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                key_enc TEXT NOT NULL,
                key_tail TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL,
                note TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS settings (
                k TEXT PRIMARY KEY,
                v TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS responses (
                id TEXT PRIMARY KEY,
                created_at INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                prev_id TEXT,
                model TEXT NOT NULL,
                items TEXT NOT NULL,
                output_items TEXT NOT NULL,
                meta TEXT NOT NULL,
                status TEXT NOT NULL,
                incomplete TEXT NOT NULL DEFAULT 'null',
                usage TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_resp_created ON responses(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_resp_user ON responses(user_id, created_at DESC);
            "#,
        )
        .map_err(|e| e.to_string())?;
        // Migration for databases created before the RPM cap existed.
        let _ = conn.execute(
            "ALTER TABLE users ADD COLUMN rpm_limit INTEGER NOT NULL DEFAULT 0",
            [],
        );
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            keep_rows: keep_rows.max(1000),
            resp_keep: resp_keep.max(100),
            resp_ttl,
            writes: AtomicU64::new(0),
            resp_writes: AtomicU64::new(0),
        }))
    }

    pub fn create_user(
        &self,
        name: &str,
        key: &str,
        key_hash: &str,
        note: &str,
        rpm_limit: u32,
    ) -> Result<i64, String> {
        let prefix: String = key.chars().take(14).collect();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO users(name, key_prefix, key_hash, enabled, created_at, note, rpm_limit) VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6)",
            params![name, format!("{prefix}…"), key_hash, crate::state::now_secs() as i64, note, rpm_limit],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_users(&self) -> Result<Vec<UserRow>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT id, name, key_prefix, key_hash, enabled, created_at, note, rpm_limit FROM users ORDER BY id")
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
                    rpm_limit: r.get::<_, i64>(7)? as u32,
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

    pub fn set_user_note(&self, id: i64, note: &str) -> Result<(), String> {
        self.conn
            .lock()
            .execute(
                "UPDATE users SET note = ?1 WHERE id = ?2",
                params![note, id],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn set_user_rpm(&self, id: i64, rpm_limit: u32) -> Result<(), String> {
        self.conn
            .lock()
            .execute(
                "UPDATE users SET rpm_limit = ?1 WHERE id = ?2",
                params![rpm_limit, id],
            )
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

    // ---- Responses-API history ----------------------------------------
    pub fn insert_response(&self, r: &ResponseRow) -> Result<(), String> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO responses(id, created_at, user_id, prev_id, model, items, output_items, meta, status, incomplete, usage) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
             ON CONFLICT(id) DO UPDATE SET status = excluded.status, incomplete = excluded.incomplete, usage = excluded.usage",
            params![
                r.id,
                r.created_at,
                r.user_id,
                r.prev_id,
                r.model,
                r.items,
                r.output_items,
                r.meta,
                r.status,
                r.incomplete,
                r.usage
            ],
        )
        .map_err(|e| e.to_string())?;
        let n = self.resp_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if n % 64 == 0 {
            let _ = conn.execute(
                "DELETE FROM responses WHERE id IN (
                     SELECT id FROM responses ORDER BY created_at DESC LIMIT -1 OFFSET ?1
                 )",
                params![self.resp_keep],
            );
            if self.resp_ttl > 0 {
                let cutoff = crate::state::now_secs() as i64 - self.resp_ttl;
                let _ = conn.execute(
                    "DELETE FROM responses WHERE created_at < ?1",
                    params![cutoff],
                );
            }
        }
        Ok(())
    }

    pub fn get_response(&self, id: &str) -> Result<Option<ResponseRow>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare(
                "SELECT id, created_at, user_id, prev_id, model, items, output_items, meta, status, incomplete, usage \
                 FROM responses WHERE id = ?1",
            )
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![id]).map_err(|e| e.to_string())?;
        match rows.next().map_err(|e| e.to_string())? {
            Some(r) => {
                let row = ResponseRow {
                    id: r.get(0).map_err(|e| e.to_string())?,
                    created_at: r.get(1).map_err(|e| e.to_string())?,
                    user_id: r.get(2).map_err(|e| e.to_string())?,
                    prev_id: r.get(3).map_err(|e| e.to_string())?,
                    model: r.get(4).map_err(|e| e.to_string())?,
                    items: r.get(5).map_err(|e| e.to_string())?,
                    output_items: r.get(6).map_err(|e| e.to_string())?,
                    meta: r.get(7).map_err(|e| e.to_string())?,
                    status: r.get(8).map_err(|e| e.to_string())?,
                    incomplete: r.get(9).map_err(|e| e.to_string())?,
                    usage: r.get(10).map_err(|e| e.to_string())?,
                };
                Ok(Some(row))
            }
            None => Ok(None),
        }
    }

    /// Returns true when a row owned by `user_id` was deleted.
    pub fn delete_response(&self, id: &str, user_id: i64) -> Result<bool, String> {
        self.conn
            .lock()
            .execute(
                "DELETE FROM responses WHERE id = ?1 AND user_id = ?2",
                params![id, user_id],
            )
            .map(|n| n > 0)
            .map_err(|e| e.to_string())
    }

    // ---- settings -----------------------------------------------------
    pub fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT v FROM settings WHERE k = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(params![key]).map_err(|e| e.to_string())?;
        match rows.next().map_err(|e| e.to_string())? {
            Some(r) => Ok(Some(r.get::<_, String>(0).map_err(|e| e.to_string())?)),
            None => Ok(None),
        }
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn
            .lock()
            .execute(
                "INSERT INTO settings(k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                params![key, value],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    // ---- upstream slots ------------------------------------------------
    pub fn list_slots(&self) -> Result<Vec<SlotRow>, String> {
        let conn = self.conn.lock();
        let mut stmt = conn
            .prepare("SELECT id, name, key_enc, enabled, created_at, note FROM slots ORDER BY id")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(SlotRow {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    key_enc: r.get(2)?,
                    enabled: r.get::<_, i64>(3)? != 0,
                    created_at: r.get(4)?,
                    note: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    pub fn insert_slot(
        &self,
        name: &str,
        key_enc: &str,
        key_tail: &str,
        enabled: bool,
        note: &str,
    ) -> Result<i64, String> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO slots(name, key_enc, key_tail, enabled, created_at, note) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![name, key_enc, key_tail, enabled as i64, crate::state::now_secs() as i64, note],
        )
        .map_err(|e| e.to_string())?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_slot(
        &self,
        id: i64,
        name: Option<&str>,
        key_enc: Option<&str>,
        key_tail: Option<&str>,
        enabled: Option<bool>,
        note: Option<&str>,
    ) -> Result<(), String> {
        let conn = self.conn.lock();
        if let Some(n) = name {
            conn.execute("UPDATE slots SET name = ?1 WHERE id = ?2", params![n, id])
                .map_err(|e| e.to_string())?;
        }
        if let Some(k) = key_enc {
            conn.execute(
                "UPDATE slots SET key_enc = ?1 WHERE id = ?2",
                params![k, id],
            )
            .map_err(|e| e.to_string())?;
        }
        if let Some(t) = key_tail {
            conn.execute(
                "UPDATE slots SET key_tail = ?1 WHERE id = ?2",
                params![t, id],
            )
            .map_err(|e| e.to_string())?;
        }
        if let Some(e) = enabled {
            conn.execute(
                "UPDATE slots SET enabled = ?1 WHERE id = ?2",
                params![e as i64, id],
            )
            .map_err(|e| e.to_string())?;
        }
        if let Some(n) = note {
            conn.execute("UPDATE slots SET note = ?1 WHERE id = ?2", params![n, id])
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn delete_slot(&self, id: i64) -> Result<(), String> {
        self.conn
            .lock()
            .execute("DELETE FROM slots WHERE id = ?1", params![id])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn count_slots(&self) -> Result<i64, String> {
        self.conn
            .lock()
            .query_row("SELECT COUNT(*) FROM slots", [], |r| r.get(0))
            .map_err(|e| e.to_string())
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
