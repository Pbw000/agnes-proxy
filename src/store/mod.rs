//! SQLite persistence: gateway keys, upstream slots, request log and
//! Responses-API history.
//!
//! One connection behind a mutex; every call runs on the blocking pool via
//! [`Store::run`], so the async workers never touch SQLite directly. Writes
//! from the request path go through the single-writer actor ([`Writer`]) which
//! batches log rows and applies them in one transaction per flush.

pub mod model;

pub use model::{LogRow, ResponseRow, SlotRow, UserRow};

use crate::time::now_secs;
use parking_lot::Mutex;
use rusqlite::{Connection, params};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

pub struct Store {
    conn: Mutex<Connection>,
    keep_rows: i64,
    resp_keep: i64,
    resp_ttl: i64,
    log_batches: AtomicU64,
    resp_writes: AtomicU64,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("open database {path}")]
    Open {
        path: PathBuf,
        #[source]
        source: rusqlite::Error,
    },
    #[error("sqlite error")]
    Sql(#[from] rusqlite::Error),
    #[error("blocking database task failed")]
    Join,
}

impl Store {
    pub fn open(
        path: &str,
        keep_rows: i64,
        resp_keep: i64,
        resp_ttl: i64,
    ) -> Result<Arc<Self>, StoreError> {
        let conn = Connection::open(path).map_err(|source| StoreError::Open {
            path: PathBuf::from(path),
            source,
        })?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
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
        )?;
        // Databases created before the per-key RPM cap existed.
        let _ = conn.execute(
            "ALTER TABLE users ADD COLUMN rpm_limit INTEGER NOT NULL DEFAULT 0",
            [],
        );
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            keep_rows: keep_rows.max(1000),
            resp_keep: resp_keep.max(100),
            resp_ttl,
            log_batches: AtomicU64::new(0),
            resp_writes: AtomicU64::new(0),
        }))
    }

    /// Run `f` on the blocking pool with the shared connection available.
    pub async fn run<T, F>(self: &Arc<Self>, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&Self) -> Result<T, StoreError> + Send + 'static,
    {
        let me = self.clone();
        tokio::task::spawn_blocking(move || f(&me))
            .await
            .map_err(|_| StoreError::Join)?
    }

    // ---- gateway keys --------------------------------------------------

    pub fn create_user(
        &self,
        name: &str,
        key: &str,
        key_hash: &str,
        note: &str,
        rpm_limit: u32,
    ) -> Result<i64, StoreError> {
        let prefix: String = key.chars().take(14).collect();
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO users(name, key_prefix, key_hash, enabled, created_at, note, rpm_limit) \
             VALUES (?1, ?2, ?3, 1, ?4, ?5, ?6)",
            params![
                name,
                format!("{prefix}…"),
                key_hash,
                now_secs() as i64,
                note,
                rpm_limit
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_users(&self) -> Result<Vec<UserRow>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, name, key_prefix, key_hash, enabled, created_at, note, rpm_limit \
             FROM users ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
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
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn delete_user(&self, id: i64) -> Result<(), StoreError> {
        self.conn
            .lock()
            .execute("DELETE FROM users WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn set_user_note(&self, id: i64, note: &str) -> Result<(), StoreError> {
        self.conn.lock().execute(
            "UPDATE users SET note = ?1 WHERE id = ?2",
            params![note, id],
        )?;
        Ok(())
    }

    pub fn set_user_rpm(&self, id: i64, rpm_limit: u32) -> Result<(), StoreError> {
        self.conn.lock().execute(
            "UPDATE users SET rpm_limit = ?1 WHERE id = ?2",
            params![rpm_limit, id],
        )?;
        Ok(())
    }

    pub fn set_user_enabled(&self, id: i64, enabled: bool) -> Result<(), StoreError> {
        self.conn.lock().execute(
            "UPDATE users SET enabled = ?1 WHERE id = ?2",
            params![enabled as i64, id],
        )?;
        Ok(())
    }

    // ---- request log ---------------------------------------------------

    pub fn insert_logs(&self, rows: &[LogRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock();
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO request_log(ts, user, path, model, slot, probe, status, latency_ms, err) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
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
                ])?;
            }
        }
        tx.commit()?;

        let n = self.log_batches.fetch_add(1, Ordering::Relaxed) + 1;
        if n.is_multiple_of(50) {
            conn.execute(
                "DELETE FROM request_log WHERE id <= \
                 (SELECT id FROM request_log ORDER BY id DESC LIMIT 1 OFFSET ?1)",
                params![self.keep_rows],
            )?;
        }
        Ok(())
    }

    pub fn recent_logs(&self, limit: i64) -> Result<Vec<LogRow>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT ts, user, path, model, slot, probe, status, latency_ms, err \
             FROM request_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.clamp(1, 1000)], |r| {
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
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    // ---- upstream slots ------------------------------------------------

    pub fn list_slots(&self) -> Result<Vec<SlotRow>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, name, key_enc, enabled, created_at, note FROM slots ORDER BY id",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(SlotRow {
                id: r.get(0)?,
                name: r.get(1)?,
                key_enc: r.get(2)?,
                enabled: r.get::<_, i64>(3)? != 0,
                created_at: r.get(4)?,
                note: r.get(5)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn insert_slot(
        &self,
        name: &str,
        key_enc: &str,
        key_tail: &str,
        enabled: bool,
        note: &str,
    ) -> Result<i64, StoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO slots(name, key_enc, key_tail, enabled, created_at, note) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                name,
                key_enc,
                key_tail,
                enabled as i64,
                now_secs() as i64,
                note
            ],
        )?;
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
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        if let Some(n) = name {
            conn.execute("UPDATE slots SET name = ?1 WHERE id = ?2", params![n, id])?;
        }
        if let Some(k) = key_enc {
            conn.execute(
                "UPDATE slots SET key_enc = ?1 WHERE id = ?2",
                params![k, id],
            )?;
        }
        if let Some(t) = key_tail {
            conn.execute(
                "UPDATE slots SET key_tail = ?1 WHERE id = ?2",
                params![t, id],
            )?;
        }
        if let Some(e) = enabled {
            conn.execute(
                "UPDATE slots SET enabled = ?1 WHERE id = ?2",
                params![e as i64, id],
            )?;
        }
        if let Some(n) = note {
            conn.execute("UPDATE slots SET note = ?1 WHERE id = ?2", params![n, id])?;
        }
        Ok(())
    }

    pub fn delete_slot(&self, id: i64) -> Result<(), StoreError> {
        self.conn
            .lock()
            .execute("DELETE FROM slots WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn count_slots(&self) -> Result<i64, StoreError> {
        self.conn
            .lock()
            .query_row("SELECT COUNT(*) FROM slots", [], |r| r.get(0))
            .map_err(StoreError::from)
    }

    // ---- Responses-API history -----------------------------------------

    pub fn insert_response(&self, r: &ResponseRow) -> Result<(), StoreError> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO responses(id, created_at, user_id, prev_id, model, items, \
             output_items, meta, status, incomplete, usage) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11) \
             ON CONFLICT(id) DO UPDATE SET status = excluded.status, \
             incomplete = excluded.incomplete, usage = excluded.usage",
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
        )?;
        let n = self.resp_writes.fetch_add(1, Ordering::Relaxed) + 1;
        if n.is_multiple_of(64) {
            conn.execute(
                "DELETE FROM responses WHERE id IN (SELECT id FROM responses \
                 ORDER BY created_at DESC LIMIT -1 OFFSET ?1)",
                params![self.resp_keep],
            )?;
            if self.resp_ttl > 0 {
                let cutoff = now_secs() as i64 - self.resp_ttl;
                conn.execute(
                    "DELETE FROM responses WHERE created_at < ?1",
                    params![cutoff],
                )?;
            }
        }
        Ok(())
    }

    pub fn get_response(&self, id: &str) -> Result<Option<ResponseRow>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, created_at, user_id, prev_id, model, items, output_items, meta, \
             status, incomplete, usage FROM responses WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        let Some(r) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(ResponseRow {
            id: r.get(0)?,
            created_at: r.get(1)?,
            user_id: r.get(2)?,
            prev_id: r.get(3)?,
            model: r.get(4)?,
            items: r.get(5)?,
            output_items: r.get(6)?,
            meta: r.get(7)?,
            status: r.get(8)?,
            incomplete: r.get(9)?,
            usage: r.get(10)?,
        }))
    }

    /// Returns true when a row owned by `user_id` was deleted.
    pub fn delete_response(&self, id: &str, user_id: i64) -> Result<bool, StoreError> {
        let n = self.conn.lock().execute(
            "DELETE FROM responses WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
        )?;
        Ok(n > 0)
    }

    // ---- settings ------------------------------------------------------

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT v FROM settings WHERE k = ?1")?;
        let mut rows = stmt.query(params![key])?;
        match rows.next()? {
            Some(r) => Ok(Some(r.get(0)?)),
            None => Ok(None),
        }
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.conn.lock().execute(
            "INSERT INTO settings(k, v) VALUES (?1, ?2) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
            params![key, value],
        )?;
        Ok(())
    }
}

/// Write jobs handled by the single-writer actor.
enum Job {
    Log(LogRow),
    Response(ResponseRow),
}

/// Handle to the background writer. Cloning the sender is cheap and
/// lock-free; the receiving thread owns the connection for writes.
#[derive(Clone)]
pub struct Writer {
    tx: std::sync::mpsc::Sender<Job>,
}

impl Writer {
    /// Start the writer thread. It exits when every [`Writer`] handle is
    /// dropped, after flushing buffered rows.
    pub fn spawn(store: Arc<Store>) -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("store-writer".into())
            .spawn(move || writer_loop(store, rx))
            .expect("spawn store writer");
        Self { tx }
    }

    pub fn log(&self, row: LogRow) {
        if self.tx.send(Job::Log(row)).is_err() {
            tracing::error!("store writer is gone; log row dropped");
        }
    }

    pub fn response(&self, row: ResponseRow) {
        if self.tx.send(Job::Response(row)).is_err() {
            tracing::error!("store writer is gone; response row dropped");
        }
    }
}

fn writer_loop(store: Arc<Store>, rx: Receiver<Job>) {
    let mut buf: Vec<LogRow> = Vec::with_capacity(256);
    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(job) => {
                dispatch(&store, job, &mut buf);
                while let Ok(job) = rx.try_recv() {
                    dispatch(&store, job, &mut buf);
                }
                if buf.len() >= 256 {
                    flush_logs(&store, &mut buf);
                }
            }
            Err(RecvTimeoutError::Timeout) => flush_logs(&store, &mut buf),
            Err(RecvTimeoutError::Disconnected) => {
                flush_logs(&store, &mut buf);
                return;
            }
        }
    }
}

fn dispatch(store: &Store, job: Job, buf: &mut Vec<LogRow>) {
    match job {
        Job::Log(row) => buf.push(row),
        Job::Response(row) => {
            if let Err(e) = store.insert_response(&row) {
                tracing::warn!(error = %e, "responses history write failed");
            }
        }
    }
}

fn flush_logs(store: &Store, buf: &mut Vec<LogRow>) {
    if buf.is_empty() {
        return;
    }
    if let Err(e) = store.insert_logs(buf) {
        tracing::warn!(error = %e, "request log write failed");
    }
    buf.clear();
}
