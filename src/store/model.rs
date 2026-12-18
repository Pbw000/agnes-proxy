//! Row types exchanged between the store and its callers.

/// One gateway key row (`users`).
#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: i64,
    pub name: String,
    pub key_prefix: String,
    pub key_hash: String,
    pub enabled: bool,
    pub created_at: i64,
    pub note: String,
    /// 0 = unlimited.
    pub rpm_limit: u32,
}

/// One upstream key row (`slots`); the key itself is sealed.
#[derive(Debug, Clone)]
pub struct SlotRow {
    pub id: i64,
    pub name: String,
    pub key_enc: String,
    pub enabled: bool,
    pub created_at: i64,
    pub note: String,
}

/// One stored Responses-API turn. `items` is the whole item list (input +
/// output) so `previous_response_id` resolves in a single row read.
#[derive(Debug, Clone)]
pub struct ResponseRow {
    pub id: String,
    pub created_at: i64,
    pub user_id: i64,
    pub prev_id: Option<String>,
    pub model: String,
    pub items: String,
    pub output_items: String,
    pub meta: String,
    pub status: String,
    pub incomplete: String,
    pub usage: String,
}

/// One request-log row.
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
