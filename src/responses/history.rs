//! Local conversation history for the Responses API.
//!
//! Each turn stores the *whole* item list (everything before it + this turn's
//! output) as raw JSON, so resolving `previous_response_id` is a single row
//! read — no chain walk, no second upstream round trip. A sharded in-memory
//! cache sits in front of SQLite; the database is the source of truth.

use super::images::splice_items;
use super::output::{IncompleteDetails, Meta, OutputItem, RespStatus, ResponseObject, Usage};
use crate::app::AppState;
use crate::error::ApiError;
use crate::store::{ResponseRow, StoreError};
use crate::users::User;
use parking_lot::Mutex;
use serde_json::value::RawValue;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

/// Cache shards; power of two so the index is a mask.
const SHARDS: usize = 16;

/// One stored turn.
#[derive(Clone)]
pub struct Stored {
    pub id: String,
    pub created_at: u64,
    pub user_id: i64,
    pub prev_id: Option<String>,
    pub model: String,
    /// Whole item list, raw JSON.
    pub items_json: Arc<String>,
    pub output: Vec<OutputItem>,
    pub meta: Meta,
    pub status: RespStatus,
    pub incomplete: Option<IncompleteDetails>,
    pub usage: Option<Usage>,
}

impl Stored {
    pub fn items(&self) -> Vec<&RawValue> {
        serde_json::from_str(&self.items_json).unwrap_or_default()
    }

    pub fn to_object(&self) -> ResponseObject {
        super::output::object_from_stored(
            self.id.clone(),
            self.created_at,
            self.model.clone(),
            self.prev_id.clone(),
            self.meta.clone(),
            self.status,
            self.output.clone(),
            self.usage.clone(),
            self.incomplete.clone(),
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HistoryError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("stored response {id} has an invalid {field} field")]
    Corrupt { id: String, field: &'static str },
}

/// Bounded hot cache in front of SQLite. FIFO per shard; an eviction costs one
/// row read.
pub struct RespCache {
    shards: Box<[Mutex<Shard>]>,
    cap_per_shard: usize,
}

#[derive(Default)]
struct Shard {
    map: HashMap<String, Arc<Stored>>,
    order: VecDeque<String>,
}

impl RespCache {
    pub fn new(cap: usize) -> Self {
        let cap_per_shard = if cap == 0 { 0 } else { (cap / SHARDS).max(1) };
        let shards = (0..SHARDS)
            .map(|_| Mutex::new(Shard::default()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            cap_per_shard,
        }
    }

    #[inline]
    fn shard(&self, id: &str) -> &Mutex<Shard> {
        let h = crate::slots::fnv1a64(id.as_bytes());
        &self.shards[(h as usize) & (SHARDS - 1)]
    }

    pub fn get(&self, id: &str) -> Option<Arc<Stored>> {
        self.shard(id).lock().map.get(id).cloned()
    }

    pub fn put(&self, stored: Arc<Stored>) {
        if self.cap_per_shard == 0 {
            return;
        }
        let mut shard = self.shard(&stored.id).lock();
        let id = stored.id.clone();
        if shard.map.insert(id.clone(), stored).is_none() {
            shard.order.push_back(id);
            while shard.order.len() > self.cap_per_shard {
                if let Some(old) = shard.order.pop_front() {
                    shard.map.remove(&old);
                }
            }
        }
    }

    pub fn remove(&self, id: &str) {
        let mut shard = self.shard(id).lock();
        if shard.map.remove(id).is_some() {
            shard.order.retain(|x| x != id);
        }
    }
}

/// Load a stored turn, honouring tenant isolation.
pub async fn load(
    st: &AppState,
    user: &User,
    id: &str,
) -> Result<Option<Arc<Stored>>, HistoryError> {
    if let Some(stored) = st.history_cache.get(id) {
        return Ok((stored.user_id == user.id).then_some(stored));
    }
    let key = id.to_string();
    let row = st
        .store
        .run(move |s| s.get_response(&key))
        .await
        .map_err(HistoryError::Store)?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.user_id != user.id {
        return Ok(None);
    }
    let stored = Arc::new(decode_row(&row)?);
    st.history_cache.put(stored.clone());
    Ok(Some(stored))
}

fn decode_row(row: &ResponseRow) -> Result<Stored, HistoryError> {
    let corrupt = |field| HistoryError::Corrupt {
        id: row.id.clone(),
        field,
    };
    let output: Vec<OutputItem> =
        serde_json::from_str(&row.output_items).map_err(|_| corrupt("output_items"))?;
    let meta: Meta = serde_json::from_str(&row.meta).map_err(|_| corrupt("meta"))?;
    let status = RespStatus::parse(&row.status).ok_or_else(|| corrupt("status"))?;
    let incomplete: Option<IncompleteDetails> =
        serde_json::from_str(&row.incomplete).map_err(|_| corrupt("incomplete"))?;
    let usage: Option<Usage> = serde_json::from_str(&row.usage).map_err(|_| corrupt("usage"))?;
    Ok(Stored {
        id: row.id.clone(),
        created_at: row.created_at as u64,
        user_id: row.user_id,
        prev_id: row.prev_id.clone(),
        model: row.model.clone(),
        items_json: Arc::new(row.items.clone()),
        output,
        meta,
        status,
        incomplete,
        usage,
    })
}

/// Persist one finished turn: cache first (a client that chains immediately
/// must not race SQLite), then enqueue the row for the writer thread.
pub fn persist(st: &AppState, user: &User, r: &ResponseObject, items_json: Arc<String>) {
    let full = if r.output.is_empty() {
        items_json
    } else {
        let output = serde_json::to_string(&r.output).unwrap_or_else(|_| "[]".into());
        Arc::new(splice_items(&items_json, &output))
    };
    let stored = Arc::new(Stored {
        id: r.id.clone(),
        created_at: r.created_at,
        user_id: user.id,
        prev_id: r.previous_response_id.clone(),
        model: r.model.clone(),
        items_json: full.clone(),
        output: r.output.clone(),
        meta: Meta {
            instructions: r.instructions.clone(),
            max_output_tokens: r.max_output_tokens,
            parallel_tool_calls: r.parallel_tool_calls,
            temperature: r.temperature,
            top_p: r.top_p,
            text: r.text.clone(),
            tool_choice: r.tool_choice.clone(),
            tools: r.tools.clone(),
            truncation: r.truncation.clone(),
            metadata: r.metadata.clone(),
            user: r.user.clone(),
            store: r.store,
            reasoning: r.reasoning.clone(),
        },
        status: r.status,
        incomplete: r.incomplete_details.clone(),
        usage: r.usage.clone(),
    });
    st.history_cache.put(stored.clone());
    let row = ResponseRow {
        id: stored.id.clone(),
        created_at: r.created_at as i64,
        user_id: stored.user_id,
        prev_id: stored.prev_id.clone(),
        model: stored.model.clone(),
        items: (*stored.items_json).clone(),
        output_items: serde_json::to_string(&stored.output).unwrap_or_else(|_| "[]".into()),
        meta: serde_json::to_string(&stored.meta).unwrap_or_else(|_| "{}".into()),
        status: stored.status.as_str().to_string(),
        incomplete: serde_json::to_string(&stored.incomplete).unwrap_or_else(|_| "null".into()),
        usage: serde_json::to_string(&stored.usage).unwrap_or_else(|_| "null".into()),
    };
    st.writer.response(row);
}

/// Map a history failure onto the request-level error type.
impl From<HistoryError> for ApiError {
    fn from(e: HistoryError) -> Self {
        ApiError::History(e)
    }
}
