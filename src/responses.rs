//! OpenAI Responses API (`/v1/responses`) implemented **on top of** the
//! upstream chat/completions endpoint.
//!
//! Why translate instead of forwarding `/v1/responses` upstream?
//!
//! * Conversation state (`previous_response_id`) is kept locally: resolving a
//!   chain is one cache hit (or one SQLite row) instead of a second upstream
//!   round trip, so multi-turn clients pay no history-replay latency.
//! * Any provider that speaks chat/completions can back the endpoint.
//! * The translated request goes through the same slot hash / probe / marking
//!   loop as `/v1/chat/completions` ([`crate::proxy::forward`]), so a
//!   conversation stays pinned to one upstream account across both surfaces
//!   (the seed is the *first* user message of the conversation).
//!
//! Supported surface:
//!
//! ```text
//! POST   /v1/responses                    create (stream | non-stream)
//! GET    /v1/responses/{id}               read a stored response
//! GET    /v1/responses/{id}/input_items   full item list (input + output)
//! DELETE /v1/responses/{id}               drop a stored response
//! ```
//!
//! Request fields that map onto chat/completions: `model`, `instructions`,
//! `input`, `tools` (function only), `tool_choice`, `temperature`, `top_p`,
//! `max_output_tokens`, `parallel_tool_calls`, `user`, `text.format`,
//! `stream`, `store`, `previous_response_id`. Everything else is echoed back
//! and otherwise ignored.

use crate::proxy;
use crate::sse::SseReader;
use crate::state::{AppState, User, now_secs};
use axum::Json;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::stream;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::sync::mpsc;

// ---------------------------------------------------------------------------
// Local conversation store
// ---------------------------------------------------------------------------

/// One stored turn. `items` is the *whole* item list (everything before this
/// turn + this turn's output), denormalised on purpose: resolving
/// `previous_response_id` is then a single row read, no chain walk.
#[derive(Clone)]
pub struct Stored {
    pub id: String,
    pub created_at: u64,
    pub user_id: i64,
    pub prev_id: Option<String>,
    pub model: String,
    pub items: Vec<Value>,
    pub output: Vec<Value>,
    pub meta: Value,
    pub status: String,
    pub incomplete: Value,
    pub usage: Value,
}

/// Bounded hot cache in front of the SQLite table. FIFO eviction; the DB is
/// the source of truth, so an eviction only costs one row read.
pub struct RespCache {
    map: HashMap<String, Arc<Stored>>,
    order: VecDeque<String>,
    cap: usize,
}

impl RespCache {
    pub fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }

    pub fn get(&self, id: &str) -> Option<Arc<Stored>> {
        self.map.get(id).cloned()
    }

    pub fn put(&mut self, s: Arc<Stored>) {
        if self.cap == 0 {
            return;
        }
        let id = s.id.clone();
        if self.map.insert(id.clone(), s).is_none() {
            self.order.push_back(id);
            while self.order.len() > self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }

    pub fn remove(&mut self, id: &str) {
        if self.map.remove(id).is_some() {
            self.order.retain(|x| x != id);
        }
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// `POST /v1/responses`
pub async fn create(State(st): State<AppState>, req: Request) -> Response {
    let t0 = Instant::now();
    let Some(user) = proxy::authenticate(&st, req.headers()) else {
        return err_json(401, "invalid proxy api key");
    };
    if let Some(resp) = proxy::rpm_gate(&user) {
        return resp;
    }
    let (_parts, body) = req.into_parts();
    let body = match to_bytes(body, st.cfg.max_body_bytes).await {
        Ok(b) => b,
        Err(_) => return err_json(413, "request body too large"),
    };
    let v: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return err_json(400, &format!("invalid JSON body: {e}")),
    };
    let model = v
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if model.is_empty() {
        return err_json(400, "missing required parameter: 'model'");
    }
    let want_stream = v.get("stream").and_then(|s| s.as_bool()).unwrap_or(false);
    let store = v.get("store").and_then(|s| s.as_bool()).unwrap_or(true);
    let prev_id = v
        .get("previous_response_id")
        .and_then(|s| s.as_str())
        .map(str::to_string)
        .filter(|s| !s.is_empty());

    // ---- history --------------------------------------------------------
    let prev = match prev_id.as_deref() {
        Some(id) => match load(&st, &user, id).await {
            Ok(Some(p)) => Some(p),
            Ok(None) => {
                return err_json(400, &format!("previous response '{id}' not found"));
            }
            Err(e) => return err_json(500, &format!("history lookup failed: {e}")),
        },
        None => None,
    };
    let mut items: Vec<Value> = prev.as_ref().map(|p| p.items.clone()).unwrap_or_default();
    items.extend(normalize_input(v.get("input")));
    if items.is_empty() {
        return err_json(400, "missing required parameter: 'input'");
    }
    let messages = build_messages(v.get("instructions"), &items);
    if messages.is_empty() {
        return err_json(400, "'input' has no convertible content");
    }
    let seed = seed_of(&items);

    // ---- chat/completions payload --------------------------------------
    let mut chat = json!({ "model": model, "messages": messages });
    if want_stream {
        chat["stream"] = json!(true);
        chat["stream_options"] = json!({ "include_usage": true });
    }
    if let Some(t) = v.get("temperature").filter(|t| t.is_number()) {
        chat["temperature"] = t.clone();
    }
    if let Some(t) = v.get("top_p").filter(|t| t.is_number()) {
        chat["top_p"] = t.clone();
    }
    if let Some(m) = v.get("max_output_tokens").and_then(|m| m.as_u64()) {
        chat["max_tokens"] = json!(m);
    }
    if let Some(p) = v.get("parallel_tool_calls").and_then(|p| p.as_bool()) {
        chat["parallel_tool_calls"] = json!(p);
    }
    if let Some(u) = v.get("user").and_then(|u| u.as_str()) {
        chat["user"] = json!(u);
    }
    let tools = translate_tools(v.get("tools"));
    if !tools.is_empty() {
        chat["tools"] = json!(tools);
        if let Some(tc) = translate_tool_choice(v.get("tool_choice")) {
            chat["tool_choice"] = tc;
        }
    }
    if let Some(rf) = translate_text_format(v.get("text")) {
        chat["response_format"] = rf;
    }

    let body = Bytes::from(serde_json::to_vec(&chat).unwrap_or_default());
    let mut hdrs = HeaderMap::new();
    hdrs.insert("content-type", HeaderValue::from_static("application/json"));

    let out = match proxy::forward(
        &st,
        &user,
        Method::POST,
        "/v1/chat/completions",
        "",
        &hdrs,
        body,
        seed,
        &model,
        None,
        "/v1/responses",
        t0,
    )
    .await
    {
        Ok(f) => f,
        Err(resp) => return resp,
    };

    let meta = req_meta(&v, store);
    if out.code >= 400 {
        // Upstream rejected the translated request: relay its error verbatim,
        // it is already `{"error": {...}}` shaped.
        let status = out.resp.status();
        let text = out.resp.text().await.unwrap_or_default();
        return raw_json(status, &text);
    }

    if want_stream {
        stream_response(st, user, out.resp, meta, model, prev_id, items, store)
    } else {
        json_response(st, user, out.resp, meta, model, prev_id, items, store).await
    }
}

/// `GET /v1/responses/{id}`
pub async fn get(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let Some(user) = proxy::authenticate(&st, req.headers()) else {
        return err_json(401, "invalid proxy api key");
    };
    if let Some(resp) = proxy::rpm_gate(&user) {
        return resp;
    }
    match load(&st, &user, &id).await {
        Ok(Some(s)) => Json(stored_to_resp(&s).to_json()).into_response(),
        Ok(None) => err_json(404, &format!("response '{id}' not found")),
        Err(e) => err_json(500, &format!("history lookup failed: {e}")),
    }
}

/// `GET /v1/responses/{id}/input_items`
pub async fn input_items(
    State(st): State<AppState>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let Some(user) = proxy::authenticate(&st, req.headers()) else {
        return err_json(401, "invalid proxy api key");
    };
    if let Some(resp) = proxy::rpm_gate(&user) {
        return resp;
    }
    match load(&st, &user, &id).await {
        Ok(Some(s)) => {
            let first = s.items.first().and_then(item_id);
            let last = s.items.last().and_then(item_id);
            Json(json!({
                "object": "list",
                "data": s.items,
                "first_id": first,
                "last_id": last,
                "has_more": false,
            }))
            .into_response()
        }
        Ok(None) => err_json(404, &format!("response '{id}' not found")),
        Err(e) => err_json(500, &format!("history lookup failed: {e}")),
    }
}

/// `DELETE /v1/responses/{id}`
pub async fn delete(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let Some(user) = proxy::authenticate(&st, req.headers()) else {
        return err_json(401, "invalid proxy api key");
    };
    if let Some(resp) = proxy::rpm_gate(&user) {
        return resp;
    }
    let store = st.store.clone();
    let key = id.clone();
    let uid = user.id;
    let removed = match tokio::task::spawn_blocking(move || store.delete_response(&key, uid)).await
    {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => return err_json(500, &format!("history delete failed: {e}")),
        Err(e) => return err_json(500, &format!("history delete failed: {e}")),
    };
    if removed {
        st.resp_cache.lock().remove(&id);
        Json(json!({ "id": id, "object": "response.deleted", "deleted": true })).into_response()
    } else {
        err_json(404, &format!("response '{id}' not found"))
    }
}

// ---------------------------------------------------------------------------
// Non-stream path
// ---------------------------------------------------------------------------

async fn json_response(
    st: AppState,
    user: Arc<User>,
    resp: reqwest::Response,
    meta: Value,
    model: String,
    prev_id: Option<String>,
    items: Vec<Value>,
    store: bool,
) -> Response {
    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => return err_json(502, &format!("upstream body read failed: {e}")),
    };
    let chat: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => return err_json(502, &format!("upstream returned invalid JSON: {e}")),
    };
    let choice = chat.get("choices").and_then(|c| c.get(0));
    let (output, _text) = output_from_message(choice.and_then(|c| c.get("message")));
    let finish = choice
        .and_then(|c| c.get("finish_reason"))
        .and_then(|f| f.as_str())
        .unwrap_or("stop");
    let (status, incomplete) = finish_state(finish);
    let mut r = Resp {
        id: gen_id("resp"),
        created_at: now_secs(),
        model,
        prev_id,
        meta,
        status: status.into(),
        output,
        usage: usage_from_chat(chat.get("usage")),
        error: Value::Null,
        incomplete,
        seq: 0,
    };
    r.normalize();
    let obj = r.to_json();
    if store {
        persist(&st, &user, &r, &items).await;
    }
    Json(obj).into_response()
}

// ---------------------------------------------------------------------------
// Stream path: chat/completions SSE -> Responses SSE events
// ---------------------------------------------------------------------------

fn stream_response(
    st: AppState,
    user: Arc<User>,
    upstream: reqwest::Response,
    meta: Value,
    model: String,
    prev_id: Option<String>,
    items: Vec<Value>,
    store: bool,
) -> Response {
    let (tx, rx) = mpsc::channel::<String>(128);
    tokio::spawn(async move {
        pump(st, user, upstream, tx, meta, model, prev_id, items, store).await;
    });
    let body = stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|s| (Ok::<Bytes, std::io::Error>(Bytes::from(s)), rx))
    });
    let mut out = Response::new(Body::from_stream(body));
    out.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    out.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-cache"));
    out.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    out
}

struct MsgState {
    id: String,
    index: usize,
    text: String,
}

struct ToolState {
    key: u64,
    id: String,
    args: String,
    index: usize,
}

struct Streamer {
    r: Resp,
    tx: mpsc::Sender<String>,
    msg: Option<MsgState>,
    tools: Vec<ToolState>,
    finish: Option<String>,
    failure: Option<String>,
}

impl Streamer {
    async fn emit(&mut self, name: &str, body: Value) -> bool {
        let frame = self.r.event(name, body);
        self.tx.send(frame).await.is_ok()
    }

    /// Open the message item on the first content delta and stream the text.
    async fn push_text(&mut self, text: &str) -> bool {
        if self.msg.is_none() {
            let id = gen_id("msg");
            let index = self.r.output.len();
            self.r.output.push(json!({
                "type": "message", "id": id, "status": "in_progress",
                "role": "assistant", "content": []
            }));
            let item = self.r.output[index].clone();
            if !self
                .emit(
                    "response.output_item.added",
                    json!({ "output_index": index, "item": item }),
                )
                .await
            {
                return false;
            }
            if !self
                .emit(
                    "response.content_part.added",
                    json!({
                        "item_id": id, "output_index": index, "content_index": 0,
                        "part": { "type": "output_text", "text": "", "annotations": [] }
                    }),
                )
                .await
            {
                return false;
            }
            self.msg = Some(MsgState {
                id,
                index,
                text: String::new(),
            });
        }
        let m = self.msg.as_mut().expect("msg just created");
        m.text.push_str(text);
        let (id, index) = (m.id.clone(), m.index);
        self.emit(
            "response.output_text.delta",
            json!({
                "item_id": id, "output_index": index, "content_index": 0, "delta": text
            }),
        )
        .await
    }

    /// One chat `delta.tool_calls[]` entry (first fragment carries id/name).
    async fn push_tool(&mut self, tc: &Value) -> bool {
        let key = tc.get("index").and_then(|i| i.as_u64()).unwrap_or(0);
        let pos = match self.tools.iter().position(|t| t.key == key) {
            Some(p) => p,
            None => {
                let id = gen_id("fc");
                let call_id = tc
                    .get("id")
                    .and_then(|i| i.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| gen_id("call"));
                let name = tc
                    .pointer("/function/name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .to_string();
                let index = self.r.output.len();
                self.r.output.push(json!({
                    "type": "function_call", "id": id, "call_id": call_id,
                    "name": name, "arguments": "", "status": "in_progress"
                }));
                let item = self.r.output[index].clone();
                if !self
                    .emit(
                        "response.output_item.added",
                        json!({ "output_index": index, "item": item }),
                    )
                    .await
                {
                    return false;
                }
                self.tools.push(ToolState {
                    key,
                    id,
                    args: String::new(),
                    index,
                });
                self.tools.len() - 1
            }
        };
        if let Some(args) = tc.pointer("/function/arguments").and_then(|a| a.as_str()) {
            if !args.is_empty() {
                let t = &mut self.tools[pos];
                t.args.push_str(args);
                let (id, index, full) = (t.id.clone(), t.index, t.args.clone());
                self.r.output[index]["arguments"] = json!(full);
                if !self
                    .emit(
                        "response.function_call_arguments.delta",
                        json!({ "item_id": id, "output_index": index, "delta": args }),
                    )
                    .await
                {
                    return false;
                }
            }
        }
        true
    }

    /// Close every open item, in output order, then emit the terminal event.
    async fn finish(&mut self) -> bool {
        if let Some(m) = self.msg.take() {
            let text = m.text.clone();
            self.r.output[m.index]["status"] = json!("completed");
            self.r.output[m.index]["content"] =
                json!([{ "type": "output_text", "text": text, "annotations": [] }]);
            let part = json!({ "type": "output_text", "text": text, "annotations": [] });
            if !self
                .emit(
                    "response.output_text.done",
                    json!({ "item_id": m.id, "output_index": m.index, "content_index": 0, "text": text }),
                )
                .await
            {
                return false;
            }
            if !self
                .emit(
                    "response.content_part.done",
                    json!({ "item_id": m.id, "output_index": m.index, "content_index": 0, "part": part }),
                )
                .await
            {
                return false;
            }
            let item = self.r.output[m.index].clone();
            if !self
                .emit(
                    "response.output_item.done",
                    json!({ "output_index": m.index, "item": item }),
                )
                .await
            {
                return false;
            }
        }
        for i in 0..self.tools.len() {
            let (id, index, args) = {
                let t = &self.tools[i];
                (t.id.clone(), t.index, t.args.clone())
            };
            self.r.output[index]["status"] = json!("completed");
            if !self
                .emit(
                    "response.function_call_arguments.done",
                    json!({ "item_id": id, "output_index": index, "arguments": args }),
                )
                .await
            {
                return false;
            }
            let item = self.r.output[index].clone();
            if !self
                .emit(
                    "response.output_item.done",
                    json!({ "output_index": index, "item": item }),
                )
                .await
            {
                return false;
            }
        }
        if self.r.output.is_empty() && self.failure.is_none() {
            // Upstream finished with no content and no tool calls: still give
            // the client a well-formed (empty) message item.
            if !self.push_text("").await {
                return false;
            }
            self.msg.take();
            let index = self.r.output.len() - 1;
            let id = self.r.output[index]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            self.r.output[index]["status"] = json!("completed");
            self.r.output[index]["content"] =
                json!([{ "type": "output_text", "text": "", "annotations": [] }]);
            if !self
                .emit(
                    "response.output_text.done",
                    json!({ "item_id": id, "output_index": index, "content_index": 0, "text": "" }),
                )
                .await
            {
                return false;
            }
            if !self
                .emit(
                    "response.content_part.done",
                    json!({
                        "item_id": id, "output_index": index, "content_index": 0,
                        "part": { "type": "output_text", "text": "", "annotations": [] }
                    }),
                )
                .await
            {
                return false;
            }
            let item = self.r.output[index].clone();
            if !self
                .emit(
                    "response.output_item.done",
                    json!({ "output_index": index, "item": item }),
                )
                .await
            {
                return false;
            }
        }
        true
    }
}

#[allow(clippy::too_many_arguments)]
async fn pump(
    st: AppState,
    user: Arc<User>,
    upstream: reqwest::Response,
    tx: mpsc::Sender<String>,
    meta: Value,
    model: String,
    prev_id: Option<String>,
    items: Vec<Value>,
    store: bool,
) {
    let mut s = Streamer {
        r: Resp {
            id: gen_id("resp"),
            created_at: now_secs(),
            model,
            prev_id,
            meta,
            status: "in_progress".into(),
            output: Vec::new(),
            usage: Value::Null,
            error: Value::Null,
            incomplete: Value::Null,
            seq: 0,
        },
        tx,
        msg: None,
        tools: Vec::new(),
        finish: None,
        failure: None,
    };

    let created = s.r.to_json();
    if !s
        .emit("response.created", json!({ "response": created }))
        .await
    {
        return;
    }
    let in_progress = s.r.to_json();
    if !s
        .emit("response.in_progress", json!({ "response": in_progress }))
        .await
    {
        return;
    }

    let mut reader = SseReader::new(upstream.bytes_stream());
    while let Some(line) = reader.next_line().await {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line == "[DONE]" {
            break;
        }
        let Ok(chunk) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let Some(err) = chunk.get("error").filter(|e| !e.is_null()) {
            s.failure = Some(err.to_string());
            break;
        }
        if let Some(u) = chunk.get("usage").filter(|u| !u.is_null()) {
            s.r.usage = usage_from_chat(Some(u));
        }
        let Some(choice) = chunk.get("choices").and_then(|c| c.get(0)) else {
            continue;
        };
        let delta = choice.get("delta").unwrap_or(&Value::Null);
        if let Some(text) = delta.get("content").and_then(|c| c.as_str()) {
            if !text.is_empty() && !s.push_text(text).await {
                return;
            }
        }
        if let Some(tcs) = delta.get("tool_calls").and_then(|t| t.as_array()) {
            for tc in tcs {
                if !s.push_tool(tc).await {
                    return;
                }
            }
        }
        if let Some(fr) = choice.get("finish_reason").and_then(|f| f.as_str()) {
            s.finish = Some(fr.to_string());
        }
    }

    if let Some(err) = s.failure.take() {
        s.r.status = "failed".into();
        s.r.error = json!({
            "code": "upstream_error",
            "message": err.chars().take(500).collect::<String>(),
        });
        let obj = s.r.to_json();
        let _ = s.emit("response.failed", json!({ "response": obj })).await;
        return;
    }

    if !s.finish().await {
        return;
    }

    let (status, incomplete) = finish_state(s.finish.as_deref().unwrap_or("stop"));
    s.r.status = status.into();
    s.r.incomplete = incomplete;
    s.r.normalize();
    if store {
        persist(&st, &user, &s.r, &items).await;
    }
    let obj = s.r.to_json();
    let terminal = if s.r.status == "completed" {
        "response.completed"
    } else {
        "response.incomplete"
    };
    let _ = s.emit(terminal, json!({ "response": obj })).await;
}

// ---------------------------------------------------------------------------
// Response object
// ---------------------------------------------------------------------------

struct Resp {
    id: String,
    created_at: u64,
    model: String,
    prev_id: Option<String>,
    meta: Value,
    status: String,
    output: Vec<Value>,
    usage: Value,
    error: Value,
    incomplete: Value,
    seq: u64,
}

impl Resp {
    /// Fill in the fields that must be present on a terminal object.
    fn normalize(&mut self) {
        if self.output.is_empty() {
            self.output.push(json!({
                "type": "message", "id": gen_id("msg"), "status": "completed",
                "role": "assistant",
                "content": [{ "type": "output_text", "text": "", "annotations": [] }]
            }));
        }
    }

    fn output_text(&self) -> String {
        let mut out = String::new();
        for item in &self.output {
            if item.get("type").and_then(|t| t.as_str()) != Some("message") {
                continue;
            }
            if let Some(parts) = item.get("content").and_then(|c| c.as_array()) {
                for p in parts {
                    if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
                        out.push_str(t);
                    }
                }
            }
        }
        out
    }

    fn to_json(&self) -> Value {
        let m = &self.meta;
        let pick = |k: &str, d: Value| m.get(k).cloned().unwrap_or(d);
        let mut out = json!({
            "id": self.id,
            "object": "response",
            "created_at": self.created_at,
            "status": self.status,
            "error": self.error,
            "incomplete_details": self.incomplete,
            "instructions": pick("instructions", Value::Null),
            "max_output_tokens": pick("max_output_tokens", Value::Null),
            "model": self.model,
            "output": self.output,
            "parallel_tool_calls": pick("parallel_tool_calls", json!(true)),
            "previous_response_id": self.prev_id,
            "reasoning": { "effort": null, "summary": null },
            "store": pick("store", json!(true)),
            "temperature": pick("temperature", json!(1.0)),
            "text": pick("text", json!({ "format": { "type": "text" } })),
            "tool_choice": pick("tool_choice", json!("auto")),
            "tools": pick("tools", json!([])),
            "top_p": pick("top_p", json!(1.0)),
            "truncation": pick("truncation", json!("disabled")),
            "usage": self.usage,
            "user": pick("user", Value::Null),
            "metadata": pick("metadata", json!({})),
        });
        // Convenience field some clients read instead of walking `output`.
        out["output_text"] = json!(self.output_text());
        out
    }

    /// One SSE frame; `sequence_number` is monotonic per stream.
    fn event(&mut self, name: &str, mut body: Value) -> String {
        self.seq += 1;
        body["type"] = json!(name);
        body["sequence_number"] = json!(self.seq);
        format!("event: {name}\ndata: {body}\n\n")
    }
}

fn stored_to_resp(s: &Stored) -> Resp {
    Resp {
        id: s.id.clone(),
        created_at: s.created_at,
        model: s.model.clone(),
        prev_id: s.prev_id.clone(),
        meta: s.meta.clone(),
        status: s.status.clone(),
        output: s.output.clone(),
        usage: s.usage.clone(),
        error: Value::Null,
        incomplete: s.incomplete.clone(),
        seq: 0,
    }
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

async fn persist(st: &AppState, user: &User, r: &Resp, items: &[Value]) {
    let mut full = Vec::with_capacity(items.len() + r.output.len());
    full.extend_from_slice(items);
    full.extend(r.output.iter().cloned());
    let stored = Arc::new(Stored {
        id: r.id.clone(),
        created_at: r.created_at,
        user_id: user.id,
        prev_id: r.prev_id.clone(),
        model: r.model.clone(),
        items: full,
        output: r.output.clone(),
        meta: r.meta.clone(),
        status: r.status.clone(),
        incomplete: r.incomplete.clone(),
        usage: r.usage.clone(),
    });
    // Cache first: a client that chains immediately after the terminal event
    // must never race the SQLite write.
    st.resp_cache.lock().put(stored.clone());
    let row = crate::store::ResponseRow {
        id: stored.id.clone(),
        created_at: stored.created_at as i64,
        user_id: stored.user_id,
        prev_id: stored.prev_id.clone(),
        model: stored.model.clone(),
        items: serde_json::to_string(&stored.items).unwrap_or_else(|_| "[]".into()),
        output_items: serde_json::to_string(&stored.output).unwrap_or_else(|_| "[]".into()),
        meta: serde_json::to_string(&stored.meta).unwrap_or_else(|_| "{}".into()),
        status: stored.status.clone(),
        incomplete: serde_json::to_string(&stored.incomplete).unwrap_or_else(|_| "null".into()),
        usage: serde_json::to_string(&stored.usage).unwrap_or_else(|_| "null".into()),
    };
    let store = st.store.clone();
    let res = tokio::task::spawn_blocking(move || store.insert_response(&row)).await;
    if let Ok(Err(e)) = res {
        tracing::warn!(error = %e, "responses history write failed");
    }
}

async fn load(st: &AppState, user: &User, id: &str) -> Result<Option<Arc<Stored>>, String> {
    if let Some(s) = st.resp_cache.lock().get(id) {
        // Tenant isolation: another local key never sees this conversation.
        return Ok((s.user_id == user.id).then_some(s));
    }
    let store = st.store.clone();
    let key = id.to_string();
    let row = tokio::task::spawn_blocking(move || store.get_response(&key))
        .await
        .map_err(|e| e.to_string())??;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.user_id != user.id {
        return Ok(None);
    }
    let parsed = |s: &str, d: Value| serde_json::from_str::<Value>(s).unwrap_or(d);
    let stored = Arc::new(Stored {
        id: row.id,
        created_at: row.created_at as u64,
        user_id: row.user_id,
        prev_id: row.prev_id,
        model: row.model,
        items: match parsed(&row.items, json!([])) {
            Value::Array(a) => a,
            _ => Vec::new(),
        },
        output: match parsed(&row.output_items, json!([])) {
            Value::Array(a) => a,
            _ => Vec::new(),
        },
        meta: parsed(&row.meta, json!({})),
        status: row.status,
        incomplete: parsed(&row.incomplete, Value::Null),
        usage: parsed(&row.usage, Value::Null),
    });
    st.resp_cache.lock().put(stored.clone());
    Ok(Some(stored))
}

// ---------------------------------------------------------------------------
// Translation: Responses request -> chat/completions
// ---------------------------------------------------------------------------

/// `input` is either a string or a list of items. String shorthand and
/// `{role, content}` objects (no `type`) are normalised to message items.
fn normalize_input(input: Option<&Value>) -> Vec<Value> {
    let text_item = |s: &str| {
        json!({
            "type": "message", "role": "user",
            "content": [{ "type": "input_text", "text": s }]
        })
    };
    match input {
        Some(Value::String(s)) => vec![text_item(s)],
        Some(Value::Array(a)) => a
            .iter()
            .map(|it| match it {
                Value::String(s) => text_item(s),
                Value::Object(o) => {
                    if o.contains_key("type") {
                        it.clone()
                    } else {
                        let mut v = it.clone();
                        v["type"] = json!("message");
                        v
                    }
                }
                _ => it.clone(),
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn build_messages(instructions: Option<&Value>, items: &[Value]) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(s) = instructions.and_then(|i| i.as_str()) {
        if !s.trim().is_empty() {
            out.push(json!({ "role": "system", "content": s }));
        }
    }
    out.extend(items_to_messages(items));
    out
}

fn items_to_messages(items: &[Value]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < items.len() {
        let it = &items[i];
        let ty = it.get("type").and_then(|t| t.as_str()).unwrap_or("");
        match ty {
            "message" | "" => {
                let role = match it.get("role").and_then(|r| r.as_str()).unwrap_or("user") {
                    // `developer` is the Responses-API spelling of system.
                    "developer" => "system",
                    r => r,
                };
                if role == "assistant" {
                    // Chat wants text and tool calls on one assistant message.
                    let (calls, next) = collect_calls(items, i + 1);
                    let content = content_to_chat(it.get("content"))
                        .unwrap_or_else(|| Value::String(String::new()));
                    let mut msg = json!({ "role": "assistant", "content": content });
                    if !calls.is_empty() {
                        msg["tool_calls"] = json!(calls);
                    }
                    out.push(msg);
                    i = next;
                } else if let Some(c) = content_to_chat(it.get("content")) {
                    out.push(json!({ "role": role, "content": c }));
                    i += 1;
                } else {
                    i += 1;
                }
            }
            "function_call" => {
                let (calls, next) = collect_calls(items, i);
                if !calls.is_empty() {
                    out.push(json!({ "role": "assistant", "content": "", "tool_calls": calls }));
                }
                i = next;
            }
            "function_call_output" => {
                let call_id = it.get("call_id").and_then(|v| v.as_str()).unwrap_or("");
                let content = match it.get("output") {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => v.to_string(),
                    None => String::new(),
                };
                out.push(json!({
                    "role": "tool", "tool_call_id": call_id, "content": content
                }));
                i += 1;
            }
            // `reasoning`, `item_reference`, files, ... have no chat
            // equivalent and are dropped.
            _ => i += 1,
        }
    }
    out
}

/// Collect a run of `function_call` items starting at `start`.
fn collect_calls(items: &[Value], mut i: usize) -> (Vec<Value>, usize) {
    let mut calls = Vec::new();
    while i < items.len() && items[i].get("type").and_then(|t| t.as_str()) == Some("function_call")
    {
        let it = &items[i];
        let call_id = it.get("call_id").and_then(|v| v.as_str()).unwrap_or("");
        let name = it.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let args = match it.get("arguments") {
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
            None => "{}".to_string(),
        };
        calls.push(json!({
            "id": call_id, "type": "function",
            "function": { "name": name, "arguments": args }
        }));
        i += 1;
    }
    (calls, i)
}

/// Item content parts -> chat `content`. All-text collapses to a plain string
/// (widest upstream compatibility); anything with an image stays an array.
fn content_to_chat(c: Option<&Value>) -> Option<Value> {
    match c? {
        Value::String(s) => Some(Value::String(s.clone())),
        Value::Array(parts) => {
            let mut out: Vec<Value> = Vec::new();
            let mut has_non_text = false;
            for p in parts {
                match p.get("type").and_then(|t| t.as_str()).unwrap_or("") {
                    "input_text" | "output_text" | "text" | "summary_text" => {
                        if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
                            out.push(json!({ "type": "text", "text": t }));
                        }
                    }
                    "refusal" => {
                        if let Some(t) = p.get("refusal").and_then(|t| t.as_str()) {
                            out.push(json!({ "type": "text", "text": t }));
                        }
                    }
                    "input_image" => {
                        if let Some(url) = p.get("image_url").and_then(|u| u.as_str()) {
                            has_non_text = true;
                            let mut iu = json!({ "url": url });
                            if let Some(d) = p.get("detail").and_then(|d| d.as_str()) {
                                iu["detail"] = json!(d);
                            }
                            out.push(json!({ "type": "image_url", "image_url": iu }));
                        }
                    }
                    _ => {}
                }
            }
            if out.is_empty() {
                return None;
            }
            if has_non_text {
                Some(Value::Array(out))
            } else {
                let mut s = String::new();
                for p in &out {
                    if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
                        s.push_str(t);
                    }
                }
                Some(Value::String(s))
            }
        }
        _ => None,
    }
}

fn translate_tools(tools: Option<&Value>) -> Vec<Value> {
    let mut out = Vec::new();
    let Some(arr) = tools.and_then(|t| t.as_array()) else {
        return out;
    };
    for tool in arr {
        // Only `function` tools have a chat/completions equivalent; hosted
        // tools (web_search, file_search, ...) are silently dropped.
        if tool.get("type").and_then(|t| t.as_str()) != Some("function") {
            continue;
        }
        let Some(name) = tool
            .get("name")
            .and_then(|n| n.as_str())
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        let mut f = json!({ "name": name });
        if let Some(d) = tool.get("description").filter(|d| !d.is_null()) {
            f["description"] = d.clone();
        }
        if let Some(p) = tool.get("parameters").filter(|p| !p.is_null()) {
            f["parameters"] = p.clone();
        }
        if let Some(s) = tool.get("strict").filter(|s| !s.is_null()) {
            f["strict"] = s.clone();
        }
        out.push(json!({ "type": "function", "function": f }));
    }
    out
}

fn translate_tool_choice(tc: Option<&Value>) -> Option<Value> {
    match tc? {
        Value::String(s) => Some(Value::String(s.clone())),
        Value::Object(_) => {
            let ty = tc?.get("type").and_then(|t| t.as_str()).unwrap_or("");
            match ty {
                "function" => tc
                    .and_then(|t| t.get("name"))
                    .map(|n| json!({ "type": "function", "function": { "name": n } })),
                "allowed_tools" | "auto" => Some(json!("auto")),
                _ => None,
            }
        }
        _ => None,
    }
}

fn translate_text_format(text: Option<&Value>) -> Option<Value> {
    let f = text?.get("format")?;
    match f.get("type").and_then(|t| t.as_str())? {
        "json_schema" => Some(json!({
            "type": "json_schema",
            "json_schema": {
                "name": f.get("name").cloned().unwrap_or_else(|| json!("response")),
                "schema": f.get("schema").cloned().unwrap_or_else(|| json!({ "type": "object" })),
                "strict": f.get("strict").cloned().unwrap_or_else(|| json!(false)),
            }
        })),
        "json_object" => Some(json!({ "type": "json_object" })),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Translation: chat/completions -> Responses
// ---------------------------------------------------------------------------

fn output_from_message(msg: Option<&Value>) -> (Vec<Value>, String) {
    let mut out = Vec::new();
    let mut text = String::new();
    let Some(m) = msg else {
        return (out, text);
    };
    let content = m.get("content").and_then(|c| c.as_str()).unwrap_or("");
    let has_calls = m
        .get("tool_calls")
        .and_then(|t| t.as_array())
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if !content.is_empty() || !has_calls {
        text = content.to_string();
        out.push(json!({
            "type": "message", "id": gen_id("msg"), "status": "completed",
            "role": "assistant",
            "content": [{ "type": "output_text", "text": content, "annotations": [] }]
        }));
    }
    if let Some(calls) = m.get("tool_calls").and_then(|t| t.as_array()) {
        for c in calls {
            let call_id = c.get("id").and_then(|v| v.as_str()).unwrap_or("");
            let name = c
                .pointer("/function/name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let args = c
                .pointer("/function/arguments")
                .and_then(|v| v.as_str())
                .unwrap_or("{}");
            out.push(json!({
                "type": "function_call", "id": gen_id("fc"), "call_id": call_id,
                "name": name, "arguments": args, "status": "completed"
            }));
        }
    }
    (out, text)
}

fn usage_from_chat(u: Option<&Value>) -> Value {
    let Some(u) = u.filter(|u| !u.is_null()) else {
        return Value::Null;
    };
    let n = |v: Option<&Value>| v.and_then(|v| v.as_u64()).unwrap_or(0);
    json!({
        "input_tokens": n(u.get("prompt_tokens")),
        "input_tokens_details": {
            "cached_tokens": n(u.pointer("/prompt_tokens_details/cached_tokens"))
        },
        "output_tokens": n(u.get("completion_tokens")),
        "output_tokens_details": {
            "reasoning_tokens": n(u.pointer("/completion_tokens_details/reasoning_tokens"))
        },
        "total_tokens": n(u.get("total_tokens")),
    })
}

fn finish_state(finish: &str) -> (&'static str, Value) {
    match finish {
        "length" | "max_tokens" => ("incomplete", json!({ "reason": "max_output_tokens" })),
        "content_filter" => ("incomplete", json!({ "reason": "content_filter" })),
        _ => ("completed", Value::Null),
    }
}

/// Echoed request fields, stored with the response so `GET /v1/responses/{id}`
/// and `previous_response_id` replay reconstruct the same object.
fn req_meta(v: &Value, store: bool) -> Value {
    let pick = |k: &str, d: Value| v.get(k).filter(|x| !x.is_null()).cloned().unwrap_or(d);
    json!({
        "instructions": pick("instructions", Value::Null),
        "max_output_tokens": pick("max_output_tokens", Value::Null),
        "parallel_tool_calls": pick("parallel_tool_calls", json!(true)),
        "temperature": pick("temperature", json!(1.0)),
        "top_p": pick("top_p", json!(1.0)),
        "text": pick("text", json!({ "format": { "type": "text" } })),
        "tool_choice": pick("tool_choice", json!("auto")),
        "tools": pick("tools", json!([])),
        "truncation": pick("truncation", json!("disabled")),
        "metadata": pick("metadata", json!({})),
        "user": pick("user", Value::Null),
        "store": store,
    })
}

/// Slot seed = first user message text of the conversation, so a turn chained
/// with `previous_response_id` lands on the same upstream account as turn one
/// (and matches what `/v1/chat/completions` would compute for the same text).
fn seed_of(items: &[Value]) -> u64 {
    let text_of = |it: &Value| -> Option<String> {
        if it.get("type").and_then(|t| t.as_str()) != Some("message") {
            return None;
        }
        if it.get("role").and_then(|r| r.as_str()) != Some("user") {
            return None;
        }
        let mut s = String::new();
        match it.get("content")? {
            Value::String(t) => return Some(t.clone()),
            Value::Array(parts) => {
                for p in parts {
                    if let Some(t) = p.get("text").and_then(|t| t.as_str()) {
                        s.push_str(t);
                    }
                }
            }
            _ => return None,
        }
        Some(s)
    };
    for it in items {
        if let Some(t) = text_of(it) {
            if !t.is_empty() {
                return crate::lb::fnv1a64(t.as_bytes());
            }
        }
    }
    crate::lb::fnv1a64(serde_json::to_string(items).unwrap_or_default().as_bytes())
}

fn item_id(v: &Value) -> Option<&str> {
    v.get("id").and_then(|i| i.as_str())
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn gen_id(prefix: &str) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let c = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut h = RandomState::new().build_hasher();
    h.write_u128(nanos);
    h.write_u32(std::process::id());
    h.write_u64(c);
    let a = h.finish();
    let mut h2 = RandomState::new().build_hasher();
    h2.write_u64(a);
    h2.write_u64(c ^ nanos as u64);
    format!("{prefix}_{:016x}{:016x}", a, h2.finish())
}

fn err_json(status: u16, msg: &str) -> Response {
    let body = json!({
        "error": {
            "message": msg,
            "type": if status >= 500 { "server_error" } else { "invalid_request_error" },
            "param": null,
            "code": null
        }
    });
    let mut resp = Json(body).into_response();
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
    resp
}

fn raw_json(status: StatusCode, text: &str) -> Response {
    let mut resp = Response::new(Body::from(text.to_string()));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    resp
}

// ---------------------------------------------------------------------------
// Tests (pure translation, no network)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_input_becomes_user_message() {
        let items = normalize_input(Some(&json!("hello")));
        assert_eq!(items.len(), 1);
        let msgs = items_to_messages(&items);
        assert_eq!(msgs, vec![json!({ "role": "user", "content": "hello" })]);
    }

    #[test]
    fn instructions_become_system_message() {
        let items = normalize_input(Some(&json!("hi")));
        let msgs = build_messages(Some(&json!("be terse")), &items);
        assert_eq!(msgs[0], json!({ "role": "system", "content": "be terse" }));
        assert_eq!(msgs[1], json!({ "role": "user", "content": "hi" }));
    }

    #[test]
    fn assistant_text_and_calls_merge_into_one_message() {
        let items = vec![
            json!({"type":"message","role":"user","content":[{"type":"input_text","text":"weather?"}]}),
            json!({"type":"message","role":"assistant","content":[{"type":"output_text","text":"checking"}]}),
            json!({"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{\"city\":\"x\"}"}),
            json!({"type":"function_call_output","call_id":"call_1","output":"sunny"}),
            json!({"type":"message","role":"user","content":[{"type":"input_text","text":"thanks"}]}),
        ];
        let msgs = items_to_messages(&items);
        assert_eq!(msgs.len(), 4, "{msgs:?}");
        assert_eq!(msgs[0]["role"], "user");
        assert_eq!(msgs[1]["role"], "assistant");
        assert_eq!(msgs[1]["content"], "checking");
        assert_eq!(msgs[1]["tool_calls"][0]["id"], "call_1");
        assert_eq!(
            msgs[1]["tool_calls"][0]["function"]["arguments"],
            "{\"city\":\"x\"}"
        );
        assert_eq!(msgs[2]["role"], "tool");
        assert_eq!(msgs[2]["tool_call_id"], "call_1");
        assert_eq!(msgs[2]["content"], "sunny");
        assert_eq!(msgs[3]["role"], "user");
    }

    #[test]
    fn developer_role_maps_to_system() {
        let items = vec![json!({"type":"message","role":"developer","content":"rules"})];
        let msgs = items_to_messages(&items);
        assert_eq!(msgs[0]["role"], "system");
    }

    #[test]
    fn image_content_stays_array() {
        let items = vec![json!({"type":"message","role":"user","content":[
            {"type":"input_text","text":"what is this"},
            {"type":"input_image","image_url":"https://x/y.png","detail":"low"}
        ]})];
        let msgs = items_to_messages(&items);
        let c = msgs[0]["content"].as_array().expect("array content");
        assert_eq!(c[0]["text"], "what is this");
        assert_eq!(c[1]["type"], "image_url");
        assert_eq!(c[1]["image_url"]["url"], "https://x/y.png");
        assert_eq!(c[1]["image_url"]["detail"], "low");
    }

    #[test]
    fn text_only_parts_collapse_to_string() {
        let items = vec![json!({"type":"message","role":"user","content":[
            {"type":"input_text","text":"a"},{"type":"input_text","text":"b"}
        ]})];
        let msgs = items_to_messages(&items);
        assert_eq!(msgs[0]["content"], "ab");
    }

    #[test]
    fn function_tools_translate_and_hosted_tools_drop() {
        let tools = json!([
            {"type":"function","name":"f","description":"d","parameters":{"type":"object"},"strict":true},
            {"type":"web_search_preview"}
        ]);
        let out = translate_tools(Some(&tools));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["function"]["name"], "f");
        assert_eq!(out[0]["function"]["strict"], true);
        assert_eq!(out[0]["function"]["parameters"]["type"], "object");
    }

    #[test]
    fn tool_choice_shapes() {
        assert_eq!(
            translate_tool_choice(Some(&json!("auto"))),
            Some(json!("auto"))
        );
        assert_eq!(
            translate_tool_choice(Some(&json!({"type":"function","name":"f"}))),
            Some(json!({"type":"function","function":{"name":"f"}}))
        );
        assert_eq!(
            translate_tool_choice(Some(
                &json!({"type":"allowed_tools","mode":"auto","tools":[]})
            )),
            Some(json!("auto"))
        );
    }

    #[test]
    fn usage_maps() {
        let u = json!({"prompt_tokens":10,"completion_tokens":3,"total_tokens":13,
            "prompt_tokens_details":{"cached_tokens":4},
            "completion_tokens_details":{"reasoning_tokens":2}});
        let out = usage_from_chat(Some(&u));
        assert_eq!(out["input_tokens"], 10);
        assert_eq!(out["output_tokens"], 3);
        assert_eq!(out["total_tokens"], 13);
        assert_eq!(out["input_tokens_details"]["cached_tokens"], 4);
        assert_eq!(out["output_tokens_details"]["reasoning_tokens"], 2);
        assert!(usage_from_chat(None).is_null());
    }

    #[test]
    fn chat_message_to_output_items() {
        let msg = json!({
            "role":"assistant","content":"done",
            "tool_calls":[{"id":"call_9","type":"function","function":{"name":"f","arguments":"{}"}}]
        });
        let (out, text) = output_from_message(Some(&msg));
        assert_eq!(text, "done");
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["type"], "message");
        assert_eq!(out[0]["content"][0]["text"], "done");
        assert_eq!(out[1]["type"], "function_call");
        assert_eq!(out[1]["call_id"], "call_9");
    }

    #[test]
    fn seed_is_first_user_text() {
        let a = vec![
            json!({"type":"message","role":"user","content":[{"type":"input_text","text":"first"}]}),
            json!({"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]}),
            json!({"type":"message","role":"user","content":[{"type":"input_text","text":"second"}]}),
        ];
        assert_eq!(seed_of(&a), crate::lb::fnv1a64(b"first"));
    }

    #[test]
    fn text_format_translates() {
        let t = json!({"format":{"type":"json_schema","name":"s","schema":{"type":"object"},"strict":true}});
        let rf = translate_text_format(Some(&t)).unwrap();
        assert_eq!(rf["type"], "json_schema");
        assert_eq!(rf["json_schema"]["name"], "s");
        assert_eq!(rf["json_schema"]["strict"], true);
        assert!(translate_text_format(Some(&json!({"format":{"type":"text"}}))).is_none());
    }

    #[test]
    fn finish_states() {
        assert_eq!(finish_state("stop").0, "completed");
        assert_eq!(finish_state("length").0, "incomplete");
        assert_eq!(finish_state("length").1["reason"], "max_output_tokens");
    }

    #[test]
    fn response_object_shape() {
        let r = Resp {
            id: "resp_1".into(),
            created_at: 1,
            model: "m".into(),
            prev_id: None,
            meta: json!({}),
            status: "completed".into(),
            output: vec![json!({"type":"message","role":"assistant",
                "content":[{"type":"output_text","text":"hi","annotations":[]}]})],
            usage: json!({"input_tokens":1,"output_tokens":1,"total_tokens":2}),
            error: Value::Null,
            incomplete: Value::Null,
            seq: 0,
        };
        let j = r.to_json();
        assert_eq!(j["object"], "response");
        assert_eq!(j["status"], "completed");
        assert_eq!(j["output_text"], "hi");
        assert_eq!(j["parallel_tool_calls"], true);
        assert_eq!(j["tool_choice"], "auto");
    }
}
