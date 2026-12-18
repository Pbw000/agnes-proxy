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
//! # Memory model
//!
//! A request body may be 32 MiB of base64 images, so nothing here builds a
//! `serde_json::Value` tree of the request:
//!
//! * [`Req`], [`ItemHead`] and [`PartHead`] borrow (`Cow<str>`, `&RawValue`),
//!   so parsing the body allocates only small structure vectors;
//! * the chat request is *serialised straight from those borrows* into one
//!   output buffer (`serde_json::to_writer`) — image bytes are copied once,
//!   from the request buffer into the outgoing body;
//! * inline data URLs are content-addressed on write ([`crate::blobs`]) and
//!   stored as `agnesproxy://blob/<sha>`, so a stored conversation does not
//!   keep re-copying (or re-serialising) megabytes of base64 per turn. The
//!   item list itself is spliced as raw JSON, never re-encoded.
//!
//! Supported surface:
//!
//! ```text
//! POST   /v1/responses                    create (stream | non-stream)
//! GET    /v1/responses/{id}               read a stored response
//! GET    /v1/responses/{id}/input_items   full item list (input + output)
//! DELETE /v1/responses/{id}               drop a stored response
//! ```

use crate::blobs::BLOB_PREFIX;
use crate::peek;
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
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use tokio::sync::mpsc;

/// Inline payloads at least this big are moved to the blob store.
const IMG_DEDUPE_MIN: usize = 4096;

// ---------------------------------------------------------------------------
// Local conversation store
// ---------------------------------------------------------------------------

/// One stored turn. `items_json` is the *whole* item list (everything before
/// this turn + this turn's output) kept as raw JSON, denormalised on purpose:
/// resolving `previous_response_id` is then a single row read, no chain walk.
#[derive(Clone)]
pub struct Stored {
    pub id: String,
    pub created_at: u64,
    pub user_id: i64,
    pub prev_id: Option<String>,
    pub model: String,
    pub items_json: Arc<String>,
    pub output: Vec<Value>,
    pub meta: Value,
    pub status: String,
    pub incomplete: Value,
    pub usage: Value,
}

impl Stored {
    fn items(&self) -> Vec<&RawValue> {
        serde_json::from_str(&self.items_json).unwrap_or_default()
    }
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
// Borrowed request model
// ---------------------------------------------------------------------------

/// `input` is either a plain string or an array of items. A hand-written
/// deserializer keeps it to a single pass over the body (serde would skip the
/// field once and then a second pass would slice the array out).
enum Input<'a> {
    Text(Cow<'a, str>),
    Items(Vec<&'a RawValue>),
}

impl<'de: 'a, 'a> Deserialize<'de> for Input<'a> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<'a>(std::marker::PhantomData<&'a ()>);
        impl<'de: 'a, 'a> serde::de::Visitor<'de> for V<'a> {
            type Value = Input<'a>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a string or an array of items")
            }
            fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Input<'a>, E> {
                Ok(Input::Text(Cow::Borrowed(v)))
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Input<'a>, E> {
                Ok(Input::Text(Cow::Owned(v.to_owned())))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Input<'a>, A::Error> {
                let mut v = Vec::with_capacity(seq.size_hint().unwrap_or(8));
                while let Some(item) = seq.next_element::<&'de RawValue>()? {
                    v.push(item);
                }
                Ok(Input::Items(v))
            }
        }
        d.deserialize_any(V(std::marker::PhantomData))
    }
}

impl<'a> Input<'a> {
    fn items(&self) -> &[&'a RawValue] {
        match self {
            Input::Text(_) => &[],
            Input::Items(v) => v,
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Input::Text(s) => s.is_empty(),
            Input::Items(v) => v.is_empty(),
        }
    }
}

#[derive(Deserialize)]
struct Req<'a> {
    #[serde(borrow, default)]
    model: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    instructions: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    previous_response_id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    input: Option<Input<'a>>,
    #[serde(borrow, default)]
    tools: Option<&'a RawValue>,
    #[serde(borrow, default)]
    tool_choice: Option<&'a RawValue>,
    #[serde(borrow, default)]
    text: Option<&'a RawValue>,
    #[serde(borrow, default)]
    metadata: Option<&'a RawValue>,
    #[serde(borrow, default)]
    reasoning: Option<&'a RawValue>,
    #[serde(borrow, default)]
    truncation: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    user: Option<Cow<'a, str>>,
    #[serde(default)]
    stream: Option<bool>,
    #[serde(default)]
    store: Option<bool>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    top_p: Option<f64>,
    #[serde(default)]
    max_output_tokens: Option<u64>,
    #[serde(default)]
    parallel_tool_calls: Option<bool>,
}

/// One item of `input` / of a stored list, parsed field-by-field so unknown
/// fields are skipped instead of materialised.
#[derive(Deserialize)]
struct ItemHead<'a> {
    #[serde(borrow, rename = "type", default)]
    ty: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    role: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    content: Option<&'a RawValue>,
    #[serde(borrow, default)]
    call_id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    arguments: Option<&'a RawValue>,
    #[serde(borrow, default)]
    output: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct PartHead<'a> {
    #[serde(borrow, rename = "type", default)]
    ty: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    text: Option<&'a RawValue>,
    #[serde(borrow, default)]
    refusal: Option<&'a RawValue>,
    #[serde(borrow, default)]
    image_url: Option<&'a RawValue>,
    #[serde(borrow, default)]
    detail: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct ToolHead<'a> {
    #[serde(borrow, rename = "type", default)]
    ty: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    description: Option<&'a RawValue>,
    #[serde(borrow, default)]
    parameters: Option<&'a RawValue>,
    #[serde(default)]
    strict: Option<bool>,
}

// ---------------------------------------------------------------------------
// Outgoing chat/completions payload (serialised from borrows)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ChatReq<'a> {
    model: Cow<'a, str>,
    messages: Vec<ChatMsg<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_options: Option<StreamOpts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_p: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parallel_tool_calls: Option<bool>,
    /// `reasoning.effort` from the Responses body, forwarded verbatim as the
    /// chat-completions `reasoning_effort` field. Without this the upstream
    /// always answers in non-reasoning mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    reasoning_effort: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<ChatTool<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_choice: Option<Tc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_format: Option<Rf<'a>>,
}

#[derive(Serialize)]
struct StreamOpts {
    include_usage: bool,
}

#[derive(Serialize)]
struct ChatMsg<'a> {
    role: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    content: Option<Content<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_calls: Option<Vec<ChatCall<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<Cow<'a, str>>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Content<'a> {
    Text(Cow<'a, str>),
    Parts(Vec<Part<'a>>),
}

/// A JSON string that is either already encoded in the request buffer
/// ([`RawValue`]: copied verbatim, no escaping scan) or produced from an
/// owned/borrowed string (blob payloads, joined text).
#[derive(Serialize)]
#[serde(untagged)]
enum RawOrStr<'a> {
    Raw(&'a RawValue),
    Text(Cow<'a, str>),
}

#[derive(Serialize)]
#[serde(untagged)]
enum Part<'a> {
    Text {
        #[serde(rename = "type")]
        ty: &'static str,
        text: RawOrStr<'a>,
    },
    Image {
        #[serde(rename = "type")]
        ty: &'static str,
        image_url: ImageUrl<'a>,
    },
}

#[derive(Serialize)]
struct ImageUrl<'a> {
    url: RawOrStr<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<Cow<'a, str>>,
}

/// Resolved form of one image occurrence, produced in walk order so the build
/// pass can consume it without a key map.
enum Resolved<'a> {
    /// Emit this data URL (dedupe ref or blob payload).
    Text(Cow<'a, str>),
    /// Leave the value exactly as it arrived.
    Raw,
}

#[derive(Serialize)]
struct ChatCall<'a> {
    id: Cow<'a, str>,
    #[serde(rename = "type")]
    ty: &'static str,
    function: ChatCallFn<'a>,
}

#[derive(Serialize)]
struct ChatCallFn<'a> {
    name: Cow<'a, str>,
    arguments: Cow<'a, str>,
}

#[derive(Serialize)]
struct ChatTool<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    function: ChatToolFn<'a>,
}

#[derive(Serialize)]
struct ChatToolFn<'a> {
    name: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameters: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    strict: Option<bool>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Tc<'a> {
    Mode(&'a str),
    Fn {
        #[serde(rename = "type")]
        ty: &'static str,
        function: TcFn<'a>,
    },
}

#[derive(Serialize)]
struct TcFn<'a> {
    name: Cow<'a, str>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Rf<'a> {
    JsonObject {
        #[serde(rename = "type")]
        ty: &'static str,
    },
    Schema {
        #[serde(rename = "type")]
        ty: &'static str,
        json_schema: RfSchema<'a>,
    },
}

#[derive(Serialize)]
struct RfSchema<'a> {
    name: Cow<'a, str>,
    schema: &'a RawValue,
    strict: bool,
}

/// Text input shorthand, serialised as a one-item list for storage.
#[derive(Serialize)]
struct TextItem<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    role: &'static str,
    content: [TextPart<'a>; 1],
}

#[derive(Serialize)]
struct TextPart<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    text: &'a str,
}

/// Build the outgoing chat/completions request from a parsed Responses body.
///
/// Single source of truth for the field mapping: `reasoning.effort` rides
/// along as `reasoning_effort`, and tools are only declared when at least one
/// translates (a hosted-tool-only request must not send `tool_choice`).
fn chat_req<'a>(
    r: &Req<'a>,
    model: Cow<'a, str>,
    messages: Vec<ChatMsg<'a>>,
    stream: bool,
) -> ChatReq<'a> {
    let tools = translate_tools(r.tools);
    let has_tools = !tools.is_empty();
    ChatReq {
        model,
        messages,
        stream: stream.then_some(true),
        stream_options: stream.then_some(StreamOpts {
            include_usage: true,
        }),
        temperature: r.temperature,
        top_p: r.top_p,
        max_tokens: r.max_output_tokens,
        parallel_tool_calls: r.parallel_tool_calls,
        reasoning_effort: reasoning_effort(r.reasoning),
        user: r.user.clone(),
        tools: if has_tools { Some(tools) } else { None },
        tool_choice: if has_tools {
            translate_tool_choice(r.tool_choice)
        } else {
            None
        },
        response_format: translate_text_format(r.text),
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
    // Borrowed parse: no Value tree, no string copies (see module docs).
    let r: Req<'_> = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return err_json(400, &format!("invalid JSON body: {e}")),
    };
    let model = r.model.as_deref().unwrap_or("").trim();
    if model.is_empty() {
        return err_json(400, "missing required parameter: 'model'");
    }
    let want_stream = r.stream.unwrap_or(false);
    let store = r.store.unwrap_or(true);
    let prev_id = r
        .previous_response_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    // ---- input + history ------------------------------------------------
    let Some(input) = r.input.as_ref() else {
        return err_json(400, "missing required parameter: 'input'");
    };
    if input.is_empty() {
        return err_json(400, "'input' is empty");
    }
    let prev = match prev_id.as_deref() {
        Some(id) => match load(&st, &user, id).await {
            Ok(Some(p)) => Some(p),
            Ok(None) => return err_json(400, &format!("previous response '{id}' not found")),
            Err(e) => return err_json(500, &format!("history lookup failed: {e}")),
        },
        None => None,
    };
    let tail_text = match input {
        Input::Text(t) => Some(t.as_ref()),
        Input::Items(_) => None,
    };
    let mut items: Vec<&RawValue> = prev.as_ref().map(|p| p.items()).unwrap_or_default();
    items.extend_from_slice(input.items());
    if items.is_empty() && tail_text.is_none() {
        return err_json(400, "'input' has no convertible content");
    }

    // ---- images: dedupe new payloads, load referenced blobs -------------
    let base = body.as_ptr() as usize;
    let mut dedupe_spans: Vec<(usize, usize)> = Vec::new();
    let mut blob_shas: Vec<&str> = Vec::new();
    for_each_image(&items, |url| match classify_image(url, &body) {
        ImgKind::Inline => {
            dedupe_spans.push((url.as_ptr() as usize - base, url.len()));
        }
        ImgKind::Blob(sha) => blob_shas.push(sha),
        ImgKind::Keep => {}
    });
    // Refs are what gets *stored*; the payloads themselves stay in the blob
    // store and are only materialised for requests that reference them.
    let refs: Vec<String> = st
        .blobs
        .put_spans(body.clone(), dedupe_spans.clone())
        .await
        .into_iter()
        .map(|sha| format!("{BLOB_PREFIX}{sha}"))
        .collect();
    let loaded = st.blobs.load_many(&blob_shas).await;
    // Only *history* payloads need to be materialised again: an inline image
    // of this request already sits in the buffer and is emitted verbatim.
    let mut resolved: VecDeque<Resolved<'_>> = VecDeque::with_capacity(blob_shas.len());
    for_each_image(&items, |url| match classify_image(url, &body) {
        ImgKind::Blob(sha) => resolved.push_back(match loaded.get(sha) {
            Some(data) => Resolved::Text(Cow::Borrowed(data.as_str())),
            None => Resolved::Raw,
        }),
        _ => resolved.push_back(Resolved::Raw),
    });

    // ---- chat payload (serialised straight from the borrows) ------------
    let messages = build_messages(r.instructions.as_deref(), &items, tail_text, &mut resolved);
    if messages.is_empty() {
        return err_json(400, "'input' has no convertible content");
    }
    let seed = seed_of(&items, tail_text);
    let chat = chat_req(&r, Cow::Borrowed(model), messages, want_stream);
    let mut buf = Vec::with_capacity(body.len() + 4096);
    if let Err(e) = serde_json::to_writer(&mut buf, &chat) {
        return err_json(500, &format!("encode chat request: {e}"));
    }
    drop(chat);
    let chat_body = Bytes::from(buf);

    // ---- persistable form: raw new items with image refs spliced in -----
    let mut spans: Vec<(usize, usize, &str)> = Vec::with_capacity(dedupe_spans.len());
    for ((off, len), r) in dedupe_spans.iter().zip(refs.iter()) {
        spans.push((*off, *len, r.as_str()));
    }
    let new_items_json = match input {
        Input::Items(_) => rewrite_items(&body, input.items(), &spans),
        Input::Text(text) => {
            let mut v = Vec::with_capacity(text.len() + 128);
            let _ = serde_json::to_writer(
                &mut v,
                &[TextItem {
                    ty: "message",
                    role: "user",
                    content: [TextPart {
                        ty: "input_text",
                        text,
                    }],
                }],
            );
            String::from_utf8_lossy(&v).into_owned()
        }
    };
    let full_items_json = Arc::new(splice_items(
        prev.as_ref().map(|p| p.items_json.as_str()).unwrap_or("[]"),
        &new_items_json,
    ));

    let mut hdrs = HeaderMap::new();
    hdrs.insert("content-type", HeaderValue::from_static("application/json"));

    let out = match proxy::forward(
        &st,
        &user,
        Method::POST,
        "/v1/chat/completions",
        "",
        &hdrs,
        &chat_body,
        seed,
        model,
        None,
        "/v1/responses",
        t0,
    )
    .await
    {
        Ok(f) => f,
        Err(resp) => return resp,
    };
    drop(chat_body);

    let meta = req_meta(&r, store);
    let model = model.to_string();
    if out.code >= 400 {
        // Upstream rejected the translated request: relay its error verbatim,
        // it is already `{"error": {...}}` shaped.
        let status = out.resp.status();
        let text = out.resp.text().await.unwrap_or_default();
        return raw_json(status, &text);
    }

    if want_stream {
        stream_response(
            st,
            user,
            out.resp,
            meta,
            model,
            prev_id,
            full_items_json,
            store,
        )
    } else {
        json_response(
            st,
            user,
            out.resp,
            meta,
            model,
            prev_id,
            full_items_json,
            store,
        )
        .await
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
    let s = match load(&st, &user, &id).await {
        Ok(Some(s)) => s,
        Ok(None) => return err_json(404, &format!("response '{id}' not found")),
        Err(e) => return err_json(500, &format!("history lookup failed: {e}")),
    };
    let items = s.items();
    let first = items
        .first()
        .and_then(|r| peek::top_level_str(r.get().as_bytes(), &[b"id"]));
    let last = items
        .last()
        .and_then(|r| peek::top_level_str(r.get().as_bytes(), &[b"id"]));
    // Inline blob refs so clients never see `agnesproxy://` URLs. The body is
    // assembled as raw JSON (no parse of the stored list).
    let inlined = inline_blobs(&st, &s.items_json).await;
    let body = format!(
        "{{\"object\":\"list\",\"data\":{},\"first_id\":{},\"last_id\":{},\"has_more\":false}}",
        String::from_utf8_lossy(&inlined),
        json!(first),
        json!(last)
    );
    let mut resp = Response::new(Body::from(body));
    resp.headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    resp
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

#[allow(clippy::too_many_arguments)]
async fn json_response(
    st: AppState,
    user: Arc<User>,
    resp: reqwest::Response,
    meta: Value,
    model: String,
    prev_id: Option<String>,
    items_json: Arc<String>,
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
        persist(&st, &user, &r, items_json).await;
    }
    Json(obj).into_response()
}

// ---------------------------------------------------------------------------
// Stream path: chat/completions SSE -> Responses SSE events
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn stream_response(
    st: AppState,
    user: Arc<User>,
    upstream: reqwest::Response,
    meta: Value,
    model: String,
    prev_id: Option<String>,
    items_json: Arc<String>,
    store: bool,
) -> Response {
    let (tx, rx) = mpsc::channel::<String>(128);
    tokio::spawn(async move {
        pump(
            st, user, upstream, tx, meta, model, prev_id, items_json, store,
        )
        .await;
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

struct ReasonState {
    id: String,
    text: String,
    index: usize,
}

struct Streamer {
    r: Resp,
    tx: mpsc::Sender<String>,
    msg: Option<MsgState>,
    reason: Option<ReasonState>,
    tools: Vec<ToolState>,
    finish: Option<String>,
    failure: Option<String>,
}

impl Streamer {
    async fn emit(&mut self, name: &str, body: Value) -> bool {
        let frame = self.r.event(name, body);
        self.tx.send(frame).await.is_ok()
    }

    /// Open the reasoning item on the first `reasoning_content` delta and
    /// stream it as `response.reasoning_text.delta` (what Responses clients
    /// parse into thinking tokens).
    async fn push_reasoning(&mut self, text: &str) -> bool {
        if self.reason.is_none() {
            let id = gen_id("rs");
            let index = self.r.output.len();
            self.r.output.push(json!({
                "type": "reasoning", "id": id, "status": "in_progress", "summary": []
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
            self.reason = Some(ReasonState {
                id,
                text: String::new(),
                index,
            });
        }
        let r = self.reason.as_mut().expect("reason just created");
        r.text.push_str(text);
        let (id, index) = (r.id.clone(), r.index);
        self.emit(
            "response.reasoning_text.delta",
            json!({
                "item_id": id, "output_index": index, "content_index": 0, "delta": text
            }),
        )
        .await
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
        if let Some(r) = self.reason.take() {
            self.r.output[r.index]["status"] = json!("completed");
            if !self
                .emit(
                    "response.reasoning_text.done",
                    json!({
                        "item_id": r.id, "output_index": r.index,
                        "content_index": 0, "text": r.text
                    }),
                )
                .await
            {
                return false;
            }
            let item = self.r.output[r.index].clone();
            if !self
                .emit(
                    "response.output_item.done",
                    json!({ "output_index": r.index, "item": item }),
                )
                .await
            {
                return false;
            }
        }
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
    items_json: Arc<String>,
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
        reason: None,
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
        // Thinking deltas: `reasoning_content` is the standard wire name,
        // `reasoning` the OpenRouter spelling.
        let thinking = delta
            .get("reasoning_content")
            .or_else(|| delta.get("reasoning"))
            .and_then(|c| c.as_str());
        if let Some(t) = thinking {
            if !t.is_empty() && !s.push_reasoning(t).await {
                return;
            }
        }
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
        persist(&st, &user, &s.r, items_json).await;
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
            "reasoning": pick("reasoning", json!({ "effort": null, "summary": null })),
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

async fn persist(st: &AppState, user: &User, r: &Resp, items_json: Arc<String>) {
    // This turn's output items are appended to the raw item list as JSON text:
    // the history is never re-encoded.
    let full = if r.output.is_empty() {
        items_json
    } else {
        let out = serde_json::to_string(&r.output).unwrap_or_else(|_| "[]".into());
        Arc::new(splice_items(&items_json, &out))
    };
    let stored = Arc::new(Stored {
        id: r.id.clone(),
        created_at: r.created_at,
        user_id: user.id,
        prev_id: r.prev_id.clone(),
        model: r.model.clone(),
        items_json: full.clone(),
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
        items: (*stored.items_json).clone(),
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
        items_json: Arc::new(row.items),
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
// Image blobs
// ---------------------------------------------------------------------------

enum ImgKind<'a> {
    /// Inline data URL worth deduplicating.
    Inline,
    /// `agnesproxy://blob/<sha>` reference.
    Blob(&'a str),
    /// Anything else (http URL, short data URL).
    Keep,
}

/// `body` is passed so that only payloads living in the *current* request can
/// be deduplicated: a data URL that came out of the stored history (written by
/// an older version) must stay inline, its byte range is not ours to rewrite.
fn classify_image<'a>(url: &'a str, body: &[u8]) -> ImgKind<'a> {
    if let Some(sha) = url.strip_prefix(BLOB_PREFIX) {
        return ImgKind::Blob(sha);
    }
    if url.len() >= IMG_DEDUPE_MIN && url.starts_with("data:") {
        let p = url.as_ptr() as usize;
        let base = body.as_ptr() as usize;
        if p >= base && p + url.len() <= base + body.len() {
            return ImgKind::Inline;
        }
    }
    ImgKind::Keep
}

/// Walk every image URL of every message item, in a fixed order, so that the
/// resolve pass and the build pass stay aligned without a key map.
fn for_each_image<'a>(items: &[&'a RawValue], mut f: impl FnMut(&'a str)) {
    for raw in items {
        let Ok(it) = serde_json::from_str::<ItemHead<'a>>(raw.get()) else {
            continue;
        };
        if !is_message(it.ty.as_deref()) {
            continue;
        }
        let Some(content) = it.content else { continue };
        if content.get().as_bytes().first() != Some(&b'[') {
            continue;
        }
        let Ok(parts) = serde_json::from_str::<Vec<PartHead<'a>>>(content.get()) else {
            continue;
        };
        for p in parts {
            if p.ty.as_deref() != Some("input_image") {
                continue;
            }
            if let Some(url) = p.image_url.and_then(str_borrowed) {
                f(url);
            }
        }
    }
}

/// Copy `buf`, replacing the given byte ranges with their refs.
fn rewrite_spans(buf: &[u8], spans: &[(usize, usize, &str)]) -> Vec<u8> {
    if spans.is_empty() {
        return buf.to_vec();
    }
    let mut sorted: Vec<&(usize, usize, &str)> = spans.iter().collect();
    sorted.sort_by_key(|(o, _, _)| *o);
    let extra: usize = sorted
        .iter()
        .map(|(_, l, r)| r.len().saturating_sub(*l))
        .sum();
    let mut out = Vec::with_capacity(buf.len() + extra);
    let mut pos = 0usize;
    for (off, len, rep) in sorted {
        let end = (*off).min(buf.len());
        if end > pos {
            out.extend_from_slice(&buf[pos..end]);
        }
        out.extend_from_slice(rep.as_bytes());
        pos = (off + len).min(buf.len());
    }
    out.extend_from_slice(&buf[pos..]);
    out
}

/// Re-serialise the new items (raw slices, comma separated) with image refs
/// spliced in. Item bodies stay byte-for-byte; only the gaps between them are
/// normalised to `,`.
fn rewrite_items(body: &[u8], items: &[&RawValue], spans: &[(usize, usize, &str)]) -> String {
    let base = body.as_ptr() as usize;
    let mut out = String::with_capacity(body.len());
    out.push('[');
    for (i, it) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let raw = it.get();
        let off = raw.as_ptr() as usize - base;
        let end = off + raw.len();
        let local: Vec<(usize, usize, &str)> = spans
            .iter()
            .filter(|(o, l, _)| *o >= off && o + l <= end)
            .map(|(o, l, r)| (o - off, *l, *r))
            .collect();
        out.push_str(&String::from_utf8_lossy(&rewrite_spans(
            raw.as_bytes(),
            &local,
        )));
    }
    out.push(']');
    out
}

/// Replace every blob ref of a stored item list with its data URL.
async fn inline_blobs(st: &AppState, items_json: &str) -> Vec<u8> {
    let buf = items_json.as_bytes();
    let mut spans: Vec<(usize, usize, &str)> = Vec::new();
    let mut shas: Vec<&str> = Vec::new();
    for m in memchr::memmem::find_iter(buf, BLOB_PREFIX.as_bytes()) {
        let start = m + BLOB_PREFIX.len();
        let end = start
            + buf[start..]
                .iter()
                .position(|&c| !c.is_ascii_hexdigit())
                .unwrap_or(buf.len() - start);
        if end > start {
            spans.push((m, end - m, &items_json[start..end]));
            shas.push(&items_json[start..end]);
        }
    }
    if spans.is_empty() {
        return buf.to_vec();
    }
    let loaded = st.blobs.load_many(&shas).await;
    let replaced: Vec<(usize, usize, &str)> = spans
        .iter()
        .map(|(o, l, sha)| (*o, *l, loaded.get(*sha).map(|s| s.as_str()).unwrap_or(*sha)))
        .collect();
    rewrite_spans(buf, &replaced)
}

fn is_message(ty: Option<&str>) -> bool {
    matches!(ty, None | Some("") | Some("message"))
}

/// Borrowed string value; `None` when the JSON string carries escapes.
fn str_borrowed<'a>(raw: &'a RawValue) -> Option<&'a str> {
    serde_json::from_str(raw.get()).ok()
}

/// String value, borrowed when possible (escaped strings are unescaped into
/// an owned `Cow` instead of being rejected).
fn str_of<'a>(raw: &'a RawValue) -> Option<Cow<'a, str>> {
    let s = raw.get();
    match serde_json::from_str::<&str>(s) {
        Ok(v) => Some(Cow::Borrowed(v)),
        Err(_) => serde_json::from_str::<Cow<'a, str>>(s).ok(),
    }
}

// ---------------------------------------------------------------------------
// Translation: Responses request -> chat/completions
// ---------------------------------------------------------------------------

fn build_messages<'b>(
    instructions: Option<&'b str>,
    items: &[&'b RawValue],
    tail_text: Option<&'b str>,
    imgs: &mut VecDeque<Resolved<'b>>,
) -> Vec<ChatMsg<'b>> {
    let mut out = Vec::with_capacity(items.len() + 2);
    if let Some(s) = instructions {
        if !s.trim().is_empty() {
            out.push(ChatMsg {
                role: Cow::Borrowed("system"),
                content: Some(Content::Text(Cow::Borrowed(s))),
                tool_calls: None,
                tool_call_id: None,
            });
        }
    }
    let mut i = 0;
    while i < items.len() {
        let Ok(it) = serde_json::from_str::<ItemHead<'b>>(items[i].get()) else {
            i += 1;
            continue;
        };
        match it.ty.as_deref() {
            Some("function_call") => {
                let (calls, next) = collect_calls(items, i);
                if !calls.is_empty() {
                    out.push(ChatMsg {
                        role: Cow::Borrowed("assistant"),
                        content: Some(Content::Text(Cow::Borrowed(""))),
                        tool_calls: Some(calls),
                        tool_call_id: None,
                    });
                }
                i = next;
            }
            Some("function_call_output") => {
                let call_id = it.call_id.unwrap_or(Cow::Borrowed(""));
                let content = match it.output {
                    Some(raw) => str_of(raw).unwrap_or_else(|| Cow::Borrowed(raw.get())),
                    None => Cow::Borrowed(""),
                };
                out.push(ChatMsg {
                    role: Cow::Borrowed("tool"),
                    content: Some(Content::Text(content)),
                    tool_calls: None,
                    tool_call_id: Some(call_id),
                });
                i += 1;
            }
            ty if is_message(ty) => {
                // `developer` is the Responses-API spelling of system.
                let role = match it.role {
                    Some(r) if r == "developer" => Cow::Borrowed("system"),
                    Some(r) => r,
                    None => Cow::Borrowed("user"),
                };
                if role.as_ref() == "assistant" {
                    // Chat wants text and tool calls on one assistant message.
                    let (calls, next) = collect_calls(items, i + 1);
                    let content = content_to_chat(it.content, imgs)
                        .unwrap_or_else(|| Content::Text(Cow::Borrowed("")));
                    out.push(ChatMsg {
                        role: Cow::Borrowed("assistant"),
                        content: Some(content),
                        tool_calls: if calls.is_empty() { None } else { Some(calls) },
                        tool_call_id: None,
                    });
                    i = next;
                } else if let Some(c) = content_to_chat(it.content, imgs) {
                    out.push(ChatMsg {
                        role,
                        content: Some(c),
                        tool_calls: None,
                        tool_call_id: None,
                    });
                    i += 1;
                } else {
                    i += 1;
                }
            }
            // `reasoning`, `item_reference`, files, ... have no chat
            // equivalent and are dropped.
            _ => i += 1,
        }
    }
    // `input` given as a plain string is one user turn appended at the end.
    if let Some(t) = tail_text {
        out.push(ChatMsg {
            role: Cow::Borrowed("user"),
            content: Some(Content::Text(Cow::Borrowed(t))),
            tool_calls: None,
            tool_call_id: None,
        });
    }
    out
}

/// Collect a run of `function_call` items starting at `start`.
fn collect_calls<'b>(items: &[&'b RawValue], mut i: usize) -> (Vec<ChatCall<'b>>, usize) {
    let mut calls = Vec::new();
    while i < items.len() {
        let Ok(it) = serde_json::from_str::<ItemHead<'b>>(items[i].get()) else {
            break;
        };
        if it.ty.as_deref() != Some("function_call") {
            break;
        }
        let arguments = match it.arguments {
            Some(raw) => str_of(raw).unwrap_or_else(|| Cow::Borrowed(raw.get())),
            None => Cow::Borrowed("{}"),
        };
        calls.push(ChatCall {
            id: it.call_id.unwrap_or(Cow::Borrowed("")),
            ty: "function",
            function: ChatCallFn {
                name: it.name.unwrap_or(Cow::Borrowed("")),
                arguments,
            },
        });
        i += 1;
    }
    (calls, i)
}

/// Item content parts -> chat `content`. All-text collapses to a plain string
/// (widest upstream compatibility); anything with an image stays an array.
fn content_to_chat<'b>(
    c: Option<&'b RawValue>,
    imgs: &mut VecDeque<Resolved<'b>>,
) -> Option<Content<'b>> {
    let raw = c?;
    let s = raw.get();
    match s.as_bytes().first()? {
        // `str_of` falls back to unescaping into an owned `Cow`; borrowing
        // alone (`from_str::<&str>`) fails on any escaped character and used
        // to drop the whole message silently.
        b'"' => str_of(raw).map(Content::Text),
        b'[' => {
            let parts: Vec<PartHead<'b>> = serde_json::from_str(s).ok()?;
            let mut out: Vec<Part<'b>> = Vec::with_capacity(parts.len());
            let mut has_non_text = false;
            for p in parts {
                match p.ty.as_deref() {
                    Some("input_text") | Some("output_text") | Some("text")
                    | Some("summary_text") => {
                        if let Some(raw) = p.text {
                            out.push(Part::Text {
                                ty: "text",
                                text: RawOrStr::Raw(raw),
                            });
                        }
                    }
                    Some("refusal") => {
                        if let Some(raw) = p.refusal {
                            out.push(Part::Text {
                                ty: "text",
                                text: RawOrStr::Raw(raw),
                            });
                        }
                    }
                    Some("input_image") => {
                        if let Some(raw) = p.image_url {
                            has_non_text = true;
                            let url = match imgs.pop_front() {
                                Some(Resolved::Text(t)) => RawOrStr::Text(t),
                                _ => RawOrStr::Raw(raw),
                            };
                            out.push(Part::Image {
                                ty: "image_url",
                                image_url: ImageUrl {
                                    url,
                                    detail: p.detail,
                                },
                            });
                        }
                    }
                    _ => {}
                }
            }
            if out.is_empty() {
                return None;
            }
            if has_non_text {
                Some(Content::Parts(out))
            } else {
                let mut text = String::new();
                for p in &out {
                    if let Part::Text { text: t, .. } = p {
                        match t {
                            RawOrStr::Raw(raw) => {
                                if let Some(s) = str_of(raw) {
                                    text.push_str(&s);
                                }
                            }
                            RawOrStr::Text(c) => text.push_str(c),
                        }
                    }
                }
                Some(Content::Text(Cow::Owned(text)))
            }
        }
        _ => None,
    }
}

fn translate_tools<'a>(tools: Option<&'a RawValue>) -> Vec<ChatTool<'a>> {
    let Some(raw) = tools else { return Vec::new() };
    let Ok(arr) = serde_json::from_str::<Vec<ToolHead<'a>>>(raw.get()) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for t in arr {
        // Only `function` tools have a chat/completions equivalent; hosted
        // tools (web_search, file_search, ...) are silently dropped.
        if t.ty.as_deref() != Some("function") {
            continue;
        }
        let Some(name) = t.name.filter(|n| !n.is_empty()) else {
            continue;
        };
        out.push(ChatTool {
            ty: "function",
            function: ChatToolFn {
                name,
                description: t.description.and_then(str_of),
                parameters: t.parameters.filter(|p| p.get() != "null"),
                strict: t.strict,
            },
        });
    }
    out
}

fn translate_tool_choice<'a>(tc: Option<&'a RawValue>) -> Option<Tc<'a>> {
    let raw = tc?;
    let s = raw.get();
    match s.as_bytes().first()? {
        b'"' => serde_json::from_str::<&str>(s).ok().map(Tc::Mode),
        b'{' => {
            let Ok(head) = serde_json::from_str::<ItemHead<'a>>(s) else {
                return None;
            };
            match head.ty.as_deref() {
                Some("function") => head.name.map(|name| Tc::Fn {
                    ty: "function",
                    function: TcFn { name },
                }),
                Some("allowed_tools") | Some("auto") => Some(Tc::Mode("auto")),
                _ => None,
            }
        }
        _ => None,
    }
}

fn translate_text_format<'a>(text: Option<&'a RawValue>) -> Option<Rf<'a>> {
    let f = text?.get();
    #[derive(Deserialize)]
    struct Fmt<'a> {
        #[serde(borrow, default)]
        format: Option<&'a RawValue>,
    }
    let fmt = serde_json::from_str::<Fmt<'a>>(f).ok()?.format?;
    #[derive(Deserialize)]
    struct Spec<'a> {
        #[serde(borrow, rename = "type", default)]
        ty: Option<Cow<'a, str>>,
        #[serde(borrow, default)]
        name: Option<Cow<'a, str>>,
        #[serde(borrow, default)]
        schema: Option<&'a RawValue>,
        #[serde(default)]
        strict: Option<bool>,
    }
    let spec = serde_json::from_str::<Spec<'a>>(fmt.get()).ok()?;
    match spec.ty.as_deref()? {
        "json_schema" => Some(Rf::Schema {
            ty: "json_schema",
            json_schema: RfSchema {
                name: spec.name.unwrap_or(Cow::Borrowed("response")),
                schema: spec.schema?,
                strict: spec.strict.unwrap_or(false),
            },
        }),
        "json_object" => Some(Rf::JsonObject { ty: "json_object" }),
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
    if let Some(thinking) = m
        .get("reasoning_content")
        .or_else(|| m.get("reasoning"))
        .and_then(|r| r.as_str())
        .filter(|r| !r.is_empty())
    {
        out.push(json!({
            "type": "reasoning", "id": gen_id("rs"), "status": "completed",
            "summary": [],
            "content": [{ "type": "reasoning_text", "text": thinking }]
        }));
    }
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
fn req_meta(r: &Req, store: bool) -> Value {
    let pick = |v: Option<&RawValue>, d: Value| {
        v.and_then(|v| serde_json::from_str::<Value>(v.get()).ok())
            .unwrap_or(d)
    };
    json!({
        "instructions": r.instructions.as_deref().map(|s| json!(s)).unwrap_or(Value::Null),
        "max_output_tokens": r.max_output_tokens.map(|n| json!(n)).unwrap_or(Value::Null),
        "parallel_tool_calls": r.parallel_tool_calls.unwrap_or(true),
        "temperature": r.temperature.unwrap_or(1.0),
        "top_p": r.top_p.unwrap_or(1.0),
        "text": pick(r.text, json!({ "format": { "type": "text" } })),
        "tool_choice": pick(r.tool_choice, json!("auto")),
        "tools": pick(r.tools, json!([])),
        "truncation": r.truncation.as_deref().unwrap_or("disabled"),
        "metadata": pick(r.metadata, json!({})),
        "user": r.user.as_deref().map(|s| json!(s)).unwrap_or(Value::Null),
        "store": store,
        "reasoning": pick(r.reasoning, json!({ "effort": null, "summary": null })),
    })
}

/// `reasoning.effort` from a Responses `reasoning` object.
///
/// Borrowed when the value carries no escapes; values pass through verbatim
/// (`minimal` … `max`) so the upstream decides what it supports.
fn reasoning_effort<'a>(r: Option<&'a RawValue>) -> Option<Cow<'a, str>> {
    #[derive(Deserialize)]
    struct Effort<'a> {
        #[serde(borrow, default)]
        effort: Option<Cow<'a, str>>,
    }
    let e = serde_json::from_str::<Effort<'a>>(r?.get()).ok()?.effort?;
    (!e.trim().is_empty()).then_some(e)
}

/// Slot seed = first user message text of the conversation, so a turn chained
/// with `previous_response_id` lands on the same upstream account as turn one
/// (and matches what `/v1/chat/completions` would compute for the same text).
fn seed_of(items: &[&RawValue], tail_text: Option<&str>) -> u64 {
    for raw in items {
        let Ok(it) = serde_json::from_str::<ItemHead<'_>>(raw.get()) else {
            continue;
        };
        if !is_message(it.ty.as_deref()) {
            continue;
        }
        if it.role.as_deref() != Some("user") {
            continue;
        }
        let Some(text) = it.content.and_then(|c| first_text(c.get())) else {
            continue;
        };
        if !text.is_empty() {
            return crate::lb::fnv1a64(text.as_bytes());
        }
    }
    if let Some(t) = tail_text.filter(|t| !t.is_empty()) {
        return crate::lb::fnv1a64(t.as_bytes());
    }
    // No user text: hash the conversation head, which is stable per session.
    match items.first() {
        Some(raw) => crate::lb::fnv1a64(raw.get().as_bytes()),
        None => crate::lb::fnv1a64(b"[]"),
    }
}

/// Concatenated text of a `content` value (string or parts), borrowed.
fn first_text(c: &str) -> Option<Cow<'_, str>> {
    match c.as_bytes().first()? {
        b'"' => serde_json::from_str::<Cow<'_, str>>(c).ok(),
        b'[' => {
            #[derive(Deserialize)]
            struct P<'a> {
                #[serde(borrow, default)]
                text: Option<Cow<'a, str>>,
            }
            let parts: Vec<P<'_>> = serde_json::from_str(c).ok()?;
            let mut out = String::new();
            for p in parts {
                if let Some(t) = p.text {
                    out.push_str(&t);
                }
            }
            Some(Cow::Owned(out))
        }
        _ => None,
    }
}

/// Join two JSON arrays of items without re-encoding either of them.
fn splice_items(prev: &str, new: &str) -> String {
    let p = prev.trim();
    let n = new.trim();
    let p_empty = p.is_empty() || p == "[]";
    let n_empty = n.is_empty() || n == "[]";
    match (p_empty, n_empty) {
        (_, true) => {
            if p_empty {
                "[]".to_string()
            } else {
                p.to_string()
            }
        }
        (true, false) => n.to_string(),
        (false, false) => {
            let mut s = String::with_capacity(p.len() + n.len());
            s.push_str(&p[..p.len() - 1]);
            s.push(',');
            s.push_str(&n[1..]);
            s
        }
    }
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

    /// Serialise a message list with a bare `ChatReq` (bench harness only).
    fn ser(messages: Vec<ChatMsg<'_>>) -> String {
        let req = ChatReq {
            model: Cow::Borrowed("m"),
            messages,
            stream: None,
            stream_options: None,
            temperature: None,
            top_p: None,
            max_tokens: None,
            parallel_tool_calls: None,
            reasoning_effort: None,
            user: None,
            tools: None,
            tool_choice: None,
            response_format: None,
        };
        serde_json::to_string(&req).unwrap()
    }

    fn body_of(m: Vec<ChatMsg<'_>>) -> Vec<ChatMsg<'_>> {
        m
    }

    /// Translate a whole request body and return the outgoing chat payload.
    ///
    /// Goes through [`chat_req`] — the same mapping `create` uses — so field
    /// forwarding is pinned by these tests.
    fn chat_of(body: &str) -> Value {
        let r: Req<'_> = serde_json::from_str(body).unwrap();
        let input = r.input.as_ref().unwrap();
        let tail = match input {
            Input::Text(t) => Some(t.as_ref()),
            Input::Items(_) => None,
        };
        let mut q = VecDeque::new();
        let msgs = build_messages(r.instructions.as_deref(), input.items(), tail, &mut q);
        let model = r.model.clone().unwrap_or(Cow::Borrowed("m"));
        let chat = chat_req(&r, model, msgs, false);
        serde_json::to_value(&chat).unwrap()
    }

    #[test]
    fn string_input_becomes_user_message() {
        let chat = chat_of(r#"{"model":"m","input":"hello"}"#);
        assert_eq!(chat["messages"][0]["role"], "user");
        assert_eq!(chat["messages"][0]["content"], "hello");
    }

    #[test]
    fn instructions_become_system_message() {
        let chat = chat_of(r#"{"model":"m","instructions":"be terse","input":"hi"}"#);
        assert_eq!(chat["messages"][0]["role"], "system");
        assert_eq!(chat["messages"][0]["content"], "be terse");
        assert_eq!(chat["messages"][1]["role"], "user");
    }

    #[test]
    fn assistant_text_and_calls_merge_into_one_message() {
        let chat = chat_of(
            r#"{"model":"m","input":[
                {"type":"message","role":"user","content":[{"type":"input_text","text":"weather?"}]},
                {"type":"message","role":"assistant","content":[{"type":"output_text","text":"checking"}]},
                {"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{\"city\":\"x\"}"},
                {"type":"function_call_output","call_id":"call_1","output":"sunny"},
                {"type":"message","role":"user","content":[{"type":"input_text","text":"thanks"}]}
            ]}"#,
        );
        let msgs = chat["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 4, "{chat}");
        assert_eq!(msgs[0]["role"], "user");
        assert_eq!(msgs[1]["role"], "assistant");
        assert_eq!(msgs[1]["content"], "checking");
        assert_eq!(msgs[1]["tool_calls"][0]["id"], "call_1");
        assert_eq!(msgs[1]["tool_calls"][0]["function"]["name"], "get_weather");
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
        let chat = chat_of(
            r#"{"model":"m","input":[{"type":"message","role":"developer","content":"rules"}]}"#,
        );
        assert_eq!(chat["messages"][0]["role"], "system");
    }

    #[test]
    fn image_content_stays_array() {
        let chat = chat_of(
            r#"{"model":"m","input":[{"type":"message","role":"user","content":[
                {"type":"input_text","text":"what is this"},
                {"type":"input_image","image_url":"https://x/y.png","detail":"low"}
            ]}]}"#,
        );
        let c = chat["messages"][0]["content"].as_array().unwrap();
        assert_eq!(c[0]["text"], "what is this");
        assert_eq!(c[1]["type"], "image_url");
        assert_eq!(c[1]["image_url"]["url"], "https://x/y.png");
        assert_eq!(c[1]["image_url"]["detail"], "low");
    }

    #[test]
    fn text_only_parts_collapse_to_string() {
        let chat = chat_of(
            r#"{"model":"m","input":[{"type":"message","role":"user","content":[
                {"type":"input_text","text":"a"},{"type":"input_text","text":"b"}
            ]}]}"#,
        );
        assert_eq!(chat["messages"][0]["content"], "ab");
    }

    /// Escaped text must survive translation: borrowing alone fails on any
    /// escape (`\"`, `\n`, ...) and used to drop the whole message.
    #[test]
    fn escaped_text_survives_translation() {
        let chat = chat_of(
            r#"{"model":"m","instructions":"s","input":[{"type":"message","role":"user","content":"say \"hi\"\nnow"}]}"#,
        );
        let msgs = chat["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2, "{chat}");
        assert_eq!(msgs[1]["role"], "user");
        assert_eq!(msgs[1]["content"], "say \"hi\"\nnow");
    }

    #[test]
    fn escaped_text_parts_collapse_without_loss() {
        let chat = chat_of(
            r#"{"model":"m","input":[{"type":"message","role":"user","content":[
                {"type":"input_text","text":"line \"one\""},{"type":"input_text","text":"\nline two"}
            ]}]}"#,
        );
        assert_eq!(chat["messages"][0]["content"], "line \"one\"\nline two");
    }

    /// `reasoning.effort` must reach the upstream as `reasoning_effort`,
    /// otherwise every request silently answers in non-reasoning mode.
    #[test]
    fn reasoning_effort_forwarded_as_chat_field() {
        let chat = chat_of(r#"{"model":"m","reasoning":{"effort":"high"},"input":"hi"}"#);
        assert_eq!(chat["reasoning_effort"], "high");
    }

    #[test]
    fn reasoning_absent_stays_absent() {
        let chat = chat_of(r#"{"model":"m","input":"hi"}"#);
        assert!(chat.get("reasoning_effort").is_none(), "{chat}");
    }

    #[test]
    fn reasoning_echoed_in_response_meta() {
        let r: Req<'_> =
            serde_json::from_str(r#"{"model":"m","reasoning":{"effort":"low"},"input":"hi"}"#)
                .unwrap();
        let meta = req_meta(&r, true);
        assert_eq!(meta["reasoning"]["effort"], "low");
    }

    /// Non-streaming: `reasoning_content` becomes a reasoning output item
    /// ahead of the message item.
    #[test]
    fn non_stream_reasoning_becomes_item() {
        let msg = serde_json::json!({"content":"answer","reasoning_content":"think"});
        let (out, text) = output_from_message(Some(&msg));
        assert_eq!(out[0]["type"], "reasoning");
        assert_eq!(out[0]["content"][0]["text"], "think");
        assert_eq!(out[1]["type"], "message");
        assert_eq!(text, "answer");
    }

    #[test]
    fn function_tools_translate_and_hosted_tools_drop() {
        let body = r#"{"model":"m","input":"hi","tools":[
            {"type":"function","name":"f","description":"d","parameters":{"type":"object"},"strict":true},
            {"type":"web_search_preview"}
        ]}"#;
        let r: Req<'_> = serde_json::from_str(body).unwrap();
        let tools = translate_tools(r.tools);
        assert_eq!(tools.len(), 1);
        let j = serde_json::to_value(&tools[0]).unwrap();
        assert_eq!(j["function"]["name"], "f");
        assert_eq!(j["function"]["strict"], true);
        assert_eq!(j["function"]["parameters"]["type"], "object");
    }

    #[test]
    fn tool_choice_shapes() {
        let raw: &RawValue = serde_json::from_str(r#""auto""#).unwrap();
        assert_eq!(
            serde_json::to_value(translate_tool_choice(Some(raw)).unwrap()).unwrap(),
            json!("auto")
        );
        let raw: &RawValue = serde_json::from_str(r#"{"type":"function","name":"f"}"#).unwrap();
        assert_eq!(
            serde_json::to_value(translate_tool_choice(Some(raw)).unwrap()).unwrap(),
            json!({"type":"function","function":{"name":"f"}})
        );
        let raw: &RawValue =
            serde_json::from_str(r#"{"type":"allowed_tools","mode":"auto","tools":[]}"#).unwrap();
        assert_eq!(
            serde_json::to_value(translate_tool_choice(Some(raw)).unwrap()).unwrap(),
            json!("auto")
        );
    }

    #[test]
    fn text_format_translates() {
        let raw: &RawValue = serde_json::from_str(
            r#"{"format":{"type":"json_schema","name":"s","schema":{"type":"object"},"strict":true}}"#,
        )
        .unwrap();
        let rf = serde_json::to_value(translate_text_format(Some(raw)).unwrap()).unwrap();
        assert_eq!(rf["type"], "json_schema");
        assert_eq!(rf["json_schema"]["name"], "s");
        assert_eq!(rf["json_schema"]["strict"], true);
        let raw: &RawValue = serde_json::from_str(r#"{"format":{"type":"text"}}"#).unwrap();
        assert!(translate_text_format(Some(raw)).is_none());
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
        let body = r#"[
            {"type":"message","role":"user","content":[{"type":"input_text","text":"first"}]},
            {"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]},
            {"type":"message","role":"user","content":[{"type":"input_text","text":"second"}]}
        ]"#;
        let items: Vec<&RawValue> = serde_json::from_str(body).unwrap();
        assert_eq!(seed_of(&items, None), crate::lb::fnv1a64(b"first"));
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

    #[test]
    fn splice_items_edges() {
        assert_eq!(splice_items("[]", "[]"), "[]");
        assert_eq!(splice_items("[]", r#"[{"a":1}]"#), r#"[{"a":1}]"#);
        assert_eq!(splice_items(r#"[{"a":1}]"#, "[]"), r#"[{"a":1}]"#);
        assert_eq!(
            splice_items(r#"[{"a":1}]"#, r#"[{"b":2},{"c":3}]"#),
            r#"[{"a":1},{"b":2},{"c":3}]"#
        );
    }

    #[test]
    fn rewrite_spans_substitutes_exact_ranges() {
        let buf = br#"[{"u":"data:image/png;base64,AAAA"},{"u":"x"}]"#;
        let needle = b"data:image/png;base64,AAAA";
        let off = buf.windows(needle.len()).position(|w| w == needle).unwrap();
        let out = rewrite_spans(buf, &[(off, needle.len(), "agnesproxy://blob/ab12")]);
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s, r#"[{"u":"agnesproxy://blob/ab12"},{"u":"x"}]"#);
        // Unchanged when there is nothing to replace.
        assert_eq!(rewrite_spans(buf, &[]), buf.to_vec());
    }

    /// `cargo test --release bench_ -- --ignored --nocapture`
    #[ignore]
    #[test]
    fn bench_big_image_translation() {
        let img = "Q".repeat(8 << 20);
        let body = format!(
            r#"{{"model":"m","input":[{{"type":"message","role":"user","content":[
                {{"type":"input_text","text":"look"}},
                {{"type":"input_image","image_url":"data:image/png;base64,{img}"}}
            ]}}]}}"#
        );
        // Old path: full Value tree, deep clone of history, re-serialise.
        let t = Instant::now();
        let v: Value = serde_json::from_slice(body.as_bytes()).unwrap();
        let value_parse = t.elapsed();
        let t = Instant::now();
        let v2 = v.clone();
        let history_clone = t.elapsed();
        let t = Instant::now();
        let old_out = serde_json::to_vec(&v2).unwrap();
        let reserialise = t.elapsed();
        // New path: borrowed parse, translate, one write.
        let t = Instant::now();
        let r: Req<'_> = serde_json::from_str(&body).unwrap();
        let borrowed_parse = t.elapsed();
        let t = Instant::now();
        let input = r.input.as_ref().unwrap();
        let mut q = VecDeque::new();
        let msgs = build_messages(None, input.items(), None, &mut q);
        let out = ser(body_of(msgs));
        let translate = t.elapsed();
        println!(
            "8 MiB image body (debug build):
  Value parse {value_parse:?} + clone {history_clone:?} + reserialise {reserialise:?} = {:?}
  borrowed parse {borrowed_parse:?} + translate+write {translate:?} = {:?}",
            value_parse + history_clone + reserialise,
            borrowed_parse + translate
        );
        assert!(old_out.len() > 0 && out.len() >= img.len());

        // Turn N of the same conversation: history keeps a blob ref, the
        // payload is fetched from the blob store instead of being re-encoded
        // into (and out of) the stored item list.
        let hist = format!(
            r#"{{"model":"m","input":[{{"type":"message","role":"user","content":[{{"type":"input_text","text":"look"}},{{"type":"input_image","image_url":"agnesproxy://blob/{sha}"}}]}},{{"type":"message","role":"assistant","content":[{{"type":"output_text","text":"a cat"}}]}}]}}"#,
            sha = "a".repeat(64)
        );
        let blob = format!("data:image/png;base64,{img}");
        let t = Instant::now();
        let r: Req<'_> = serde_json::from_str(&hist).unwrap();
        let mut q = VecDeque::new();
        q.push_back(Resolved::Text(Cow::Borrowed(blob.as_str())));
        let msgs = build_messages(None, r.input.as_ref().unwrap().items(), None, &mut q);
        let out2 = ser(msgs);
        let turn_n = t.elapsed();
        println!(
            "  turn N (deduped history {} B): parse+translate+write {:?}, stored list {} B",
            hist.len(),
            turn_n,
            hist.len()
        );
        assert!(out2.len() >= img.len());
    }

    #[test]
    fn big_body_is_translated_without_duplicating_images() {
        // 8 MiB of base64: the translation must keep it intact, exactly once.
        let img = "Q".repeat(8 * 1024 * 1024);
        let body = format!(
            r#"{{"model":"m","input":[{{"type":"message","role":"user","content":[
                {{"type":"input_text","text":"look"}},
                {{"type":"input_image","image_url":"data:image/png;base64,{img}"}}
            ]}}]}}"#
        );
        let r: Req<'_> = serde_json::from_str(&body).unwrap();
        let input = r.input.as_ref().unwrap();
        let mut q = VecDeque::new();
        let msgs = build_messages(None, input.items(), None, &mut q);
        let out = ser(msgs);
        assert!(out.len() >= img.len(), "image bytes must survive");
        assert!(out.contains(&img), "image payload must be intact");
        assert_eq!(out.matches("data:image/png;base64,").count(), 1);
    }
    #[test]
    fn inline_image_is_verbatim_and_history_refs_resolve() {
        // Inline payload of the current request: emitted byte-for-byte.
        let body = r#"{"model":"m","input":[{"type":"message","role":"user","content":[
            {"type":"input_image","image_url":"data:image/png;base64,AAAA"}]}]}"#;
        let r: Req<'_> = serde_json::from_str(body).unwrap();
        let mut q = VecDeque::new();
        q.push_back(Resolved::Raw);
        let msgs = build_messages(None, r.input.as_ref().unwrap().items(), None, &mut q);
        let chat: Value = serde_json::from_str(&ser(msgs)).unwrap();
        assert_eq!(
            chat["messages"][0]["content"][0]["image_url"]["url"],
            "data:image/png;base64,AAAA"
        );

        // History keeps a blob ref: the chat request must carry the payload,
        // never the ref itself.
        let body = r#"{"model":"m","input":[{"type":"message","role":"user","content":[
            {"type":"input_image","image_url":"agnesproxy://blob/ab12"}]}]}"#;
        let r: Req<'_> = serde_json::from_str(body).unwrap();
        let mut q = VecDeque::new();
        q.push_back(Resolved::Text(Cow::Borrowed("data:image/png;base64,BBBB")));
        let msgs = build_messages(None, r.input.as_ref().unwrap().items(), None, &mut q);
        let chat: Value = serde_json::from_str(&ser(msgs)).unwrap();
        assert_eq!(
            chat["messages"][0]["content"][0]["image_url"]["url"],
            "data:image/png;base64,BBBB"
        );
    }

    #[test]
    fn rewrite_items_replaces_only_the_payload() {
        let body = br#"{"model":"m","input":[
            {"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:image/png;base64,AAAA"}]},
            {"type":"message","role":"user","content":[{"type":"input_text","text":"keep"}]}
        ]}"#;
        let r: Req<'_> = serde_json::from_str(std::str::from_utf8(body).unwrap()).unwrap();
        let items = r.input.as_ref().unwrap().items().to_vec();
        let needle = "data:image/png;base64,AAAA";
        let off = body
            .windows(needle.len())
            .position(|w| w == needle.as_bytes())
            .unwrap();
        let out = rewrite_items(
            body,
            &items,
            &[(off, needle.len(), "agnesproxy://blob/cafe")],
        );
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v[0]["content"][0]["image_url"], "agnesproxy://blob/cafe");
        assert_eq!(v[1]["content"][0]["text"], "keep");
        assert!(!out.contains("data:image/png"));
    }
}
