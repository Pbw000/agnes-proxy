//! OpenAI Responses API (`/v1/responses`) implemented on top of the upstream
//! chat/completions endpoint.
//!
//! * Conversation state (`previous_response_id`) is local: resolving a chain is
//!   one cache hit (or one SQLite row) instead of a second upstream round trip.
//! * The translated request goes through the same slot hash / probe / marking
//!   loop as `/v1/chat/completions`, seeded by the *first* user message of the
//!   conversation.
//! * The request is parsed borrowed and serialised in one pass; image payloads
//!   are content-addressed in [`crate::blobs`] so a stored conversation keeps a
//!   64-byte ref instead of megabytes of base64 per turn.
//!
//! ```text
//! POST   /v1/responses                    create (stream | non-stream)
//! GET    /v1/responses/{id}               read a stored response
//! GET    /v1/responses/{id}/input_items   full item list (input + output)
//! DELETE /v1/responses/{id}               drop a stored response
//! ```

pub mod history;
pub mod images;
pub mod output;
pub mod request;
pub mod stream;
pub mod translate;

use self::history::{HistoryError, RespCache};
use self::images::{
    ImgKind, Resolved, classify_image, for_each_image, inline_blobs, ref_spans, rewrite_items,
    splice_items,
};
use self::output::{
    ChatResponse, Meta, ResponseObject, finish_state, output_from_message, usage_from_chat,
};
use self::request::{Input, Req, TextItem, TextPart};
use self::translate::{build_messages, chat_req, seed_of};
use crate::app::AppState;
use crate::error::{ApiError, ForwardError};
use crate::gateway::{self, Forward};
use crate::http;
use crate::peek;
use crate::time::{gen_id, now_secs};
use crate::users::User;
use axum::body::to_bytes;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use serde::Serialize;
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Instant;

/// Request-level failure of the Responses surface.
#[derive(Debug, thiserror::Error)]
enum CreateError {
    #[error(transparent)]
    Api(#[from] ApiError),
    #[error(transparent)]
    Forward(#[from] ForwardError),
    #[error("previous response not found")]
    PreviousNotFound { id: String },
    #[error("upstream rejected the translated request")]
    UpstreamRejected { status: StatusCode, body: String },
}

impl IntoResponse for CreateError {
    fn into_response(self) -> Response {
        match self {
            Self::Api(e) => e.into_response(),
            Self::Forward(e) => e.into_response(),
            Self::PreviousNotFound { id } => http::responses_error(
                StatusCode::BAD_REQUEST,
                &format!("previous response '{id}' not found"),
            ),
            Self::UpstreamRejected { status, body } => http::raw_json(status, body),
        }
    }
}

impl From<HistoryError> for CreateError {
    fn from(e: HistoryError) -> Self {
        Self::Api(ApiError::History(e))
    }
}

/// `POST /v1/responses`
pub async fn create(State(st): State<AppState>, req: Request) -> Response {
    match create_inner(&st, req).await {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

async fn create_inner(st: &AppState, req: Request) -> Result<Response, CreateError> {
    let started = Instant::now();
    let (parts, body) = req.into_parts();
    let Some(user) = gateway::authenticate(st, &parts.headers) else {
        return Err(ApiError::InvalidKey.into());
    };
    if let Some(resp) = gateway::rpm_gate(&user) {
        return Ok(resp);
    }
    let body = to_bytes(body, st.cfg.max_body_bytes)
        .await
        .map_err(|_| ApiError::BodyTooLarge)?;
    // Borrowed parse: no Value tree, no string copies.
    let r: Req<'_> = serde_json::from_slice(&body).map_err(ApiError::InvalidJson)?;

    let model = r.model.as_deref().unwrap_or("").trim();
    if model.is_empty() {
        return Err(ApiError::MissingParam { param: "model" }.into());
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
        return Err(ApiError::MissingParam { param: "input" }.into());
    };
    if input.is_empty() {
        return Err(ApiError::EmptyParam { param: "input" }.into());
    }
    let prev = match prev_id.as_deref() {
        Some(id) => match history::load(st, &user, id).await? {
            Some(p) => Some(p),
            None => {
                return Err(CreateError::PreviousNotFound { id: id.to_string() });
            }
        },
        None => None,
    };
    let tail_text = input.text();
    let mut items: Vec<&RawValue> = prev.as_ref().map(|p| p.items()).unwrap_or_default();
    items.extend_from_slice(input.items());
    if items.is_empty() && tail_text.is_none() {
        return Err(ApiError::NoContent.into());
    }

    // ---- images: dedupe new payloads, load referenced blobs -------------
    let mut dedupe_spans: Vec<(usize, usize)> = Vec::new();
    let mut blob_shas: Vec<&str> = Vec::new();
    for_each_image(&items, |url| match classify_image(url, &body) {
        ImgKind::Inline => dedupe_spans.push(span_of(url, &body)),
        ImgKind::Blob(sha) => blob_shas.push(sha),
        ImgKind::Keep => {}
    });
    // Refs are what gets *stored*; payloads stay in the blob store and are
    // materialised only for requests that reference them.
    let refs: Vec<String> = st
        .blobs
        .put_spans(body.clone(), dedupe_spans.clone())
        .await
        .map_err(ApiError::Blobs)?
        .into_iter()
        .map(|sha| format!("{}{sha}", crate::blobs::BLOB_PREFIX))
        .collect();
    let loaded = st.blobs.load_many(&blob_shas).await;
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
        return Err(ApiError::NoContent.into());
    }
    let seed = seed_of(&items, tail_text);
    let chat = chat_req(&r, Cow::Borrowed(model), messages, want_stream);
    let mut buf = Vec::with_capacity(body.len() + 4096);
    serde_json::to_writer(&mut buf, &chat).map_err(ApiError::Encode)?;
    drop(chat);
    let chat_body = Bytes::from(buf);

    // ---- persistable form: raw new items with image refs spliced in -----
    let spans = ref_spans(&dedupe_spans, &refs);
    let new_items_json = match input {
        Input::Items(_) => rewrite_items(&body, input.items(), &spans),
        Input::Text(text) => serde_json::to_string(&[TextItem {
            ty: "message",
            role: "user",
            content: [TextPart {
                ty: "input_text",
                text,
            }],
        }])
        .map_err(ApiError::Encode)?,
    };
    let full_items_json = Arc::new(splice_items(
        prev.as_ref().map(|p| p.items_json.as_str()).unwrap_or("[]"),
        &new_items_json,
    ));

    let mut hdrs = HeaderMap::new();
    hdrs.insert("content-type", HeaderValue::from_static("application/json"));
    let out = gateway::forward(
        st,
        &user,
        Forward {
            method: Method::POST,
            target: "/v1/chat/completions",
            headers: &hdrs,
            body: &chat_body,
            seed,
            model,
            pinned: None,
            log_path: "/v1/responses",
            started,
        },
    )
    .await?;
    drop(chat_body);

    let meta = Meta::from_req(&r, store);
    let model = model.to_string();
    if out.code >= 400 {
        // Upstream rejected the translated request: relay its error verbatim.
        let status = out.resp.status();
        let text = out.resp.text().await.unwrap_or_default();
        return Err(CreateError::UpstreamRejected { status, body: text });
    }

    if want_stream {
        Ok(stream::stream_response(
            st.clone(),
            user,
            out.resp,
            meta,
            model,
            prev_id,
            full_items_json,
            store,
        ))
    } else {
        json_response(
            st,
            &user,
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

/// Byte span of a borrowed URL inside the request buffer.
fn span_of(url: &str, body: &[u8]) -> (usize, usize) {
    let base = body.as_ptr() as usize;
    (url.as_ptr() as usize - base, url.len())
}

#[allow(clippy::too_many_arguments)]
async fn json_response(
    st: &AppState,
    user: &User,
    resp: reqwest::Response,
    meta: Meta,
    model: String,
    prev_id: Option<String>,
    items_json: Arc<String>,
    store: bool,
) -> Result<Response, CreateError> {
    let bytes = resp.bytes().await.map_err(|_| ApiError::UpstreamBody)?;
    let chat: ChatResponse<'_> =
        serde_json::from_slice(&bytes).map_err(|_| ApiError::UpstreamBody)?;
    let choice = chat.choices.first();
    let output = output_from_message(choice.and_then(|c| c.message.as_ref()));
    let finish = choice
        .and_then(|c| c.finish_reason.as_deref())
        .unwrap_or("stop");
    let (status, incomplete) = finish_state(finish);
    let mut r = ResponseObject::new(gen_id("resp"), now_secs(), model, prev_id, meta, status);
    r.output = output;
    r.usage = usage_from_chat(chat.usage.as_ref());
    r.incomplete_details = incomplete;
    r.normalize();
    if store {
        history::persist(st, user, &r, items_json);
    }
    Ok(http::raw_json(StatusCode::OK, r.to_json_string()))
}

/// `GET /v1/responses/{id}`
#[axum::debug_handler]
pub async fn get(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    match load_for(&st, req.headers(), &id).await {
        Ok(s) => http::raw_json(StatusCode::OK, s.to_object().to_json_string()),
        Err(e) => e.into_response(),
    }
}

#[derive(Serialize)]
struct ItemList<'a> {
    object: &'static str,
    data: &'a RawValue,
    first_id: Option<&'a str>,
    last_id: Option<&'a str>,
    has_more: bool,
}

fn item_id(raw: &RawValue) -> Option<&str> {
    peek::top_level_str(raw.get().as_bytes(), &[b"id"])
}

/// `GET /v1/responses/{id}/input_items`
#[axum::debug_handler]
pub async fn input_items(
    State(st): State<AppState>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    let s = match load_for(&st, req.headers(), &id).await {
        Ok(s) => s,
        Err(e) => return e.into_response(),
    };
    let items = s.items();
    let first = items.first().copied().and_then(item_id);
    let last = items.last().copied().and_then(item_id);
    // Blob refs are inlined so clients never see `agnesproxy://` URLs.
    let inlined = inline_blobs(&st, &s.items_json).await;
    let text = match String::from_utf8(inlined) {
        Ok(t) => t,
        Err(_) => return ApiError::UpstreamBody.into_response(),
    };
    let data = match RawValue::from_string(text) {
        Ok(v) => v,
        Err(_) => return ApiError::UpstreamBody.into_response(),
    };
    http::json_response(
        StatusCode::OK,
        &ItemList {
            object: "list",
            data: &data,
            first_id: first,
            last_id: last,
            has_more: false,
        },
    )
}

#[derive(Serialize)]
struct Deleted {
    id: String,
    object: &'static str,
    deleted: bool,
}

/// `DELETE /v1/responses/{id}`
pub async fn delete(State(st): State<AppState>, Path(id): Path<String>, req: Request) -> Response {
    let user = match authenticate_request(&st, req.headers()) {
        Ok(u) => u,
        Err(e) => return e.into_response(),
    };
    let key = id.clone();
    let uid = user.id;
    let removed = match st.store.run(move |s| s.delete_response(&key, uid)).await {
        Ok(b) => b,
        Err(e) => return ApiError::History(e.into()).into_response(),
    };
    if !removed {
        return http::responses_error(StatusCode::NOT_FOUND, &format!("response '{id}' not found"));
    }
    st.history_cache.remove(&id);
    http::json_response(
        StatusCode::OK,
        &Deleted {
            id,
            object: "response.deleted",
            deleted: true,
        },
    )
}

async fn load_for(
    st: &AppState,
    headers: &HeaderMap,
    id: &str,
) -> Result<Arc<history::Stored>, Response> {
    let user = authenticate_request(st, headers)?;
    match history::load(st, &user, id).await {
        Ok(Some(s)) => Ok(s),
        Ok(None) => Err(http::responses_error(
            StatusCode::NOT_FOUND,
            &format!("response '{id}' not found"),
        )),
        Err(e) => Err(ApiError::History(e).into_response()),
    }
}

fn authenticate_request(st: &AppState, headers: &HeaderMap) -> Result<Arc<User>, Response> {
    let Some(user) = gateway::authenticate(st, headers) else {
        return Err(ApiError::InvalidKey.into_response());
    };
    if let Some(resp) = gateway::rpm_gate(&user) {
        return Err(resp);
    }
    Ok(user)
}

/// Used by the app bootstrap.
pub fn new_cache(cap: usize) -> RespCache {
    RespCache::new(cap)
}
