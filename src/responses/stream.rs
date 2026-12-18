//! Streaming: chat/completions SSE → Responses SSE events.
//!
//! Every event body is a typed struct; `response` payloads are serialised
//! straight from the live [`ResponseObject`], so no `Value` tree is built.

use super::history;
use super::output::{
    ChatChunk, ContentPart, ItemStatus, Meta, OutputItem, RespStatus, ResponseError,
    ResponseObject, ToolCallDelta, finish_state, usage_from_chat,
};
use crate::app::AppState;
use crate::sse::SseReader;
use crate::time::{gen_id, now_secs};
use crate::users::User;
use axum::body::Body;
use axum::http::HeaderValue;
use axum::response::Response;
use bytes::Bytes;
use futures_util::stream;
use serde::Serialize;
use serde_json::value::RawValue;
use std::sync::Arc;
use tokio::sync::mpsc;

// ---------------------------------------------------------------------------
// Event payloads (type + sequence_number + payload fields)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct ResponseEvent<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    sequence_number: u64,
    response: &'a ResponseObject,
}

#[derive(Serialize)]
struct ItemEvent<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    sequence_number: u64,
    output_index: usize,
    item: &'a OutputItem,
}

#[derive(Serialize)]
struct PartEvent<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    sequence_number: u64,
    item_id: &'a str,
    output_index: usize,
    content_index: u32,
    part: &'a ContentPart,
}

#[derive(Serialize)]
struct DeltaEvent<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    sequence_number: u64,
    item_id: &'a str,
    output_index: usize,
    content_index: u32,
    delta: &'a str,
}

#[derive(Serialize)]
struct TextEvent<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    sequence_number: u64,
    item_id: &'a str,
    output_index: usize,
    content_index: u32,
    text: &'a str,
}

#[derive(Serialize)]
struct ArgsDeltaEvent<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    sequence_number: u64,
    item_id: &'a str,
    output_index: usize,
    delta: &'a str,
}

#[derive(Serialize)]
struct ArgsDoneEvent<'a> {
    #[serde(rename = "type")]
    ty: &'static str,
    sequence_number: u64,
    item_id: &'a str,
    output_index: usize,
    arguments: &'a str,
}

// ---------------------------------------------------------------------------
// Streamer
// ---------------------------------------------------------------------------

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

pub struct Streamer {
    r: ResponseObject,
    tx: mpsc::Sender<Bytes>,
    msg: Option<MsgState>,
    reason: Option<ReasonState>,
    tools: Vec<ToolState>,
    finish: Option<String>,
    failure: Option<String>,
    seq: u64,
}

impl Streamer {
    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    /// Serialise one SSE frame into a single buffer and queue it.
    async fn send<T: Serialize>(&self, name: &'static str, event: &T) -> bool {
        let mut buf: Vec<u8> = Vec::with_capacity(256);
        buf.extend_from_slice(b"event: ");
        buf.extend_from_slice(name.as_bytes());
        buf.extend_from_slice(b"\ndata: ");
        if serde_json::to_writer(&mut buf, event).is_err() {
            return false;
        }
        buf.extend_from_slice(b"\n\n");
        self.tx.send(Bytes::from(buf)).await.is_ok()
    }

    async fn emit_response(&mut self, name: &'static str) -> bool {
        let seq = self.next_seq();
        let event = ResponseEvent {
            ty: name,
            sequence_number: seq,
            response: &self.r,
        };
        self.send(name, &event).await
    }

    async fn emit_item(&mut self, name: &'static str, index: usize) -> bool {
        let seq = self.next_seq();
        let item = self.r.output[index].clone();
        let event = ItemEvent {
            ty: name,
            sequence_number: seq,
            output_index: index,
            item: &item,
        };
        self.send(name, &event).await
    }

    async fn emit_part(&mut self, name: &'static str, item_id: &str, index: usize) -> bool {
        let seq = self.next_seq();
        let part = ContentPart::OutputText {
            text: String::new(),
            annotations: Vec::new(),
        };
        let event = PartEvent {
            ty: name,
            sequence_number: seq,
            item_id,
            output_index: index,
            content_index: 0,
            part: &part,
        };
        self.send(name, &event).await
    }

    async fn emit_part_done(
        &mut self,
        name: &'static str,
        item_id: &str,
        index: usize,
        text: &str,
    ) -> bool {
        let seq = self.next_seq();
        let part = ContentPart::OutputText {
            text: text.to_string(),
            annotations: Vec::new(),
        };
        let event = PartEvent {
            ty: name,
            sequence_number: seq,
            item_id,
            output_index: index,
            content_index: 0,
            part: &part,
        };
        self.send(name, &event).await
    }

    /// Open the reasoning item on the first `reasoning_content` delta.
    async fn push_reasoning(&mut self, text: &str) -> bool {
        if self.reason.is_none() {
            let id = gen_id("rs");
            let index = self.r.output.len();
            self.r.output.push(OutputItem::reasoning(id.clone()));
            if !self.emit_item("response.output_item.added", index).await {
                return false;
            }
            self.reason = Some(ReasonState {
                id,
                text: String::new(),
                index,
            });
        }
        let (id, index) = {
            let state = self.reason.as_mut().expect("reason just created");
            state.text.push_str(text);
            (state.id.clone(), state.index)
        };
        let seq = self.next_seq();
        let event = DeltaEvent {
            ty: "response.reasoning_text.delta",
            sequence_number: seq,
            item_id: &id,
            output_index: index,
            content_index: 0,
            delta: text,
        };
        self.send("response.reasoning_text.delta", &event).await
    }

    /// Open the message item on the first content delta and stream its text.
    async fn push_text(&mut self, text: &str) -> bool {
        if self.msg.is_none() {
            let id = gen_id("msg");
            let index = self.r.output.len();
            self.r.output.push(OutputItem::message(id.clone()));
            if !self.emit_item("response.output_item.added", index).await {
                return false;
            }
            if !self
                .emit_part("response.content_part.added", &id, index)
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
        let (id, index) = {
            let state = self.msg.as_mut().expect("msg just created");
            state.text.push_str(text);
            (state.id.clone(), state.index)
        };
        let seq = self.next_seq();
        let event = DeltaEvent {
            ty: "response.output_text.delta",
            sequence_number: seq,
            item_id: &id,
            output_index: index,
            content_index: 0,
            delta: text,
        };
        self.send("response.output_text.delta", &event).await
    }

    /// One chat `delta.tool_calls[]` fragment (the first carries id/name).
    async fn push_tool(&mut self, tc: &ToolCallDelta<'_>) -> bool {
        let key = tc.index.unwrap_or(0);
        let pos = match self.tools.iter().position(|t| t.key == key) {
            Some(p) => p,
            None => {
                let id = gen_id("fc");
                let call_id = tc
                    .id
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| gen_id("call"));
                let name = tc
                    .function
                    .as_ref()
                    .and_then(|f| f.name.as_deref())
                    .unwrap_or("")
                    .to_string();
                let index = self.r.output.len();
                self.r
                    .output
                    .push(OutputItem::function_call(id.clone(), call_id, name));
                if !self.emit_item("response.output_item.added", index).await {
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
        if let Some(args) = tc.function.as_ref().and_then(|f| f.arguments.as_deref())
            && !args.is_empty()
        {
            {
                let (id, index, full) = {
                    let t = &mut self.tools[pos];
                    t.args.push_str(args);
                    (t.id.clone(), t.index, t.args.clone())
                };
                self.r.output[index].set_arguments(&full);
                let seq = self.next_seq();
                let event = ArgsDeltaEvent {
                    ty: "response.function_call_arguments.delta",
                    sequence_number: seq,
                    item_id: &id,
                    output_index: index,
                    delta: args,
                };
                return self
                    .send("response.function_call_arguments.delta", &event)
                    .await;
            }
        }
        true
    }

    /// Close every open item in output order.
    async fn finish(&mut self) -> bool {
        if let Some(r) = self.reason.take() {
            self.r.output[r.index].set_status(ItemStatus::Completed);
            self.r.output[r.index].set_reasoning_text(&r.text);
            let seq = self.next_seq();
            let event = TextEvent {
                ty: "response.reasoning_text.done",
                sequence_number: seq,
                item_id: &r.id,
                output_index: r.index,
                content_index: 0,
                text: &r.text,
            };
            if !self.send("response.reasoning_text.done", &event).await {
                return false;
            }
            if !self.emit_item("response.output_item.done", r.index).await {
                return false;
            }
        }
        if let Some(m) = self.msg.take() {
            self.r.output[m.index].set_status(ItemStatus::Completed);
            self.r.output[m.index].set_message_text(&m.text);
            let seq = self.next_seq();
            let event = TextEvent {
                ty: "response.output_text.done",
                sequence_number: seq,
                item_id: &m.id,
                output_index: m.index,
                content_index: 0,
                text: &m.text,
            };
            if !self.send("response.output_text.done", &event).await {
                return false;
            }
            if !self
                .emit_part_done("response.content_part.done", &m.id, m.index, &m.text)
                .await
            {
                return false;
            }
            if !self.emit_item("response.output_item.done", m.index).await {
                return false;
            }
        }
        for i in 0..self.tools.len() {
            let (id, index, args) = {
                let t = &self.tools[i];
                (t.id.clone(), t.index, t.args.clone())
            };
            self.r.output[index].set_status(ItemStatus::Completed);
            let seq = self.next_seq();
            let event = ArgsDoneEvent {
                ty: "response.function_call_arguments.done",
                sequence_number: seq,
                item_id: &id,
                output_index: index,
                arguments: &args,
            };
            if !self
                .send("response.function_call_arguments.done", &event)
                .await
            {
                return false;
            }
            if !self.emit_item("response.output_item.done", index).await {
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
            let id = self.r.output[index].id().to_string();
            self.r.output[index].set_status(ItemStatus::Completed);
            self.r.output[index].set_message_text("");
            let seq = self.next_seq();
            let done = TextEvent {
                ty: "response.output_text.done",
                sequence_number: seq,
                item_id: &id,
                output_index: index,
                content_index: 0,
                text: "",
            };
            if !self.send("response.output_text.done", &done).await {
                return false;
            }
            if !self
                .emit_part_done("response.content_part.done", &id, index, "")
                .await
            {
                return false;
            }
            if !self.emit_item("response.output_item.done", index).await {
                return false;
            }
        }
        true
    }
}

// ---------------------------------------------------------------------------
// Pump
// ---------------------------------------------------------------------------

/// Build the streaming response: a channel-backed body plus a task that
/// translates the upstream SSE stream.
#[allow(clippy::too_many_arguments)]
pub fn stream_response(
    st: AppState,
    user: Arc<User>,
    upstream: reqwest::Response,
    meta: Meta,
    model: String,
    prev_id: Option<String>,
    items_json: Arc<String>,
    store: bool,
) -> Response {
    let (tx, rx) = mpsc::channel::<Bytes>(128);
    tokio::spawn(async move {
        pump(
            st, user, upstream, tx, meta, model, prev_id, items_json, store,
        )
        .await;
    });
    let body = stream::unfold(rx, |mut rx| async move {
        rx.recv()
            .await
            .map(|bytes| (Ok::<Bytes, std::io::Error>(bytes), rx))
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

#[allow(clippy::too_many_arguments)]
async fn pump(
    st: AppState,
    user: Arc<User>,
    upstream: reqwest::Response,
    tx: mpsc::Sender<Bytes>,
    meta: Meta,
    model: String,
    prev_id: Option<String>,
    items_json: Arc<String>,
    store: bool,
) {
    let mut s = Streamer {
        r: ResponseObject::new(
            gen_id("resp"),
            now_secs(),
            model,
            prev_id,
            meta,
            RespStatus::InProgress,
        ),
        tx,
        msg: None,
        reason: None,
        tools: Vec::new(),
        finish: None,
        failure: None,
        seq: 0,
    };

    if !s.emit_response("response.created").await {
        return;
    }
    if !s.emit_response("response.in_progress").await {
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
        let Ok(chunk) = serde_json::from_str::<ChatChunk<'_>>(line) else {
            continue;
        };
        if let Some(err) = chunk.error {
            s.failure = Some(truncate_json(err));
            break;
        }
        if let Some(usage) = chunk.usage.as_ref() {
            s.r.usage = usage_from_chat(Some(usage));
        }
        let Some(choice) = chunk.choices.first() else {
            continue;
        };
        let delta = &choice.delta;
        // Thinking deltas: `reasoning_content` is the standard wire name,
        // `reasoning` the OpenRouter spelling.
        if let Some(t) = delta
            .reasoning_content
            .as_deref()
            .or(delta.reasoning.as_deref())
            && !t.is_empty()
            && !s.push_reasoning(t).await
        {
            return;
        }
        if let Some(text) = delta.content.as_deref()
            && !text.is_empty()
            && !s.push_text(text).await
        {
            return;
        }
        for tc in &delta.tool_calls {
            if !s.push_tool(tc).await {
                return;
            }
        }
        if let Some(fr) = choice.finish_reason.as_deref() {
            s.finish = Some(fr.to_string());
        }
    }

    if let Some(err) = s.failure.take() {
        s.r.status = RespStatus::Failed;
        s.r.error = Some(ResponseError {
            code: "upstream_error".into(),
            message: err.chars().take(500).collect(),
        });
        let _ = s.emit_response("response.failed").await;
        return;
    }

    if !s.finish().await {
        return;
    }

    let (status, incomplete) = finish_state(s.finish.as_deref().unwrap_or("stop"));
    s.r.status = status;
    s.r.incomplete_details = incomplete;
    s.r.normalize();
    if store {
        history::persist(&st, &user, &s.r, items_json);
    }
    let terminal = if s.r.status == RespStatus::Completed {
        "response.completed"
    } else {
        "response.incomplete"
    };
    let _ = s.emit_response(terminal).await;
}

fn truncate_json(raw: &RawValue) -> String {
    raw.get().chars().take(500).collect()
}
