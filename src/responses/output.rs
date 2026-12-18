//! Typed Responses-API objects and the chat/completions wire model.
//!
//! The response object, its output items and the SSE event bodies are all
//! concrete types — the only passthrough data is the set of echoed request
//! fields (`tools`, `tool_choice`, `text`, `reasoning`, `metadata`), which are
//! kept as [`RawValue`] and copied verbatim.

use super::request::Req;
use crate::time::gen_id;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::borrow::Cow;

// ---------------------------------------------------------------------------
// Response object
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum RespStatus {
    InProgress,
    Completed,
    Incomplete,
    Failed,
}

impl RespStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Incomplete => "incomplete",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "in_progress" => Some(Self::InProgress),
            "completed" => Some(Self::Completed),
            "incomplete" => Some(Self::Incomplete),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    InProgress,
    Completed,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum IncompleteReason {
    MaxOutputTokens,
    ContentFilter,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IncompleteDetails {
    pub reason: IncompleteReason,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(default)]
pub struct Usage {
    pub input_tokens: u64,
    pub input_tokens_details: InputTokensDetails,
    pub output_tokens: u64,
    pub output_tokens_details: OutputTokensDetails,
    pub total_tokens: u64,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(default)]
pub struct InputTokensDetails {
    pub cached_tokens: u64,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
#[serde(default)]
pub struct OutputTokensDetails {
    pub reasoning_tokens: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct ResponseError {
    pub code: String,
    pub message: String,
}

/// Annotation slots are always empty in this gateway; an uninhabited enum
/// keeps `Vec<Annotation>` serialising as `[]` with no allocation.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum Annotation {}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub enum ReasoningSummary {}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "type")]
pub enum ContentPart {
    #[serde(rename = "output_text")]
    OutputText {
        text: String,
        annotations: Vec<Annotation>,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "type")]
pub enum ReasoningPart {
    #[serde(rename = "reasoning_text")]
    ReasoningText { text: String },
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutputItem {
    Message {
        id: String,
        status: ItemStatus,
        role: String,
        content: Vec<ContentPart>,
    },
    Reasoning {
        id: String,
        status: ItemStatus,
        summary: Vec<ReasoningSummary>,
        #[serde(skip_serializing_if = "Option::is_none")]
        content: Option<Vec<ReasoningPart>>,
    },
    FunctionCall {
        id: String,
        call_id: String,
        name: String,
        arguments: String,
        status: ItemStatus,
    },
}

impl OutputItem {
    pub fn message(id: String) -> Self {
        Self::Message {
            id,
            status: ItemStatus::InProgress,
            role: "assistant".into(),
            content: Vec::new(),
        }
    }

    pub fn reasoning(id: String) -> Self {
        Self::Reasoning {
            id,
            status: ItemStatus::InProgress,
            summary: Vec::new(),
            content: None,
        }
    }

    pub fn function_call(id: String, call_id: String, name: String) -> Self {
        Self::FunctionCall {
            id,
            call_id,
            name,
            arguments: String::new(),
            status: ItemStatus::InProgress,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Message { id, .. }
            | Self::Reasoning { id, .. }
            | Self::FunctionCall { id, .. } => id,
        }
    }

    pub fn set_status(&mut self, status: ItemStatus) {
        match self {
            Self::Message { status: s, .. }
            | Self::Reasoning { status: s, .. }
            | Self::FunctionCall { status: s, .. } => *s = status,
        }
    }

    /// Replace a message item's text with one completed `output_text` part.
    pub fn set_message_text(&mut self, text: &str) {
        if let Self::Message { content, .. } = self {
            *content = vec![ContentPart::OutputText {
                text: text.to_string(),
                annotations: Vec::new(),
            }];
        }
    }

    pub fn set_reasoning_text(&mut self, text: &str) {
        if let Self::Reasoning { content, .. } = self {
            *content = Some(vec![ReasoningPart::ReasoningText {
                text: text.to_string(),
            }]);
        }
    }

    pub fn set_arguments(&mut self, args: &str) {
        if let Self::FunctionCall { arguments, .. } = self {
            *arguments = args.to_string();
        }
    }
}

/// Echoed request fields, stored with the response so a replay reconstructs
/// the same object.
#[derive(Serialize, Deserialize, Clone)]
pub struct Meta {
    #[serde(default)]
    pub instructions: Option<String>,
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
    #[serde(default = "d_true")]
    pub parallel_tool_calls: bool,
    #[serde(default = "d_one")]
    pub temperature: f64,
    #[serde(default = "d_one")]
    pub top_p: f64,
    #[serde(default = "d_text")]
    pub text: Box<RawValue>,
    #[serde(default = "d_auto")]
    pub tool_choice: Box<RawValue>,
    #[serde(default = "d_tools")]
    pub tools: Box<RawValue>,
    #[serde(default = "d_disabled")]
    pub truncation: String,
    #[serde(default = "d_empty_obj")]
    pub metadata: Box<RawValue>,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default = "d_true")]
    pub store: bool,
    #[serde(default = "d_reasoning")]
    pub reasoning: Box<RawValue>,
}

impl Default for Meta {
    fn default() -> Self {
        Self {
            instructions: None,
            max_output_tokens: None,
            parallel_tool_calls: true,
            temperature: 1.0,
            top_p: 1.0,
            text: d_text(),
            tool_choice: d_auto(),
            tools: d_tools(),
            truncation: d_disabled(),
            metadata: d_empty_obj(),
            user: None,
            store: true,
            reasoning: d_reasoning(),
        }
    }
}

fn d_true() -> bool {
    true
}
fn d_one() -> f64 {
    1.0
}
fn d_disabled() -> String {
    "disabled".into()
}
fn d_text() -> Box<RawValue> {
    raw(r#"{"format":{"type":"text"}}"#)
}
fn d_auto() -> Box<RawValue> {
    raw(r#""auto""#)
}
fn d_tools() -> Box<RawValue> {
    raw("[]")
}
fn d_empty_obj() -> Box<RawValue> {
    raw("{}")
}
fn d_reasoning() -> Box<RawValue> {
    raw(r#"{"effort":null,"summary":null}"#)
}

/// JSON literal that is valid by construction.
fn raw(s: &str) -> Box<RawValue> {
    RawValue::from_string(s.to_string()).expect("static JSON literal")
}

impl Meta {
    /// Echo of the request fields, stored with the response.
    pub fn from_req(r: &Req<'_>, store: bool) -> Self {
        let pick = |v: Option<&RawValue>, d: fn() -> Box<RawValue>| match v {
            Some(v) => v.to_owned(),
            None => d(),
        };
        Self {
            instructions: r.instructions.as_deref().map(str::to_string),
            max_output_tokens: r.max_output_tokens,
            parallel_tool_calls: r.parallel_tool_calls.unwrap_or(true),
            temperature: r.temperature.unwrap_or(1.0),
            top_p: r.top_p.unwrap_or(1.0),
            text: pick(r.text, d_text),
            tool_choice: pick(r.tool_choice, d_auto),
            tools: pick(r.tools, d_tools),
            truncation: r.truncation.as_deref().unwrap_or("disabled").to_string(),
            metadata: pick(r.metadata, d_empty_obj),
            user: r.user.as_deref().map(str::to_string),
            store,
            reasoning: pick(r.reasoning, d_reasoning),
        }
    }
}

/// The full `response` object returned to clients and emitted in SSE frames.
#[derive(Serialize, Clone)]
pub struct ResponseObject {
    pub id: String,
    pub object: &'static str,
    pub created_at: u64,
    pub status: RespStatus,
    pub error: Option<ResponseError>,
    pub incomplete_details: Option<IncompleteDetails>,
    pub instructions: Option<String>,
    pub max_output_tokens: Option<u64>,
    pub model: String,
    pub output: Vec<OutputItem>,
    pub parallel_tool_calls: bool,
    pub previous_response_id: Option<String>,
    pub reasoning: Box<RawValue>,
    pub store: bool,
    pub temperature: f64,
    pub text: Box<RawValue>,
    pub tool_choice: Box<RawValue>,
    pub tools: Box<RawValue>,
    pub top_p: f64,
    pub truncation: String,
    pub usage: Option<Usage>,
    pub user: Option<String>,
    pub metadata: Box<RawValue>,
    /// Convenience field some clients read instead of walking `output`.
    pub output_text: String,
}

impl ResponseObject {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        created_at: u64,
        model: String,
        prev_id: Option<String>,
        meta: Meta,
        status: RespStatus,
    ) -> Self {
        let mut out = Self {
            id,
            object: "response",
            created_at,
            status,
            error: None,
            incomplete_details: None,
            instructions: meta.instructions,
            max_output_tokens: meta.max_output_tokens,
            model,
            output: Vec::new(),
            parallel_tool_calls: meta.parallel_tool_calls,
            previous_response_id: prev_id,
            reasoning: meta.reasoning,
            store: meta.store,
            temperature: meta.temperature,
            text: meta.text,
            tool_choice: meta.tool_choice,
            tools: meta.tools,
            top_p: meta.top_p,
            truncation: meta.truncation,
            usage: None,
            user: meta.user,
            metadata: meta.metadata,
            output_text: String::new(),
        };
        out.refresh_output_text();
        out
    }

    /// Fill in the fields that must be present on a terminal object.
    pub fn normalize(&mut self) {
        if self.output.is_empty() {
            let mut item = OutputItem::message(gen_id("msg"));
            item.set_status(ItemStatus::Completed);
            item.set_message_text("");
            self.output.push(item);
        }
        self.refresh_output_text();
    }

    pub fn refresh_output_text(&mut self) {
        self.output_text = output_text(&self.output);
    }

    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|e| {
            tracing::error!(error = %e, "response serialisation failed");
            "{}".into()
        })
    }
}

/// Concatenated text of every message item.
pub fn output_text(output: &[OutputItem]) -> String {
    let mut out = String::new();
    for item in output {
        if let OutputItem::Message { content, .. } = item {
            for part in content {
                let ContentPart::OutputText { text, .. } = part;
                out.push_str(text);
            }
        }
    }
    out
}

/// Stored response → response object (used by `GET /v1/responses/{id}`).
#[allow(clippy::too_many_arguments)]
pub fn object_from_stored(
    id: String,
    created_at: u64,
    model: String,
    prev_id: Option<String>,
    meta: Meta,
    status: RespStatus,
    output: Vec<OutputItem>,
    usage: Option<Usage>,
    incomplete: Option<IncompleteDetails>,
) -> ResponseObject {
    let mut obj = ResponseObject::new(id, created_at, model, prev_id, meta, status);
    obj.output = output;
    obj.usage = usage;
    obj.incomplete_details = incomplete;
    obj.refresh_output_text();
    obj
}

// ---------------------------------------------------------------------------
// chat/completions wire model (upstream responses)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ChatResponse<'a> {
    #[serde(borrow, default)]
    pub choices: Vec<ChatChoice<'a>>,
    #[serde(default)]
    pub usage: Option<ChatUsage>,
}

#[derive(Deserialize)]
pub struct ChatChoice<'a> {
    #[serde(borrow, default)]
    pub message: Option<ChatMessage<'a>>,
    #[serde(borrow, default)]
    pub finish_reason: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
pub struct ChatMessage<'a> {
    #[serde(borrow, default)]
    pub content: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub reasoning_content: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub reasoning: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub tool_calls: Vec<ChatToolCall<'a>>,
}

#[derive(Deserialize)]
pub struct ChatToolCall<'a> {
    #[serde(borrow, default)]
    pub id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub function: Option<ChatCallFn<'a>>,
}

#[derive(Deserialize)]
pub struct ChatCallFn<'a> {
    #[serde(borrow, default)]
    pub name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub arguments: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Clone, Default)]
pub struct ChatUsage {
    #[serde(default)]
    pub prompt_tokens: u64,
    #[serde(default)]
    pub completion_tokens: u64,
    #[serde(default)]
    pub total_tokens: u64,
    #[serde(default)]
    pub prompt_tokens_details: Option<PromptTokensDetails>,
    #[serde(default)]
    pub completion_tokens_details: Option<CompletionTokensDetails>,
}

#[derive(Deserialize, Clone, Default)]
pub struct PromptTokensDetails {
    #[serde(default)]
    pub cached_tokens: u64,
}

#[derive(Deserialize, Clone, Default)]
pub struct CompletionTokensDetails {
    #[serde(default)]
    pub reasoning_tokens: u64,
}

// Streaming chunks.

#[derive(Deserialize)]
pub struct ChatChunk<'a> {
    #[serde(borrow, default)]
    pub choices: Vec<ChunkChoice<'a>>,
    #[serde(default)]
    pub usage: Option<ChatUsage>,
    #[serde(borrow, default)]
    pub error: Option<&'a RawValue>,
}

#[derive(Deserialize)]
pub struct ChunkChoice<'a> {
    #[serde(borrow, default)]
    pub delta: Delta<'a>,
    #[serde(borrow, default)]
    pub finish_reason: Option<Cow<'a, str>>,
}

#[derive(Deserialize, Default)]
pub struct Delta<'a> {
    #[serde(borrow, default)]
    pub content: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub reasoning_content: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub reasoning: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub tool_calls: Vec<ToolCallDelta<'a>>,
}

#[derive(Deserialize)]
pub struct ToolCallDelta<'a> {
    #[serde(default)]
    pub index: Option<u64>,
    #[serde(borrow, default)]
    pub id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub function: Option<FnDelta<'a>>,
}

#[derive(Deserialize)]
pub struct FnDelta<'a> {
    #[serde(borrow, default)]
    pub name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub arguments: Option<Cow<'a, str>>,
}

// ---------------------------------------------------------------------------
// Translation: chat message → output items
// ---------------------------------------------------------------------------

pub fn output_from_message(msg: Option<&ChatMessage<'_>>) -> Vec<OutputItem> {
    let Some(m) = msg else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(thinking) = m
        .reasoning_content
        .as_deref()
        .or(m.reasoning.as_deref())
        .filter(|r| !r.is_empty())
    {
        let mut item = OutputItem::reasoning(gen_id("rs"));
        item.set_status(ItemStatus::Completed);
        item.set_reasoning_text(thinking);
        out.push(item);
    }
    let content = m.content.as_deref().unwrap_or("");
    let has_calls = !m.tool_calls.is_empty();
    if !content.is_empty() || !has_calls {
        let mut item = OutputItem::message(gen_id("msg"));
        item.set_status(ItemStatus::Completed);
        item.set_message_text(content);
        out.push(item);
    }
    for c in &m.tool_calls {
        let mut item = OutputItem::function_call(
            gen_id("fc"),
            c.id.as_deref().unwrap_or("").to_string(),
            c.function
                .as_ref()
                .and_then(|f| f.name.as_deref())
                .unwrap_or("")
                .to_string(),
        );
        item.set_status(ItemStatus::Completed);
        item.set_arguments(
            c.function
                .as_ref()
                .and_then(|f| f.arguments.as_deref())
                .unwrap_or("{}"),
        );
        out.push(item);
    }
    out
}

pub fn usage_from_chat(u: Option<&ChatUsage>) -> Option<Usage> {
    let u = u?;
    Some(Usage {
        input_tokens: u.prompt_tokens,
        input_tokens_details: InputTokensDetails {
            cached_tokens: u
                .prompt_tokens_details
                .as_ref()
                .map(|d| d.cached_tokens)
                .unwrap_or(0),
        },
        output_tokens: u.completion_tokens,
        output_tokens_details: OutputTokensDetails {
            reasoning_tokens: u
                .completion_tokens_details
                .as_ref()
                .map(|d| d.reasoning_tokens)
                .unwrap_or(0),
        },
        total_tokens: u.total_tokens,
    })
}

pub fn finish_state(finish: &str) -> (RespStatus, Option<IncompleteDetails>) {
    match finish {
        "length" | "max_tokens" => (
            RespStatus::Incomplete,
            Some(IncompleteDetails {
                reason: IncompleteReason::MaxOutputTokens,
            }),
        ),
        "content_filter" => (
            RespStatus::Incomplete,
            Some(IncompleteDetails {
                reason: IncompleteReason::ContentFilter,
            }),
        ),
        _ => (RespStatus::Completed, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_maps() {
        let u: ChatUsage = serde_json::from_str(
            r#"{"prompt_tokens":10,"completion_tokens":3,"total_tokens":13,
                "prompt_tokens_details":{"cached_tokens":4},
                "completion_tokens_details":{"reasoning_tokens":2}}"#,
        )
        .unwrap();
        let out = usage_from_chat(Some(&u)).unwrap();
        assert_eq!(out.input_tokens, 10);
        assert_eq!(out.output_tokens, 3);
        assert_eq!(out.total_tokens, 13);
        assert_eq!(out.input_tokens_details.cached_tokens, 4);
        assert_eq!(out.output_tokens_details.reasoning_tokens, 2);
        assert!(usage_from_chat(None).is_none());
    }

    #[test]
    fn chat_message_to_output_items() {
        let msg: ChatMessage<'_> = serde_json::from_str(
            r#"{"role":"assistant","content":"done","reasoning_content":"think",
                "tool_calls":[{"id":"call_9","type":"function","function":{"name":"f","arguments":"{}"}}]}"#,
        )
        .unwrap();
        let out = output_from_message(Some(&msg));
        assert_eq!(out.len(), 3);
        assert!(matches!(out[0], OutputItem::Reasoning { .. }));
        assert_eq!(output_text(&out), "done");
        assert!(matches!(out[2], OutputItem::FunctionCall { .. }));
    }

    #[test]
    fn response_object_shape() {
        let obj = ResponseObject::new(
            "resp_1".into(),
            1,
            "m".into(),
            None,
            Meta::default(),
            RespStatus::Completed,
        );
        let j: serde_json::Value = serde_json::from_str(&obj.to_json_string()).unwrap();
        assert_eq!(j["object"], "response");
        assert_eq!(j["parallel_tool_calls"], true);
        assert_eq!(j["tool_choice"], "auto");
        assert_eq!(j["text"]["format"]["type"], "text");
    }

    #[test]
    fn message_item_serialises_exactly() {
        let mut item = OutputItem::message("msg_1".into());
        item.set_status(ItemStatus::Completed);
        item.set_message_text("hi");
        let j = serde_json::to_value(&item).unwrap();
        assert_eq!(j["type"], "message");
        assert_eq!(j["content"][0]["type"], "output_text");
        assert_eq!(j["content"][0]["annotations"], serde_json::json!([]));
        assert_eq!(j["role"], "assistant");
    }

    #[test]
    fn finish_states() {
        assert_eq!(finish_state("stop").0, RespStatus::Completed);
        assert_eq!(
            finish_state("length").1.unwrap().reason,
            IncompleteReason::MaxOutputTokens
        );
    }

    #[test]
    fn meta_roundtrip() {
        let r: Req<'_> = serde_json::from_str(
            r#"{"model":"m","reasoning":{"effort":"low"},"input":"hi","store":false}"#,
        )
        .unwrap();
        let meta = Meta::from_req(&r, false);
        let text = serde_json::to_string(&meta).unwrap();
        let back: Meta = serde_json::from_str(&text).unwrap();
        assert_eq!(back.reasoning.get(), r#"{"effort":"low"}"#);
        assert!(!back.store);
    }
}
