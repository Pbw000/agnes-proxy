//! Translation: Responses request → chat/completions payload.
//!
//! All functions borrow from the request buffer. The single source of truth
//! for the field mapping is [`chat_req`]: `reasoning.effort` rides along as
//! `reasoning_effort`, tools are only declared when at least one translates,
//! and text-only content collapses to a plain string for widest upstream
//! compatibility.

use super::images::Resolved;
use super::request::{
    ChatCall, ChatCallFn, ChatMsg, ChatReq, ChatTool, ChatToolFn, Content, ImageUrl, ItemHead,
    Part, PartHead, RawOrStr, Req, Rf, RfSchema, StreamOpts, Tc, TcFn, ToolHead,
};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::borrow::Cow;
use std::collections::VecDeque;

/// Build the outgoing chat/completions request from a parsed Responses body.
pub fn chat_req<'a>(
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

/// Item content parts → chat `content`. All-text collapses to a string;
/// anything with an image stays an array.
pub fn build_messages<'b>(
    instructions: Option<&'b str>,
    items: &[&'b RawValue],
    tail_text: Option<&'b str>,
    imgs: &mut VecDeque<Resolved<'b>>,
) -> Vec<ChatMsg<'b>> {
    let mut out = Vec::with_capacity(items.len() + 2);
    if let Some(s) = instructions
        && !s.trim().is_empty()
    {
        out.push(ChatMsg {
            role: Cow::Borrowed("system"),
            content: Some(Content::Text(Cow::Borrowed(s))),
            tool_calls: None,
            tool_call_id: None,
        });
    }
    let mut i = 0;
    while i < items.len() {
        let Ok(item) = serde_json::from_str::<ItemHead<'b>>(items[i].get()) else {
            i += 1;
            continue;
        };
        match item.ty.as_deref() {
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
                let call_id = item.call_id.unwrap_or(Cow::Borrowed(""));
                let content = match item.output {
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
                // `developer` is the Responses spelling of system.
                let role = match item.role {
                    Some(r) if r == "developer" => Cow::Borrowed("system"),
                    Some(r) => r,
                    None => Cow::Borrowed("user"),
                };
                if role.as_ref() == "assistant" {
                    // Chat wants text and tool calls on one assistant message.
                    let (calls, next) = collect_calls(items, i + 1);
                    let content = content_to_chat(item.content, imgs)
                        .unwrap_or(Content::Text(Cow::Borrowed("")));
                    out.push(ChatMsg {
                        role: Cow::Borrowed("assistant"),
                        content: Some(content),
                        tool_calls: if calls.is_empty() { None } else { Some(calls) },
                        tool_call_id: None,
                    });
                    i = next;
                } else if let Some(c) = content_to_chat(item.content, imgs) {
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
            // `reasoning`, `item_reference`, files … have no chat equivalent.
            _ => i += 1,
        }
    }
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
        let Ok(item) = serde_json::from_str::<ItemHead<'b>>(items[i].get()) else {
            break;
        };
        if item.ty.as_deref() != Some("function_call") {
            break;
        }
        let arguments = match item.arguments {
            Some(raw) => str_of(raw).unwrap_or_else(|| Cow::Borrowed(raw.get())),
            None => Cow::Borrowed("{}"),
        };
        calls.push(ChatCall {
            id: item.call_id.unwrap_or(Cow::Borrowed("")),
            ty: "function",
            function: ChatCallFn {
                name: item.name.unwrap_or(Cow::Borrowed("")),
                arguments,
            },
        });
        i += 1;
    }
    (calls, i)
}

fn content_to_chat<'b>(
    c: Option<&'b RawValue>,
    imgs: &mut VecDeque<Resolved<'b>>,
) -> Option<Content<'b>> {
    let raw = c?;
    let s = raw.get();
    match s.as_bytes().first()? {
        // `str_of` falls back to unescaping into an owned `Cow`; borrowing
        // alone (`from_str::<&str>`) fails on any escaped character.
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

pub fn translate_tools<'a>(tools: Option<&'a RawValue>) -> Vec<ChatTool<'a>> {
    let Some(raw) = tools else { return Vec::new() };
    let Ok(arr) = serde_json::from_str::<Vec<ToolHead<'a>>>(raw.get()) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for t in arr {
        // Only `function` tools have a chat equivalent; hosted tools
        // (web_search, file_search, …) are silently dropped.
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

pub fn translate_tool_choice<'a>(tc: Option<&'a RawValue>) -> Option<Tc<'a>> {
    let raw = tc?;
    let s = raw.get();
    match s.as_bytes().first()? {
        b'"' => serde_json::from_str::<&str>(s).ok().map(Tc::Mode),
        b'{' => {
            let head = serde_json::from_str::<ItemHead<'a>>(s).ok()?;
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

pub fn translate_text_format<'a>(text: Option<&'a RawValue>) -> Option<Rf<'a>> {
    #[derive(Deserialize)]
    struct Fmt<'a> {
        #[serde(borrow, default)]
        format: Option<&'a RawValue>,
    }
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
    let fmt = serde_json::from_str::<Fmt<'a>>(text?.get()).ok()?.format?;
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

/// `reasoning.effort`, borrowed when the value carries no escapes.
pub fn reasoning_effort<'a>(r: Option<&'a RawValue>) -> Option<Cow<'a, str>> {
    #[derive(Deserialize)]
    struct Effort<'a> {
        #[serde(borrow, default)]
        effort: Option<Cow<'a, str>>,
    }
    let e = serde_json::from_str::<Effort<'a>>(r?.get()).ok()?.effort?;
    (!e.trim().is_empty()).then_some(e)
}

/// Slot seed = first user message text of the conversation, so a turn chained
/// with `previous_response_id` lands on the same upstream account as turn one.
pub fn seed_of(items: &[&RawValue], tail_text: Option<&str>) -> u64 {
    for raw in items {
        let Ok(item) = serde_json::from_str::<ItemHead<'_>>(raw.get()) else {
            continue;
        };
        if !is_message(item.ty.as_deref()) || item.role.as_deref() != Some("user") {
            continue;
        }
        let Some(text) = item.content.and_then(|c| first_text(c.get())) else {
            continue;
        };
        if !text.is_empty() {
            return crate::slots::fnv1a64(text.as_bytes());
        }
    }
    if let Some(t) = tail_text.filter(|t| !t.is_empty()) {
        return crate::slots::fnv1a64(t.as_bytes());
    }
    // No user text: hash the conversation head, stable per session.
    match items.first() {
        Some(raw) => crate::slots::fnv1a64(raw.get().as_bytes()),
        None => crate::slots::fnv1a64(b"[]"),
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

pub fn is_message(ty: Option<&str>) -> bool {
    matches!(ty, None | Some("") | Some("message"))
}

/// Borrowed string value; `None` when the JSON string carries escapes.
pub fn str_borrowed(raw: &RawValue) -> Option<&str> {
    serde_json::from_str(raw.get()).ok()
}

/// String value, borrowed when possible (escaped strings are unescaped into
/// an owned `Cow` instead of being rejected).
pub fn str_of<'a>(raw: &'a RawValue) -> Option<Cow<'a, str>> {
    let s = raw.get();
    match serde_json::from_str::<&str>(s) {
        Ok(v) => Some(Cow::Borrowed(v)),
        Err(_) => serde_json::from_str::<Cow<'a, str>>(s).ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chat_of(body: &str) -> serde_json::Value {
        let r: Req<'_> = serde_json::from_str(body).unwrap();
        let input = r.input.as_ref().unwrap();
        let mut q = VecDeque::new();
        let msgs = build_messages(
            r.instructions.as_deref(),
            input.items(),
            input.text(),
            &mut q,
        );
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
        assert_eq!(msgs[1]["role"], "assistant");
        assert_eq!(msgs[1]["content"], "checking");
        assert_eq!(msgs[1]["tool_calls"][0]["id"], "call_1");
        assert_eq!(msgs[2]["role"], "tool");
        assert_eq!(msgs[2]["tool_call_id"], "call_1");
    }

    #[test]
    fn escaped_text_survives_translation() {
        let chat = chat_of(
            r#"{"model":"m","instructions":"s","input":[{"type":"message","role":"user","content":"say \"hi\"\nnow"}]}"#,
        );
        assert_eq!(chat["messages"][1]["content"], "say \"hi\"\nnow");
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

    #[test]
    fn image_content_stays_array() {
        let chat = chat_of(
            r#"{"model":"m","input":[{"type":"message","role":"user","content":[
                {"type":"input_text","text":"what is this"},
                {"type":"input_image","image_url":"https://x/y.png","detail":"low"}
            ]}]}"#,
        );
        let c = chat["messages"][0]["content"].as_array().unwrap();
        assert_eq!(c[1]["type"], "image_url");
        assert_eq!(c[1]["image_url"]["url"], "https://x/y.png");
        assert_eq!(c[1]["image_url"]["detail"], "low");
    }

    #[test]
    fn reasoning_effort_forwarded() {
        let chat = chat_of(r#"{"model":"m","reasoning":{"effort":"high"},"input":"hi"}"#);
        assert_eq!(chat["reasoning_effort"], "high");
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
    }

    #[test]
    fn text_format_translates() {
        let raw: &RawValue = serde_json::from_str(
            r#"{"format":{"type":"json_schema","name":"s","schema":{"type":"object"},"strict":true}}"#,
        )
        .unwrap();
        let rf = serde_json::to_value(translate_text_format(Some(raw)).unwrap()).unwrap();
        assert_eq!(rf["json_schema"]["name"], "s");
        let raw: &RawValue = serde_json::from_str(r#"{"format":{"type":"text"}}"#).unwrap();
        assert!(translate_text_format(Some(raw)).is_none());
    }

    #[test]
    fn seed_is_first_user_text() {
        let body = r#"[
            {"type":"message","role":"user","content":[{"type":"input_text","text":"first"}]},
            {"type":"message","role":"assistant","content":[{"type":"output_text","text":"ok"}]},
            {"type":"message","role":"user","content":[{"type":"input_text","text":"second"}]}
        ]"#;
        let items: Vec<&RawValue> = serde_json::from_str(body).unwrap();
        assert_eq!(seed_of(&items, None), crate::slots::fnv1a64(b"first"));
    }
}
