//! Zero-copy peeks into JSON request bodies.
//!
//! `/v1/chat/completions` is forwarded byte-for-byte, so the only reasons to
//! look inside a body are the slot seed and the model name for logging.
//! Building a [`serde_json::Value`] for that would copy every string — tens of
//! megabytes for a base64 image request — so everything here borrows from the
//! request buffer:
//!
//! * [`top_level_str`] walks bytes and stops at the first requested key;
//! * [`first_user_text`] deserialises a handful of *borrowed* fields
//!   (`Cow<'a, str>`, `&RawValue`) and lets serde skip the rest.

use serde::Deserialize;
use serde_json::value::RawValue;
use std::borrow::Cow;

/// Value of the first top-level key (document order) present in `keys`,
/// borrowed from `buf`.
///
/// Nested keys and keys inside string values are ignored: the scanner tracks
/// depth and skips string bodies escape-aware. Escaped values are reported as
/// absent so callers fall back to a stable hash of raw bytes.
pub fn top_level_str<'a>(buf: &'a [u8], keys: &[&[u8]]) -> Option<&'a str> {
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < buf.len() {
        match buf[i] {
            b'"' => {
                let (end, escaped) = scan_string(buf, i + 1)?;
                if depth == 1 && !escaped && keys.iter().any(|k| *k == &buf[i + 1..end]) {
                    let mut j = skip_ws(buf, end + 1);
                    if j < buf.len() && buf[j] == b':' {
                        j = skip_ws(buf, j + 1);
                        if j < buf.len() && buf[j] == b'"' {
                            let (vend, vescaped) = scan_string(buf, j + 1)?;
                            if vescaped {
                                return None;
                            }
                            return std::str::from_utf8(&buf[j + 1..vend]).ok();
                        }
                    }
                }
                i = end + 1;
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

#[inline]
fn skip_ws(buf: &[u8], mut j: usize) -> usize {
    while j < buf.len() && buf[j].is_ascii_whitespace() {
        j += 1;
    }
    j
}

/// Position of the closing quote (exclusive) and whether the string carried
/// any escape sequence.
fn scan_string(buf: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut j = start;
    let mut escaped = false;
    while j < buf.len() {
        match buf[j] {
            b'\\' => {
                escaped = true;
                j += 2;
            }
            b'"' => return Some((j, escaped)),
            _ => j += 1,
        }
    }
    None
}

/// `model` of a chat/completions or Responses request, borrowed.
pub fn model(body: &[u8]) -> Option<&str> {
    top_level_str(body, &[b"model"])
}

/// Async video task id, borrowed (`video_id` / `id` / `task_id`).
pub fn video_id(body: &[u8]) -> Option<&str> {
    top_level_str(body, &[b"video_id", b"id", b"task_id"])
}

#[derive(Deserialize)]
struct Body<'a> {
    #[serde(borrow, default)]
    messages: Option<Vec<&'a RawValue>>,
    #[serde(borrow, default)]
    prompt: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    input: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
struct Msg<'a> {
    #[serde(borrow, default)]
    role: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    content: Option<&'a RawValue>,
}

#[derive(Deserialize)]
struct Part<'a> {
    #[serde(borrow, rename = "type", default)]
    ty: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    text: Option<&'a RawValue>,
}

/// Text of the first user message (or `prompt` / `input`), borrowed.
///
/// Messages are inspected one by one and the walk stops at the first user
/// turn, so images behind it are never scanned to the end.
pub fn first_user_text(body: &[u8]) -> Option<Cow<'_, str>> {
    let b: Body<'_> = serde_json::from_slice(body).ok()?;
    if let Some(msgs) = &b.messages {
        for raw in msgs {
            let Ok(m) = serde_json::from_str::<Msg<'_>>(raw.get()) else {
                continue;
            };
            if m.role.as_deref() != Some("user") {
                continue;
            }
            if let Some(t) = m.content.and_then(text_of)
                && !t.is_empty()
            {
                return Some(t);
            }
        }
        // Tools-only turn: hash the first message verbatim for stability.
        if let Some(first) = msgs.first() {
            return Some(Cow::Borrowed(first.get()));
        }
    }
    if let Some(p) = b.prompt {
        return Some(p);
    }
    b.input
}

/// Text carried by a `content` value: a string, or the concatenation of its
/// `text` parts. Borrowed unless several parts have to be joined.
fn text_of<'a>(raw: &'a RawValue) -> Option<Cow<'a, str>> {
    let s = raw.get();
    match s.as_bytes().first()? {
        b'"' => serde_json::from_str::<Cow<'a, str>>(s).ok(),
        b'[' => {
            let parts: Vec<Part<'a>> = serde_json::from_str(s).ok()?;
            let mut out: Vec<Cow<'a, str>> = Vec::new();
            for p in parts {
                if p.ty.as_deref() != Some("text") {
                    continue;
                }
                let Some(t) = p.text else { continue };
                let t = serde_json::from_str::<Cow<'a, str>>(t.get()).ok()?;
                if !t.is_empty() {
                    out.push(t);
                }
            }
            match out.len() {
                0 => None,
                1 => out.pop(),
                _ => Some(Cow::Owned(out.concat())),
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_is_found_after_big_payload() {
        let big = "A".repeat(2 * 1024 * 1024);
        let body = format!(
            r#"{{"messages":[{{"role":"user","content":"{big}"}}],"model":"agnes-3.0-flash","stream":true}}"#
        );
        assert_eq!(model(body.as_bytes()), Some("agnes-3.0-flash"));
    }

    #[test]
    fn model_key_inside_string_is_ignored() {
        let body = br#"{"content":"\"model\":\"evil\"","model":"real"}"#;
        assert_eq!(model(body), Some("real"));
    }

    #[test]
    fn nested_model_is_ignored() {
        let body = br#"{"meta":{"model":"inner"},"model":"outer"}"#;
        assert_eq!(model(body), Some("outer"));
    }

    #[test]
    fn escaped_value_is_reported_absent() {
        let body = br#"{"model":"a\u0062c"}"#;
        assert_eq!(model(body), None);
    }

    #[test]
    fn video_id_any_of_the_three_keys() {
        assert_eq!(
            video_id(br#"{"task_id":"t-1","url":"http://x"}"#),
            Some("t-1")
        );
        assert_eq!(video_id(br#"{"video_id":"v-9"}"#), Some("v-9"));
    }

    #[test]
    fn first_user_text_skips_system_and_borrows() {
        let body = br#"{"messages":[
            {"role":"system","content":"be nice"},
            {"role":"user","content":"hello"},
            {"role":"user","content":"later"}
        ],"model":"m"}"#;
        assert_eq!(first_user_text(body).as_deref(), Some("hello"));
    }

    #[test]
    fn first_user_text_from_parts() {
        let body = br#"{"messages":[{"role":"user","content":[
            {"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}},
            {"type":"text","text":"what is this"}
        ]}]}"#;
        assert_eq!(first_user_text(body).as_deref(), Some("what is this"));
    }

    #[test]
    fn first_user_text_prompt_fallback() {
        assert_eq!(
            first_user_text(br#"{"prompt":"a cat","n":1}"#).as_deref(),
            Some("a cat")
        );
    }

    #[test]
    fn first_user_text_does_not_allocate_images() {
        let img = "B".repeat(4 * 1024 * 1024);
        let body = format!(
            r#"{{"messages":[{{"role":"system","content":"s"}},{{"role":"user","content":[{{"type":"text","text":"hi"}},{{"type":"image_url","image_url":{{"url":"data:image/png;base64,{img}"}}}}]}}]}}"#
        );
        assert_eq!(first_user_text(body.as_bytes()).as_deref(), Some("hi"));
    }
}
