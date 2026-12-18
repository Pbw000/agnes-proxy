//! Borrowed request model for `/v1/responses` and the outgoing
//! chat/completions payload.
//!
//! A request body may be tens of megabytes of base64 images, so nothing here
//! builds a `serde_json::Value` tree: [`Req`] and the item/part heads borrow
//! (`Cow<str>`, `&RawValue`), and the translated chat request is serialised
//! straight from those borrows.

use serde::Deserialize;
use serde::Serialize;
use serde_json::value::RawValue;
use std::borrow::Cow;

/// `input` is either a plain string or an array of items. A hand-written
/// deserializer keeps it to a single pass over the body.
pub enum Input<'a> {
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
    pub fn items(&self) -> &[&'a RawValue] {
        match self {
            Self::Text(_) => &[],
            Self::Items(v) => v,
        }
    }

    pub fn is_empty(&self) -> bool {
        match self {
            Self::Text(s) => s.is_empty(),
            Self::Items(v) => v.is_empty(),
        }
    }

    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s),
            Self::Items(_) => None,
        }
    }
}

#[derive(Deserialize)]
pub struct Req<'a> {
    #[serde(borrow, default)]
    pub model: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub instructions: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub previous_response_id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub input: Option<Input<'a>>,
    #[serde(borrow, default)]
    pub tools: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub tool_choice: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub text: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub metadata: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub reasoning: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub truncation: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub user: Option<Cow<'a, str>>,
    #[serde(default)]
    pub stream: Option<bool>,
    #[serde(default)]
    pub store: Option<bool>,
    #[serde(default)]
    pub temperature: Option<f64>,
    #[serde(default)]
    pub top_p: Option<f64>,
    #[serde(default)]
    pub max_output_tokens: Option<u64>,
    #[serde(default)]
    pub parallel_tool_calls: Option<bool>,
}

/// One item of `input` / of a stored list, parsed field-by-field so unknown
/// fields are skipped instead of materialised.
#[derive(Deserialize)]
pub struct ItemHead<'a> {
    #[serde(borrow, rename = "type", default)]
    pub ty: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub role: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub content: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub call_id: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub arguments: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub output: Option<&'a RawValue>,
}

#[derive(Deserialize)]
pub struct PartHead<'a> {
    #[serde(borrow, rename = "type", default)]
    pub ty: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub text: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub refusal: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub image_url: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub detail: Option<Cow<'a, str>>,
}

#[derive(Deserialize)]
pub struct ToolHead<'a> {
    #[serde(borrow, rename = "type", default)]
    pub ty: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    pub description: Option<&'a RawValue>,
    #[serde(borrow, default)]
    pub parameters: Option<&'a RawValue>,
    #[serde(default)]
    pub strict: Option<bool>,
}

// ---------------------------------------------------------------------------
// Outgoing chat/completions payload
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct ChatReq<'a> {
    pub model: Cow<'a, str>,
    pub messages: Vec<ChatMsg<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream_options: Option<StreamOpts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parallel_tool_calls: Option<bool>,
    /// `reasoning.effort` forwarded as the chat field of the same name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<Vec<ChatTool<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_choice: Option<Tc<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_format: Option<Rf<'a>>,
}

#[derive(Serialize)]
pub struct StreamOpts {
    pub include_usage: bool,
}

#[derive(Serialize)]
pub struct ChatMsg<'a> {
    pub role: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<Content<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ChatCall<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<Cow<'a, str>>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Content<'a> {
    Text(Cow<'a, str>),
    Parts(Vec<Part<'a>>),
}

/// A JSON string already encoded in the request buffer ([`RawValue`]: copied
/// verbatim, no escaping scan) or produced from a borrowed/owned string.
#[derive(Serialize)]
#[serde(untagged)]
pub enum RawOrStr<'a> {
    Raw(&'a RawValue),
    Text(Cow<'a, str>),
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Part<'a> {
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
pub struct ImageUrl<'a> {
    pub url: RawOrStr<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Cow<'a, str>>,
}

#[derive(Serialize)]
pub struct ChatCall<'a> {
    pub id: Cow<'a, str>,
    #[serde(rename = "type")]
    pub ty: &'static str,
    pub function: ChatCallFn<'a>,
}

#[derive(Serialize)]
pub struct ChatCallFn<'a> {
    pub name: Cow<'a, str>,
    pub arguments: Cow<'a, str>,
}

#[derive(Serialize)]
pub struct ChatTool<'a> {
    #[serde(rename = "type")]
    pub ty: &'static str,
    pub function: ChatToolFn<'a>,
}

#[derive(Serialize)]
pub struct ChatToolFn<'a> {
    pub name: Cow<'a, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameters: Option<&'a RawValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Tc<'a> {
    Mode(&'a str),
    Fn {
        #[serde(rename = "type")]
        ty: &'static str,
        function: TcFn<'a>,
    },
}

#[derive(Serialize)]
pub struct TcFn<'a> {
    pub name: Cow<'a, str>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Rf<'a> {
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
pub struct RfSchema<'a> {
    pub name: Cow<'a, str>,
    pub schema: &'a RawValue,
    pub strict: bool,
}

/// Text input shorthand, serialised as a one-item list for storage.
#[derive(Serialize)]
pub struct TextItem<'a> {
    #[serde(rename = "type")]
    pub ty: &'static str,
    pub role: &'static str,
    pub content: [TextPart<'a>; 1],
}

#[derive(Serialize)]
pub struct TextPart<'a> {
    #[serde(rename = "type")]
    pub ty: &'static str,
    pub text: &'a str,
}
