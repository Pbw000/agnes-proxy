//! End-to-end text path against an in-process mock upstream.
//!
//! Covers: gateway-key auth, chat/completions passthrough (non-stream and
//! stream), Responses create/chain/get/input_items/delete, tenant isolation,
//! SSE event ordering, video task pinning, and 403-quota slot failover.

use agnes_proxy::app::{self, AppState};
use agnes_proxy::config::{Config, SlotSeed};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;

const ADMIN_TOKEN: &str = "test-admin-token";
const OK_KEY: &str = "sk-up-ok";
const QUOTA_KEY: &str = "sk-up-quota";

#[derive(Default)]
struct Mock {
    seen: Mutex<Vec<String>>,
}

async fn mock_models() -> Response {
    axum::Json(json!({"data": [{"id": "agnes-3.0-flash"}]})).into_response()
}

async fn mock_chat(State(mock): State<Arc<Mock>>, headers: HeaderMap, body: Bytes) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    mock.seen.lock().push(auth.clone());
    if auth == format!("Bearer {QUOTA_KEY}") {
        return (
            StatusCode::FORBIDDEN,
            r#"{"error":{"code":"insufficient_user_quota","message":"额度不足"}}"#,
        )
            .into_response();
    }
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return (StatusCode::BAD_REQUEST, "bad json").into_response(),
    };
    let mut text = String::new();
    for m in req["messages"].as_array().into_iter().flatten() {
        if m["role"] == "user"
            && let Some(s) = m["content"].as_str()
        {
            text.push_str(s);
            text.push(' ');
        }
    }
    if text.trim().is_empty() {
        text.push_str("empty");
    }
    let usage = json!({
        "prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5,
        "prompt_tokens_details": {"cached_tokens": 1},
        "completion_tokens_details": {"reasoning_tokens": 0}
    });
    if req["stream"].as_bool().unwrap_or(false) {
        let (a, b) = text.split_at(text.len() / 2);
        let frames = format!(
            "data: {}\n\ndata: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
            json!({"choices":[{"delta":{"content":a}}]}),
            json!({"choices":[{"delta":{"content":b}}]}),
            json!({"choices":[{"delta":{},"finish_reason":"stop"}],"usage":usage}),
        );
        Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .body(axum::body::Body::from(frames))
            .unwrap()
    } else {
        axum::Json(json!({
            "choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
            "usage": usage
        }))
        .into_response()
    }
}

async fn mock_videos(State(mock): State<Arc<Mock>>, headers: HeaderMap) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    mock.seen.lock().push(auth);
    axum::Json(json!({"id": "vid-1", "status": "queued"})).into_response()
}

async fn mock_poll(State(mock): State<Arc<Mock>>, headers: HeaderMap) -> Response {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    mock.seen.lock().push(auth.clone());
    axum::Json(json!({"id": "vid-1", "status": "completed", "seen": auth})).into_response()
}

async fn start_mock() -> String {
    let mock = Arc::new(Mock::default());
    let router = Router::new()
        .route("/v1/models", get(mock_models))
        .route("/v1/chat/completions", post(mock_chat))
        .route("/v1/videos", post(mock_videos))
        .route("/agnesapi", get(mock_poll))
        .with_state(mock);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "agnes-e2e-{tag}-{}-{}",
        std::process::id(),
        agnes_proxy::time::now_secs()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_config(upstream: String, dir: &Path, slots: Vec<SlotSeed>) -> Config {
    Config {
        listen: "127.0.0.1:0".into(),
        admin_token: ADMIN_TOKEN.into(),
        upstream,
        data_dir: dir.join("data").to_string_lossy().into_owned(),
        db_path: dir.join("test.db").to_string_lossy().into_owned(),
        max_retries: 3,
        rate_limit_cooldown_secs: 1,
        rate_limit_cooldown_max_secs: 2,
        slots,
        ..Config::default()
    }
}

async fn start_proxy(cfg: Config) -> String {
    let st = AppState::bootstrap(cfg).await.expect("bootstrap");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app::router(st).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    format!("http://{addr}")
}

async fn new_key(client: &reqwest::Client, base: &str, name: &str, rpm: u32) -> String {
    let body: Value = client
        .post(format!("{base}/admin/api/users"))
        .header("x-admin-token", ADMIN_TOKEN)
        .json(&json!({"name": name, "rpm_limit": rpm}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    body["key"].as_str().expect("gateway key").to_string()
}

fn output_text(obj: &Value) -> String {
    obj["output"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| item["type"] == "message")
        .flat_map(|item| item["content"].as_array().into_iter().flatten())
        .filter_map(|p| p["text"].as_str())
        .collect()
}

fn sse_events(raw: &str) -> Vec<String> {
    raw.lines()
        .filter_map(|l| l.strip_prefix("event: "))
        .map(|s| s.trim().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_e2e() {
    let upstream = start_mock().await;
    let dir = temp_dir("main");
    let cfg = test_config(
        upstream,
        &dir,
        vec![SlotSeed {
            name: "ok".into(),
            key: OK_KEY.into(),
        }],
    );
    let base = start_proxy(cfg).await;
    let client = reqwest::Client::new();

    // ---- admin bootstrap -------------------------------------------------
    let overview: Value = client
        .get(format!("{base}/admin/api/overview"))
        .header("x-admin-token", ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(overview["slots_total"], 1, "{overview}");

    let key = new_key(&client, &base, "tenant-a", 0).await;
    let key_b = new_key(&client, &base, "tenant-b", 0).await;

    // ---- chat/completions, non-stream -----------------------------------
    let resp = client
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(&key)
        .json(&json!({
            "model": "agnes-3.0-flash",
            "messages": [{"role": "user", "content": "hello gateway"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body["choices"][0]["message"]["content"], "hello gateway ",
        "{body}"
    );

    // ---- chat/completions, stream passthrough ---------------------------
    let raw = client
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(&key)
        .json(&json!({
            "model": "agnes-3.0-flash",
            "stream": true,
            "messages": [{"role": "user", "content": "stream me"}]
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(raw.contains("data: "), "{raw}");
    assert!(raw.contains("[DONE]"), "{raw}");
    assert!(raw.contains("strea") && raw.contains("m me"), "{raw}");

    // ---- Responses: create ----------------------------------------------
    let r1: Value = client
        .post(format!("{base}/v1/responses"))
        .bearer_auth(&key)
        .json(&json!({
            "model": "agnes-3.0-flash",
            "instructions": "be terse",
            "input": "what is 1+1",
            "max_output_tokens": 32
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["object"], "response", "{r1}");
    assert_eq!(r1["status"], "completed");
    assert_eq!(r1["instructions"], "be terse");
    assert!(r1["id"].as_str().unwrap().starts_with("resp_"));
    assert!(r1["usage"]["total_tokens"].as_u64().unwrap() > 0);
    assert!(output_text(&r1).contains("what is 1+1"), "{r1}");
    let rid1 = r1["id"].as_str().unwrap().to_string();

    // ---- Responses: chained turn ----------------------------------------
    let r2: Value = client
        .post(format!("{base}/v1/responses"))
        .bearer_auth(&key)
        .json(&json!({
            "model": "agnes-3.0-flash",
            "previous_response_id": rid1,
            "input": "and again"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["previous_response_id"], rid1, "{r2}");
    let text2 = output_text(&r2);
    assert!(text2.contains("what is 1+1"), "history replayed: {text2}");
    assert!(text2.contains("and again"), "{text2}");

    // ---- Responses: get / input_items / isolation -----------------------
    let got: Value = client
        .get(format!("{base}/v1/responses/{rid1}"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(got["id"], rid1);
    let other = client
        .get(format!("{base}/v1/responses/{rid1}"))
        .bearer_auth(&key_b)
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), 404);

    let items: Value = client
        .get(format!("{base}/v1/responses/{rid1}/input_items"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(items["object"], "list");
    assert!(items["data"].as_array().unwrap().len() >= 2, "{items}");

    // ---- Responses: streaming -------------------------------------------
    let raw = client
        .post(format!("{base}/v1/responses"))
        .bearer_auth(&key)
        .json(&json!({
            "model": "agnes-3.0-flash",
            "input": "count to three",
            "stream": true
        }))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let events = sse_events(&raw);
    assert_eq!(
        events.first().map(String::as_str),
        Some("response.created"),
        "{events:?}"
    );
    assert!(
        events.iter().any(|e| e == "response.output_text.delta"),
        "{events:?}"
    );
    assert_eq!(
        events.last().map(String::as_str),
        Some("response.completed"),
        "{events:?}"
    );
    for needed in [
        "response.output_item.added",
        "response.content_part.added",
        "response.output_text.done",
        "response.content_part.done",
        "response.output_item.done",
    ] {
        assert!(
            events.iter().any(|e| e == needed),
            "missing {needed}: {events:?}"
        );
    }
    let seqs: Vec<u64> = raw
        .lines()
        .filter_map(|l| l.strip_prefix("data: "))
        .filter_map(|d| serde_json::from_str::<Value>(d).ok())
        .filter_map(|v| v["sequence_number"].as_u64())
        .collect();
    assert!(
        seqs.len() >= 6 && seqs.windows(2).all(|w| w[0] < w[1]),
        "{seqs:?}"
    );

    // ---- video task pinning ---------------------------------------------
    let created: Value = client
        .post(format!("{base}/v1/videos"))
        .bearer_auth(&key)
        .json(&json!({"model": "agnes-video", "prompt": "a cat"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created["id"], "vid-1");
    let poll: Value = client
        .get(format!("{base}/agnesapi?video_id=vid-1"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(poll["seen"], format!("Bearer {OK_KEY}"), "{poll}");

    // ---- delete ----------------------------------------------------------
    let deleted: Value = client
        .delete(format!("{base}/v1/responses/{rid1}"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(deleted["deleted"], true);
    let gone = client
        .get(format!("{base}/v1/responses/{rid1}"))
        .bearer_auth(&key)
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status(), 404);

    // ---- RPM cap ---------------------------------------------------------
    let key_rpm = new_key(&client, &base, "tenant-rpm", 1).await;
    let first = client
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(&key_rpm)
        .json(&json!({"model": "m", "messages": [{"role": "user", "content": "rpm"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let second = client
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(&key_rpm)
        .json(&json!({"model": "m", "messages": [{"role": "user", "content": "rpm"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), 429);
    assert!(second.headers().contains_key("retry-after"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quota_slot_is_marked_and_fails_over() {
    let upstream = start_mock().await;
    let dir = temp_dir("quota");
    let cfg = test_config(
        upstream,
        &dir,
        vec![SlotSeed {
            name: "quota".into(),
            key: QUOTA_KEY.into(),
        }],
    );
    let base = start_proxy(cfg).await;
    let client = reqwest::Client::new();
    let key = new_key(&client, &base, "quota-tenant", 0).await;

    let resp = client
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(&key)
        .json(&json!({"model": "m", "messages": [{"role": "user", "content": "hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 503, "all slots exhausted");

    let slots: Value = client
        .get(format!("{base}/admin/api/slots"))
        .header("x-admin-token", ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(slots["slots"][0]["status"], "exhausted", "{slots}");

    let _ = std::fs::remove_dir_all(&dir);
}
