#!/usr/bin/env python3
"""Smoke test for the Responses API front-end (`/v1/responses`).

Covers: non-stream create, chained turn (previous_response_id resolved
locally), GET/DELETE, tenant isolation, SSE event ordering.

Usage: python test_responses.py [base_url] [admin_token] [model]
"""

import json
import os
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18090"
ADMIN = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("AGNES_PROXY_ADMIN_TOKEN", "")
if not ADMIN:
    raise SystemExit("usage: test_responses.py [base_url] [admin_token] [model]  "
                     "(or set AGNES_PROXY_ADMIN_TOKEN / pass arg 2)")
MODEL = sys.argv[3] if len(sys.argv) > 3 else "agnes-3.0-flash"

PASS, FAIL = [], []


def req(method, path, body=None, key=None, admin=None, stream=False):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    r.add_header("content-type", "application/json")
    if key:
        r.add_header("authorization", "Bearer " + key)
    if admin:
        r.add_header("x-admin-token", admin)
    try:
        with urllib.request.urlopen(r, timeout=180) as resp:
            raw = resp.read()
            if stream:
                return resp.status, raw.decode("utf-8", "replace")
            return resp.status, json.loads(raw or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw or "{}")
        except json.JSONDecodeError:
            return e.code, raw


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(("  ok   " if cond else "  FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))


def make_png(size=96):
    """Noise PNG (compresses poorly, so the data URL is > 4 KiB)."""
    import base64
    import random
    import struct
    import zlib

    random.seed(7)
    zero = bytes([0])
    raw = b"".join(
        zero + bytes(random.getrandbits(8) for _ in range(size * 3))
        for _ in range(size)
    )

    def chunk(tag, data):
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    signature = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
    png = (
        signature
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    return base64.b64encode(png).decode()


def new_key(name):
    st, j = req("POST", "/admin/api/users", {"name": name, "rpm_limit": 0}, admin=ADMIN)
    assert st == 200, (st, j)
    return j["key"]


def output_text(obj):
    out = ""
    for item in obj.get("output", []):
        if item.get("type") == "message":
            for p in item.get("content", []):
                out += p.get("text", "")
    return out


def main():
    print(f"target {BASE}  model {MODEL}")
    key = new_key("resp-test-" + str(abs(hash(MODEL)) % 10000))
    key2 = new_key("resp-test-b-" + str(abs(hash(MODEL)) % 10000))

    # ---- 1. non-stream -------------------------------------------------
    st, r1 = req(
        "POST",
        "/v1/responses",
        {
            "model": MODEL,
            "instructions": "Answer in one short sentence.",
            "input": "What is 1+1? Answer with the number.",
            "max_output_tokens": 64,
        },
        key=key,
    )
    text1 = output_text(r1) if isinstance(r1, dict) else ""
    check("create: 200", st == 200, str(r1)[:300])
    check("create: object=response", r1.get("object") == "response")
    check("create: id prefix", str(r1.get("id", "")).startswith("resp_"))
    check("create: status completed", r1.get("status") == "completed", r1.get("status"))
    check("create: has output_text", bool(text1), str(r1)[:300])
    check("create: usage tokens > 0", (r1.get("usage") or {}).get("total_tokens", 0) > 0, str(r1.get("usage")))
    check("create: instructions echoed", r1.get("instructions") == "Answer in one short sentence.")
    check("create: output_text convenience", r1.get("output_text") == text1)
    rid1 = r1.get("id")
    print("     answer:", text1.replace("\n", " ")[:100])

    # ---- 2. chained turn ----------------------------------------------
    st, r2 = req(
        "POST",
        "/v1/responses",
        {
            "model": MODEL,
            "previous_response_id": rid1,
            "input": "Repeat my previous question verbatim, nothing else.",
            "max_output_tokens": 64,
        },
        key=key,
    )
    text2 = output_text(r2) if isinstance(r2, dict) else ""
    check("chain: 200", st == 200, str(r2)[:300])
    check("chain: previous_response_id echoed", r2.get("previous_response_id") == rid1)
    check("chain: model saw history", "1+1" in text2 or "1 + 1" in text2 or "一加一" in text2, text2[:200])
    print("     answer:", text2.replace("\n", " ")[:100])

    # ---- 3. GET / DELETE / isolation ----------------------------------
    st, g = req("GET", f"/v1/responses/{rid1}", key=key)
    check("get: 200 + same id", st == 200 and g.get("id") == rid1, str(g)[:200])
    st, _ = req("GET", f"/v1/responses/{rid1}", key=key2)
    check("get: other tenant 404", st == 404, str(st))
    st, _ = req("POST", "/v1/responses", {"model": MODEL, "previous_response_id": rid1, "input": "hi"}, key=key2)
    check("chain: other tenant rejected", st == 400, str(st))
    st, items = req("GET", f"/v1/responses/{rid1}/input_items", key=key)
    check("input_items: list with items", st == 200 and items.get("object") == "list" and len(items.get("data", [])) >= 2)

    # ---- 4. stream -----------------------------------------------------
    st, raw = req(
        "POST",
        "/v1/responses",
        {"model": MODEL, "input": "Count from 1 to 3, comma separated, no words.", "stream": True},
        key=key,
        stream=True,
    )
    events = []
    for line in raw.splitlines():
        if line.startswith("event: "):
            events.append(line[7:].strip())
    check("stream: 200", st == 200, raw[:200])
    check("stream: response.created first", events[:1] == ["response.created"], str(events[:3]))
    check("stream: has deltas", "response.output_text.delta" in events, str(events[:8]))
    check("stream: terminal completed", events[-1:] == ["response.completed"], str(events[-3:]))
    check("stream: item lifecycle", all(
        e in events for e in ["response.output_item.added", "response.content_part.added",
                              "response.output_text.done", "response.content_part.done",
                              "response.output_item.done"]
    ), str(events))
    seqs = []
    for chunk in raw.split("\n\n"):
        for line in chunk.splitlines():
            if line.startswith("data: ") and '"sequence_number"' in line:
                seqs.append(json.loads(line[6:])["sequence_number"])
    check("stream: sequence monotonic", seqs == sorted(seqs) and len(seqs) >= 6, str(seqs[:10]))
    # grab the completed response for the next assertions
    done = [json.loads(l[6:]) for l in raw.splitlines()
            if l.startswith("data: ") and '"type": "response.completed"' in l.replace('"type":"', '"type": "')]
    if done:
        r3 = done[-1]["response"]
        check("stream: completed has usage", (r3.get("usage") or {}).get("total_tokens", 0) > 0, str(r3.get("usage")))
        check("stream: completed has output text", bool(output_text(r3)), str(r3)[:300])
        rid3 = r3.get("id")
        st, g = req("GET", f"/v1/responses/{rid3}", key=key)
        check("stream: stored and readable", st == 200 and g.get("id") == rid3)
    else:
        check("stream: completed payload", False, "no response.completed data line")

    # ---- 5. inline image: dedupe on write, original on read -------------
    img_url = "data:image/png;base64," + make_png()
    st, ri = req(
        "POST",
        "/v1/responses",
        {
            "model": MODEL,
            "input": [
                {
                    "type": "message",
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": "What colour dominates this image? One word."},
                        {"type": "input_image", "image_url": img_url},
                    ],
                }
            ],
            "max_output_tokens": 32,
        },
        key=key,
    )
    texti = output_text(ri) if isinstance(ri, dict) else ""
    check("image: 200", st == 200, str(ri)[:300])
    check("image: answered", bool(texti.strip()), str(ri)[:300])
    ridi = ri.get("id")
    st, items = req("GET", f"/v1/responses/{ridi}/input_items", key=key)
    ok = st == 200 and any(
        p.get("image_url") == img_url
        for it in items.get("data", [])
        for p in (it.get("content") or [])
        if isinstance(p, dict)
    )
    check("image: original data URL served back (no blob ref leak)", ok, str(items)[:400])
    check("image: no agnesproxy:// ref", "agnesproxy://" not in json.dumps(items))
    st, ri2 = req(
        "POST",
        "/v1/responses",
        {
            "model": MODEL,
            "previous_response_id": ridi,
            "input": "Name the image again in one word.",
            "max_output_tokens": 32,
        },
        key=key,
    )
    check("image: chained turn ok", st == 200 and bool(output_text(ri2).strip()), str(ri2)[:300])

    # ---- 6. delete -----------------------------------------------------
    st, d = req("DELETE", f"/v1/responses/{rid1}", key=key)
    check("delete: 200 deleted=true", st == 200 and d.get("deleted") is True, str(d))
    st, _ = req("GET", f"/v1/responses/{rid1}", key=key)
    check("delete: gone", st == 404, str(st))

    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("failed:", FAIL)
        sys.exit(1)


if __name__ == "__main__":
    main()
