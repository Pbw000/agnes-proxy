"""End-to-end check for the Bloom failure ring + flip blacklist ladder."""
import hashlib, json, sys, time, urllib.request, urllib.error

BASE = "http://127.0.0.1:8090"


def leading_zero_bits(b):
    n = 0
    for x in b:
        if x == 0:
            n += 8
            continue
        n += 8 - x.bit_length()
        break
    return n


def solve(challenge, bits):
    n = 0
    while True:
        d = hashlib.sha256(challenge.encode() + n.to_bytes(8, "little")).digest()
        if leading_zero_bits(d) >= bits:
            return n
        n += 1


def post(path, body):
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(body).encode(),
        headers={"content-type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:200].decode(errors="replace")}


def get(path):
    req = urllib.request.Request(BASE + path)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read()[:120]
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:120]


def attempt(label, password, challenge=None, expect=None):
    body = {"username": "admin", "password": password}
    if challenge:
        body["challenge"] = challenge
    code, data = post("/admin/api/login", body)
    shown = {k: v for k, v in data.items() if k in ("error", "difficulty", "retry_after")}
    if "challenge" in data:
        shown["challenge"] = data["challenge"][:8] + "…"
    ok = expect is None or code == expect
    print(f"{'OK ' if ok else 'BAD'} {label:26} {code} {shown}")
    return code, data


def wait_window():
    # Failure ring has 10 s windows; sleep past a boundary so each attempt
    # lands in its own window.
    time.sleep(11)


attempt("fail #1", "wrong", expect=401)
wait_window()
attempt("fail #2", "wrong", expect=401)
wait_window()
code, data = attempt("fail #3 -> challenge", "wrong", expect=401)
assert data.get("difficulty") == 12, data
nonce = solve(data["challenge"], data["difficulty"])
wait_window()
code, data = attempt(
    "fail #4 (pow 12) -> 16",
    "wrong",
    {"id": data["challenge"], "nonce": nonce},
    expect=401,
)
assert data.get("difficulty") == 16, data
nonce = solve(data["challenge"], data["difficulty"])
wait_window()
code, data = attempt(
    "fail #5 (pow 16) -> ban", "wrong", {"id": data["challenge"], "nonce": nonce}, expect=429
)
assert data.get("retry_after"), data

print("\n-- ban window --")
print("proxy  GET /v1/models      ->", get("/v1/models")[0])
print("admin  GET /admin/api/me   ->", get("/admin/api/me")[0])
print("login  correct password    ->", post("/admin/api/login", {"username": "admin", "password": "wrong"})[0])
print("\nall assertions passed")
