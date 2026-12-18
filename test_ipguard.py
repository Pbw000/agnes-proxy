"""End-to-end check: 8-window Bloom ring -> long flip-blacklist ban.

Runs its own instance on :8093 with a 2 s window / 60 s ban so the whole
ladder finishes in ~20 s.
"""

import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

PORT = 8093
BASE = f"http://127.0.0.1:{PORT}"
DB = "test_guard.db"


def admin_token():
    text = open("config.toml", encoding="utf-8").read()
    return text.split('admin_token = "')[1].split('"')[0]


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


def req(path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(
        BASE + path,
        data=data,
        headers={"content-type": "application/json"},
        method=method or ("POST" if data else "GET"),
    )
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def login(password, challenge=None):
    body = {"username": "admin", "password": password}
    if challenge:
        body["challenge"] = challenge
    code, raw, _ = req("/admin/api/login", body)
    try:
        data = json.loads(raw) if raw else {}
    except Exception:
        data = {}
    return code, data, len(raw)


def step(label, code, data, size, expect):
    shown = {k: v for k, v in data.items() if k in ("d",)}
    if "c" in data:
        shown["c"] = data["c"][:6] + "…"
    ok = code == expect
    print(f"{'OK ' if ok else 'BAD'} {label:34} {code} {size:>3}B {shown}")
    return ok


def main():
    tok = admin_token()
    env = os.environ.copy()
    env.update(
        {
            "AGNES_PROXY_CONFIG": "config.toml",
            "AGNES_PROXY_LISTEN": f"127.0.0.1:{PORT}",
            "AGNES_PROXY_GUARD_WINDOW": "2",
            "AGNES_PROXY_GUARD_BAN": "20",
            "AGNES_PROXY_DB": DB,
        }
    )
    for f in (DB, DB + "-wal", DB + "-shm"):
        try:
            os.remove(f)
        except FileNotFoundError:
            pass
    proc = subprocess.Popen(
        ["./target/debug/agnes-proxy.exe"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(50):
            try:
                req("/")
                break
            except Exception:
                time.sleep(0.2)

        good = True

        def next_window():
            # Land each attempt just after a window boundary: the ring only
            # holds 8 windows, so drifting boundaries would evict the oldest
            # one before the 8th failure.
            t = time.time()
            time.sleep(2.0 - (t % 2.0) + 0.05)

        gap = next_window
        for i in (1, 2):
            good &= step(f"fail #{i}", *login("wrong"), expect=401)
            next_window()

        code, data, size = login("wrong")
        good &= step("fail #3 -> challenge 12", code, data, size, 401)
        assert data.get("d") == 12, data

        nonce = solve(data["c"], data["d"])
        next_window()
        code, data, size = login("wrong", {"id": data["c"], "nonce": nonce})
        good &= step("fail #4 (pow) -> 16", code, data, size, 401)
        assert data.get("d") == 16, data

        for i in range(5, 8):
            nonce = solve(data["c"], data["d"])
            next_window()
            code, data, size = login("wrong", {"id": data["c"], "nonce": nonce})
            good &= step(f"fail #{i} (pow) -> 16", code, data, size, 401)
            assert data.get("d") == 16, data

        nonce = solve(data["c"], data["d"])
        next_window()
        code, data, size = login("wrong", {"id": data["c"], "nonce": nonce})
        good &= step("fail #8 (all windows) -> ban", code, data, size, 429)

        print("\n-- ban window --")
        for path, method, want in (
            ("/v1/models", "GET", 403),
            ("/agnesapi?video_id=x", "GET", 403),
            ("/admin/api/me", "GET", 429),
        ):
            code, raw, hdrs = req(path, method=method)
            ok = code == want and len(raw) == 0
            print(f"{'OK ' if ok else 'BAD'} {method} {path:22} {code} {len(raw)}B retry-after={hdrs.get('retry-after') or hdrs.get('Retry-After')}")
            good &= ok

        # A correct password must also be refused while banned.
        code, _, size = login(tok)
        ok = code == 429
        print(f"{'OK ' if ok else 'BAD'} correct password while banned    {code} {size}B")
        good &= ok

        # Static assets stay reachable (no API surface behind them).
        code, _, _ = req("/assets/style.css")
        print(f"{'OK ' if code == 200 else 'BAD'} static asset                    {code}")

        # Ban expires: after 60 s the IP may log in again.
        print("\n-- waiting out the ban (60 s) --")
        time.sleep(61)
        code, data, size = login(tok)
        ok = code == 200
        print(f"{'OK ' if ok else 'BAD'} login after ban expired         {code} {size}B")
        good &= ok

        # After the ban expired the ring has also aged out (8 x 2 s windows),
        # so the next failure starts again at the bottom of the ladder.
        code, data, size = login("wrong")
        ok = code == 401 and not data
        print(f"{'OK ' if ok else 'BAD'} fail right after success        {code} {size}B {data}")
        good &= ok

        print("\nall assertions passed" if good else "\nFAILURES PRESENT")
        return 0 if good else 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
