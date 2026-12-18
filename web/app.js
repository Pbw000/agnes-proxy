const $ = (s) => document.querySelector(s);
const show = (id, on) => $(id).classList.toggle("hidden", !on);

async function api(path, opts = {}) {
  const r = await fetch("/admin/api" + path, {
    credentials: "same-origin",
    headers: { "content-type": "application/json" },
    ...opts,
  });
  if (r.status === 401) {
    enterLogin();
    throw new Error("login required");
  }
  const text = await r.text();
  let data = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { error: text };
  }
  if (!r.ok) throw new Error(data.error || text || r.status);
  return data;
}

function enterLogin() {
  show("#login", true);
  show("#console", false);
}

function enterConsole(user) {
  show("#login", false);
  show("#console", true);
  $("#whoami").textContent = user || "admin";
  refresh();
}

/* ---------------- login ---------------- */
function leadingZeros(bytes) {
  let n = 0;
  for (const b of bytes) {
    if (b === 0) {
      n += 8;
      continue;
    }
    n += Math.clz32(b) - 24;
    break;
  }
  return n;
}

/** Solve sha256(challenge || nonce_le) leading-zero-bits >= difficulty. */
async function solvePow(id, difficulty) {
  const base = new TextEncoder().encode(id);
  const buf = new Uint8Array(base.length + 8);
  buf.set(base);
  const dv = new DataView(buf.buffer, base.length, 8);
  for (let n = 0; ; n++) {
    dv.setBigUint64(0, BigInt(n), true);
    const d = new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
    if (leadingZeros(d) >= difficulty) return n;
    if ((n & 1023) === 1023) await new Promise((r) => setTimeout(r, 0));
  }
}

$("#login-form").onsubmit = async (e) => {
  e.preventDefault();
  $("#l-msg").textContent = "";
  const username = $("#l-user").value.trim();
  const password = $("#l-pass").value;
  let body = { username, password };
  try {
    for (let round = 0; round < 3; round++) {
      const r = await fetch("/admin/api/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await r.json().catch(() => ({}));
      if (r.ok) {
        $("#l-pass").value = "";
        enterConsole(data.user);
        return;
      }
      if (r.status === 401 && data.c) {
        if (!crypto.subtle) throw new Error("需要 HTTPS 或 localhost 才能计算工作量证明");
        $("#l-msg").textContent = `失败次数过多，正在计算验证（难度 ${data.d} bits）…`;
        const nonce = await solvePow(data.c, data.d);
        body = { username, password, challenge: { id: data.c, nonce } };
        continue;
      }
      if (r.status === 429) {
        const ra = r.headers.get("retry-after");
        throw new Error(ra ? `IP 已封禁，${ra}s 后重试` : "请求被拒绝");
      }
      if (r.status === 403) throw new Error("IP 已被封禁");
      throw new Error("用户名或密码错误");
    }
    throw new Error("验证未通过");
  } catch (err) {
    $("#l-msg").textContent = err.message;
  }
};

$("#btn-logout").onclick = async () => {
  try {
    await api("/logout", { method: "POST" });
  } catch {}
  enterLogin();
};

$("#btn-pass").onclick = async () => {
  const old = prompt("当前密码");
  if (!old) return;
  const nw = prompt("新密码（至少 8 位）");
  if (!nw) return;
  try {
    await api("/password", { method: "POST", body: JSON.stringify({ old, new: nw }) });
    alert("密码已更新");
  } catch (e) {
    alert(e.message);
  }
};

/* ---------------- helpers ---------------- */
function cell(tr, text, cls) {
  const td = document.createElement("td");
  td.textContent = text == null ? "" : String(text);
  if (cls) td.className = cls;
  tr.appendChild(td);
  return td;
}

function btn(label, fn, cls) {
  const b = document.createElement("button");
  b.textContent = label;
  if (cls) b.className = cls;
  b.onclick = fn;
  return b;
}

function fmtTs(sec) {
  if (!sec) return "-";
  return new Date(sec * 1000).toLocaleString("zh-CN", { hour12: false });
}

function fmtUptime(s) {
  const d = Math.floor(s / 86400),
    h = Math.floor((s % 86400) / 3600),
    m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
}

async function testSlot(id, name) {
  const r = await api(`/slots/${id}/test`, { method: "POST" });
  alert(
    `${name}: ${r.ok ? "OK" : "FAIL"}\nHTTP ${r.status}  ${r.latency_ms}ms  模型 ${r.models}\n${r.detail || ""}`,
  );
  refresh();
}

/* ---------------- render ---------------- */
async function refresh() {
  try {
    const o = await api("/overview");
    $("#uptime").textContent = fmtUptime(o.uptime_secs);
    $("#slotcount").textContent = `${o.slots_available}/${o.slots_total}`;
    $("#usercount").textContent = o.users;
    $("#reqstat").textContent = `${o.requests_ok} / ${o.requests_fail}`;

    const s = await api("/slots");
    const tb = $("#slots tbody");
    tb.replaceChildren();
    for (const x of s.slots) {
      const tr = document.createElement("tr");
      cell(tr, x.id);
      cell(tr, x.name);
      cell(tr, x.key_tail);
      cell(tr, x.enabled ? "是" : "否", x.enabled ? "" : "err");
      cell(tr, x.status, x.status);
      cell(tr, x.cooldown_remaining ? x.cooldown_remaining + "s" : "-");
      cell(tr, x.ok);
      cell(tr, x.fail);
      cell(tr, x.probe_hits);
      cell(tr, x.last_error || "", x.last_error ? "err" : "");
      cell(tr, x.note);
      const td = document.createElement("td");
      td.append(
        btn("测试", () => testSlot(x.id, x.name)),
        btn("复位", async () => {
          await api(`/slots/${x.id}/reset`, { method: "POST" });
          refresh();
        }),
        btn("换Key", async () => {
          const k = prompt(`输入 ${x.name} 的新上游 Key`);
          if (!k) return;
          await api(`/slots/${x.id}`, { method: "PATCH", body: JSON.stringify({ key: k }) });
          refresh();
        }),
        btn("禁用/启用", async () => {
          await api(`/slots/${x.id}`, { method: "PATCH", body: JSON.stringify({ enabled: !x.enabled }) });
          refresh();
        }),
        btn("删除", async () => {
          if (!confirm(`删除槽位 ${x.name}？`)) return;
          await api(`/slots/${x.id}`, { method: "DELETE" });
          refresh();
        }),
      );
      tr.appendChild(td);
      tb.appendChild(tr);
    }

    const u = await api("/users");
    const ub = $("#users tbody");
    ub.replaceChildren();
    for (const x of u.users) {
      const tr = document.createElement("tr");
      cell(tr, x.id);
      cell(tr, x.name);
      cell(tr, x.key_prefix);
      cell(tr, x.enabled ? "是" : "否", x.enabled ? "" : "err");
      const rpmTd = document.createElement("td");
      const inp = document.createElement("input");
      inp.type = "number";
      inp.min = "0";
      inp.value = x.rpm_limit;
      inp.style.width = "90px";
      const save = btn("保存", async () => {
        await api(`/users/${x.id}`, {
          method: "PATCH",
          body: JSON.stringify({ rpm_limit: Number(inp.value) || 0 }),
        });
        refresh();
      });
      rpmTd.append(inp, save);
      tr.appendChild(rpmTd);
      cell(tr, x.rpm_used);
      cell(tr, fmtTs(x.created_at));
      cell(tr, x.note);
      const td = document.createElement("td");
      td.append(
        btn("测试", async () => {
          const r = await api(`/users/${x.id}/test`, { method: "POST" });
          alert(`${x.name}: ${r.ok ? "启用中" : "已禁用"}\nRPM 限制 ${r.rpm_limit}，本分钟 ${r.rpm_used}`);
        }),
        btn("禁用/启用", async () => {
          await api(`/users/${x.id}`, { method: "PATCH", body: JSON.stringify({ enabled: !x.enabled }) });
          refresh();
        }),
        btn("删除", async () => {
          if (!confirm(`删除 Key ${x.name}？该 Key 立即失效`)) return;
          await api(`/users/${x.id}`, { method: "DELETE" });
          refresh();
        }),
      );
      tr.appendChild(td);
      ub.appendChild(tr);
    }

    const l = await api("/logs?limit=100");
    const lb = $("#logs tbody");
    lb.replaceChildren();
    for (const r of l.logs) {
      const tr = document.createElement("tr");
      cell(tr, fmtTs(r.ts));
      cell(tr, r.user);
      cell(tr, r.path);
      cell(tr, r.model);
      cell(tr, r.slot);
      cell(tr, r.probe === 0 ? "home" : "+" + r.probe);
      cell(tr, r.status, r.status >= 400 ? "err" : "healthy");
      cell(tr, r.latency_ms);
      cell(tr, r.err || "", r.err ? "err" : "");
      lb.appendChild(tr);
    }
  } catch (e) {
    if (e.message !== "login required") console.warn(e);
  }
}

/* ---------------- actions ---------------- */
$("#btn-add-slot").onclick = async () => {
  const name = $("#s-name").value.trim();
  const key = $("#s-key").value.trim();
  if (!name || !key) return alert("名称和 Key 必填");
  try {
    await api("/slots", {
      method: "POST",
      body: JSON.stringify({ name, key, note: $("#s-note").value.trim() }),
    });
    $("#s-name").value = $("#s-key").value = $("#s-note").value = "";
    refresh();
  } catch (e) {
    alert(e.message);
  }
};

$("#btn-test-all").onclick = async () => {
  const r = await api("/slots/test-all", { method: "POST" });
  const lines = r.results.map(
    (x) => `${x.name}: ${x.result.ok ? "OK" : "FAIL"} HTTP ${x.result.status} ${x.result.latency_ms}ms`,
  );
  alert(lines.join("\n") || "没有槽位");
  refresh();
};

$("#btn-add-user").onclick = async () => {
  const name = $("#u-name").value.trim();
  if (!name) return;
  try {
    const r = await api("/users", {
      method: "POST",
      body: JSON.stringify({
        name,
        note: $("#u-note").value.trim(),
        rpm_limit: Number($("#u-rpm").value) || 0,
      }),
    });
    $("#newkey").textContent = r.key;
    $("#u-name").value = $("#u-note").value = "";
    refresh();
  } catch (e) {
    alert(e.message);
  }
};

/* ---------------- boot ---------------- */
(async () => {
  try {
    const me = await api("/me");
    enterConsole(me.user);
  } catch {
    enterLogin();
  }
})();
setInterval(() => {
  if (!$("#console").classList.contains("hidden")) refresh();
}, 3000);
