const $ = (s) => document.querySelector(s);
let token = localStorage.getItem("agnes_admin_token") || "";
$("#token").value = token;

const hdr = () => ({ "x-admin-token": token, "content-type": "application/json" });

async function api(path, opts = {}) {
  const r = await fetch("/admin/api" + path, { ...opts, headers: hdr() });
  if (!r.ok) throw new Error((await r.text()).slice(0, 300));
  return r.json();
}

function setConn(ok) {
  const el = $("#conn");
  el.textContent = ok ? "已连接" : "未连接";
  el.className = "pill " + (ok ? "on" : "off");
}

function cell(tr, text, cls) {
  const td = document.createElement("td");
  td.textContent = text == null ? "" : String(text);
  if (cls) td.className = cls;
  tr.appendChild(td);
  return td;
}

function fmtTs(sec) {
  if (!sec) return "-";
  const d = new Date(sec * 1000);
  return d.toLocaleTimeString("zh-CN", { hour12: false });
}

function fmtUptime(s) {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
}

async function refresh() {
  try {
    const o = await api("/overview");
    setConn(true);
    $("#uptime").textContent = fmtUptime(o.uptime_secs);
    $("#slotcount").textContent = o.slots.length;
    $("#usercount").textContent = o.users;
    $("#upstream").textContent = o.config.upstream;

    const tb = $("#slots tbody");
    tb.replaceChildren();
    for (const s of o.slots) {
      const tr = document.createElement("tr");
      cell(tr, s.name);
      cell(tr, s.tail);
      cell(tr, s.status, s.status);
      cell(tr, s.cooldown_remaining ? s.cooldown_remaining + "s" : "-");
      cell(tr, s.consecutive_429);
      cell(tr, s.ok);
      cell(tr, s.fail);
      cell(tr, s.probe_hits);
      cell(tr, s.last_status || "-");
      cell(tr, s.last_error || "", s.last_error ? "err" : "");
      const td = document.createElement("td");
      const b = document.createElement("button");
      b.textContent = "复位";
      b.onclick = async () => {
        try {
          await api(`/slots/${encodeURIComponent(s.name)}/reset`, { method: "POST" });
          refresh();
        } catch (e) {
          alert(e.message);
        }
      };
      td.appendChild(b);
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
      cell(tr, x.enabled ? "是" : "否", x.enabled ? "healthy" : "exhausted");
      cell(tr, fmtTs(x.created_at));
      cell(tr, x.note);
      const td = document.createElement("td");
      const del = document.createElement("button");
      del.textContent = "删除";
      del.onclick = async () => {
        if (!confirm(`删除用户 ${x.name}？其 Key 将立即失效`)) return;
        await api(`/users/${x.id}`, { method: "DELETE" });
        refresh();
      };
      const tog = document.createElement("button");
      tog.textContent = x.enabled ? "禁用" : "启用";
      tog.style.marginLeft = "6px";
      tog.onclick = async () => {
        await api(`/users/${x.id}`, { method: "PATCH", body: JSON.stringify({ enabled: !x.enabled }) });
        refresh();
      };
      td.append(del, tog);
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
    setConn(false);
  }
}

$("#save-token").onclick = () => {
  token = $("#token").value.trim();
  localStorage.setItem("agnes_admin_token", token);
  refresh();
};

$("#adduser").onclick = async () => {
  const name = $("#newuser").value.trim();
  if (!name) return;
  try {
    const r = await api("/users", { method: "POST", body: JSON.stringify({ name }) });
    $("#newkey").textContent = r.key;
    $("#newuser").value = "";
    refresh();
  } catch (e) {
    alert(e.message);
  }
};

if (token) refresh();
setInterval(() => token && refresh(), 3000);
