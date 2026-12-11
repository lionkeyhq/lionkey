"use strict";

// Only values typed into native dialogs reach lionkey; this page never sees them.
const SECURE_PREFIX = "https" + ":" + "//";
const LABEL_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/;
const NICK_RE = /^[a-z0-9][a-z0-9_-]{0,31}$/;

const SIMPLE_RESULTS = {
  added: "已加入金鑰。",
  ai_on: "已允許這台電腦上的 AI 使用。",
  ai_off: "已停止讓 AI 使用。",
  deleted: "已刪除。",
  removed: "已從這台電腦移除。",
  armed: "等新電腦中（10 分鐘內有效）。請在新電腦上請 AI「安裝 lionkey」，或自己在終端機輸入：npm i -g lionkey，再輸入 lionkey。",
  card_created: "恢復卡已建立。",
  card_ok: "恢復卡測試成功。",
  card_revoked: "恢復卡已停用。",
  cancel_requested: "已送出取消要求。請用手機 Face ID 同意。"
};
const LABEL_RULE_MSG = "名稱只能用小寫英文字母、數字和 . _ : -，第一個字要是字母或數字。";

let S = null;
let P = null;
let profilesErr = null;
let profileForm = null;
let currentTab = "keys";
let busy = false;
let pairTimer = null;
let pendingImport = null;

const $ = (id) => document.getElementById(id);

function sleep(ms) { return new Promise((res) => { setTimeout(res, ms); }); }

function setStatus(text) {
  const el = $("status");
  el.replaceChildren();
  if (text) el.append(text);
}

function errText(code) {
  if (code === "not_author") {
    return "這把金鑰是在另一台電腦上建立的，請在那台電腦上改名。";
  }
  if (code === "invalid_profile") {
    return "設定有誤，請檢查名稱與金鑰";
  }
  if (code === "profile_exists") {
    return "已經有同名的設定組";
  }
  if (code === "profiles_corrupt") {
    return "設定組檔案損壞，請用 lionkey ai profile list 查看";
  }
  if (code === "profile_not_found") {
    return "找不到這個設定組";
  }
  return "沒有完成（錯誤代碼：" + code + "）。";
}

function authExpired() {
  stopPolling();
  setStatus("登入已過期。請點選單列的獅子圖示，選「打開儀表板」。");
}

async function getJSON(path) {
  const r = await fetch(path, { credentials: "same-origin", cache: "no-store" });
  if (r.status === 401) { authExpired(); throw new Error("auth"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || "network_" + r.status);
  return j;
}

async function post(path, body) {
  const r = await fetch(path, {
    credentials: "same-origin",
    cache: "no-store",
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Lionkey": "1" },
    body: JSON.stringify(body || {})
  });
  if (r.status === 401) { authExpired(); throw new Error("auth"); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || "network_" + r.status);
  return j;
}

function stopPolling() {
  if (pairTimer) { clearInterval(pairTimer); pairTimer = null; }
}

function managePolling() {
  const pending = !!(S && S.pairing && S.pairing.state === "pending");
  if (pending && !pairTimer) {
    pairTimer = setInterval(() => { loadState(); }, 3000);
  } else if (!pending) {
    stopPolling();
  }
}

async function loadState() {
  try {
    S = await getJSON("/api/state");
  } catch (e) {
    if (e.message !== "auth") setStatus(errText(e.message));
    return;
  }
  render();
  managePolling();
}

function setActions(disabled) {
  document.querySelectorAll("main section button, #addbox button, #importbox button").forEach((b) => {
    b.disabled = disabled;
  });
}

async function waitOp(id) {
  let res = { state: "pending" };
  while (res.state === "pending") {
    await sleep(1000);
    res = await getJSON("/api/ops/" + id);
  }
  return res;
}

async function runOp(fn, ctx) {
  if (busy) return;
  busy = true;
  setActions(true);
  setStatus("請看電腦螢幕上跳出的視窗。");
  $("qrbox").replaceChildren();
  try {
    const start = await fn();
    const res = await waitOp(start.op);
    if (res.state === "done") {
      await finishOp(res.message, ctx);
    } else if (res.state === "cancelled") {
      setStatus("已取消。");
    } else {
      setStatus(errText(res.message));
    }
  } catch (e) {
    if (e.message === "op_cancelled") setStatus("已取消。");
    else if (e.message !== "auth") setStatus(errText(e.message));
  } finally {
    busy = false;
    setActions(false);
    await loadState();
  }
}

async function finishOp(message, ctx) {
  const ci = message.indexOf(":");
  const head = ci === -1 ? message : message.slice(0, ci);
  if (head === "import") {
    await showImport(message.slice(ci + 1));
    return;
  }
  if (head === "approval") {
    await showApproval(message.slice(ci + 1));
    return;
  }
  if (head === "imported") {
    $("importbox").replaceChildren();
    pendingImport = null;
    setStatus("已加入 " + message.slice(ci + 1) + " 把金鑰。建議刪除或移走原來的 .env 檔，以免值一直留在檔案裡。");
    return;
  }
  if (message === "renamed") {
    setStatus("已改名為「" + (ctx ? ctx.label : "") + "」，這次改名已記錄在信任記錄中。");
    return;
  }
  setStatus(SIMPLE_RESULTS[message] || errText(message));
}

function approvalPanel(aid, url) {
  setStatus("請用手機相機掃描這個 QR 碼，用 Face ID 同意。");
  const box = $("qrbox");
  box.replaceChildren();
  const img = document.createElement("img");
  img.src = "/api/qr.svg?for=approval&id=" + encodeURIComponent(aid);
  img.alt = "核准用的 QR 碼";
  box.append(img);
  if (typeof url === "string" && url.indexOf(SECURE_PREFIX) === 0) {
    const a = document.createElement("a");
    a.href = url;
    a.rel = "noreferrer";
    a.target = "_blank";
    a.textContent = url;
    box.append(a);
  } else if (typeof url === "string" && url) {
    box.append(url);
  }
}

async function showApproval(aid) {
  let url = "";
  try {
    url = (await getJSON("/api/approvals/" + encodeURIComponent(aid))).url;
  } catch (e) {
    if (e.message !== "auth") setStatus(errText(e.message));
    return;
  }
  approvalPanel(aid, url);
}

async function showImport(id) {
  let data = null;
  try {
    data = await getJSON("/api/imports/" + encodeURIComponent(id));
  } catch (e) {
    setStatus(errText(e.message));
    return;
  }
  pendingImport = id;
  const box = $("importbox");
  box.replaceChildren();
  const tbl = document.createElement("table");
  (data.names || []).forEach((n) => {
    const tr = document.createElement("tr");
    const td1 = document.createElement("td");
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = !!n.ok;
    td1.append(cb);
    const td2 = document.createElement("td");
    td2.textContent = n.name;
    const td3 = document.createElement("td");
    const inp = document.createElement("input");
    inp.type = "text";
    inp.value = n.label;
    inp.className = "label-input";
    td3.append(inp);
    tr.append(td1, td2, td3);
    tbl.append(tr);
  });
  const btn = document.createElement("button");
  btn.type = "button";
  btn.textContent = "加入勾選的金鑰";
  btn.addEventListener("click", () => {
    const rows = [];
    Array.from(tbl.querySelectorAll("tr")).forEach((tr) => {
      const cb = tr.querySelector("input[type=checkbox]");
      if (!cb || !cb.checked) return;
      rows.push({
        name: tr.children[1].textContent,
        label: tr.children[2].querySelector("input").value
      });
    });
    if (!rows.length) { setStatus("請先勾選要加入的金鑰。"); return; }
    runOp(() => post("/api/items/import/commit", { import: pendingImport, rows }));
  });
  box.append(tbl, btn);
}

function mkBtn(text, fn) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = text;
  b.addEventListener("click", fn);
  return b;
}

function clearBoxes() {
  $("addbox").replaceChildren();
}

function addLabel(label) {
  if (!LABEL_RE.test(label)) { setStatus(LABEL_RULE_MSG); return; }
  clearBoxes();
  runOp(() => post("/api/items/add", { label }));
}

function addAWS(nick) {
  clearBoxes();
  runOp(async () => {
    const first = await post("/api/items/add", { label: "aws:" + nick + ":access-key-id" });
    const res = await waitOp(first.op);
    if (res.state === "cancelled") throw new Error("op_cancelled");
    if (res.state !== "done") throw new Error(res.message);
    return post("/api/items/add", { label: "aws:" + nick + ":secret-access-key" });
  });
}

function namePrompt(title, def, rule, onOk) {
  const box = $("addbox");
  box.replaceChildren();
  const c = document.createElement("div");
  c.className = "card";
  const p = document.createElement("p");
  p.textContent = title + "（不是機密）";
  c.append(p);
  const inp = document.createElement("input");
  inp.type = "text";
  inp.value = def;
  inp.className = "label-input";
  c.append(inp);
  const row = document.createElement("div");
  row.className = "row";
  const ok = mkBtn("確定", () => {
    const v = inp.value.trim();
    if (!rule.test(v)) { setStatus(LABEL_RULE_MSG); return; }
    onOk(v);
  });
  const no = mkBtn("取消", clearBoxes);
  row.append(ok, no);
  c.append(row);
  box.append(c);
}

function customPrompt() {
  const box = $("addbox");
  box.replaceChildren();
  const c = document.createElement("div");
  c.className = "card";
  const p = document.createElement("p");
  p.textContent = "輸入完整的金鑰名稱（例如 myservice:main:token）。";
  c.append(p);
  const inp = document.createElement("input");
  inp.type = "text";
  inp.className = "label-input";
  c.append(inp);
  const row = document.createElement("div");
  row.className = "row";
  const ok = mkBtn("確定", () => addLabel(inp.value.trim()));
  const no = mkBtn("取消", clearBoxes);
  row.append(ok, no);
  c.append(row);
  box.append(c);
}

function showAddPanel() {
  const box = $("addbox");
  box.replaceChildren();
  const c = document.createElement("div");
  c.className = "card";
  const p = document.createElement("p");
  p.textContent = "選擇要新增的金鑰類型。金鑰的值稍後在電腦跳出的視窗中輸入。";
  c.append(p);
  const r1 = document.createElement("div");
  r1.className = "row";
  r1.append(
    mkBtn("OpenAI", () => addLabel("openai:api")),
    mkBtn("Anthropic", () => addLabel("anthropic:api"))
  );
  const r2 = document.createElement("div");
  r2.className = "row";
  r2.append(
    mkBtn("AWS", () => namePrompt("AWS 帳號暱稱", "main", NICK_RE, addAWS)),
    mkBtn("Cloudflare", () => namePrompt("Cloudflare 帳號暱稱", "main", NICK_RE, (nick) => addLabel("cf:" + nick + ":api-token"))),
    mkBtn("GitHub", () => namePrompt("GitHub 帳號名稱", "", NICK_RE, (name) => addLabel("github:" + name + ":token"))),
    mkBtn("自訂", customPrompt),
    mkBtn("關閉", clearBoxes)
  );
  c.append(r1, r2);
  box.append(c);
}

function showRename(li, it) {
  const box = document.createElement("span");
  box.className = "row";
  const inp = document.createElement("input");
  inp.type = "text";
  inp.value = it.label;
  inp.className = "label-input";
  const ok = mkBtn("確定", () => {
    const v = inp.value.trim();
    if (!LABEL_RE.test(v)) { setStatus(LABEL_RULE_MSG); return; }
    runOp(() => post(`/api/items/${encodeURIComponent(it.id)}/rename`, { label: v }), { label: v });
  });
  const no = mkBtn("取消", () => { render(); });
  box.append(inp, ok, no);
  li.append(box);
}

function itemRow(it) {
  const li = document.createElement("li");
  li.className = "item";
  const lab = document.createElement("label");
  lab.className = "switch";
  const cb = document.createElement("input");
  cb.type = "checkbox";
  const span = document.createElement("span");
  if (it.needs_approval) {
    cb.checked = false;
    cb.addEventListener("change", () => {
      cb.checked = false;
      runOp(() => post(`/api/items/${encodeURIComponent(it.id)}/allow-ai`, { on: true }));
    });
    const name = document.createElement("span");
    name.className = "item-label";
    name.textContent = it.label;
    span.textContent = "允許 AI 使用（要用手機同意）";
    lab.append(cb, span);
    li.append(name, lab);
    return li;
  }
  const name = document.createElement("span");
  name.className = "item-label";
  name.textContent = it.label;
  cb.checked = !!it.allow_ai;
  cb.addEventListener("change", () => {
    runOp(() => post(`/api/items/${encodeURIComponent(it.id)}/allow-ai`, { on: cb.checked }));
  });
  span.textContent = "允許 AI 使用";
  lab.append(cb, span);
  li.append(name, lab);
  if (it.author_here) {
    li.append(mkBtn("改名", () => { showRename(li, it); }));
    const del = mkBtn("刪除", () => {
      runOp(() => post(`/api/items/${encodeURIComponent(it.id)}/delete`, {}));
    });
    del.classList.add("danger");
    li.append(del);
  } else {
    li.append(mkBtn("從這台電腦移除", () => {
      runOp(() => post(`/api/items/${encodeURIComponent(it.id)}/delete`, {}));
    }));
  }
  return li;
}

function renderKeys() {
  const sec = $("keys");
  sec.replaceChildren();
  const head = document.createElement("div");
  head.className = "row";
  head.append(
    mkBtn(S.items.length ? "新增金鑰" : "新增第一把金鑰", showAddPanel),
    mkBtn("從 .env 匯入", () => { runOp(() => post("/api/items/import/pick", {})); })
  );
  sec.append(head);
  if (!S.items.length) {
    const c = document.createElement("div");
    c.className = "card";
    const p = document.createElement("p");
    p.textContent = "現在可以跟你的 AI 說：「用我的 OpenAI 金鑰執行這個」。AI 用得到金鑰，但看不到它的值。";
    c.append(p);
    sec.append(c);
    return;
  }
  const groups = new Map();
  S.items.forEach((it) => {
    const parts = it.label.split(":");
    const g = parts.length >= 3 ? parts[0] + ":" + parts[1] : parts[0];
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(it);
  });
  groups.forEach((items, g) => {
    const h = document.createElement("h2");
    h.textContent = g;
    const ul = document.createElement("ul");
    items.forEach((it) => { ul.append(itemRow(it)); });
    sec.append(h, ul);
  });
}

function pairPanel() {
  const c = document.createElement("div");
  c.className = "card";
  const p = document.createElement("p");
  p.textContent = S.pairing.transport === "lan"
    ? "找到新電腦（同一個網路，直接連線）。"
    : "沒找到同一個網路上的新電腦，改走雲端。等一下這台電腦會跳出一個視窗，請輸入新電腦螢幕上的代碼。";
  c.append(p);
  if (S.pairing.id) {
    const cid = document.createElement("p");
    cid.textContent = "配對碼：" + (S.pairing.pair_code || "");
    c.append(cid);
    const hint = document.createElement("p");
    hint.textContent = "新電腦在同一個 Wi-Fi 會自動找到；找不到時請在新電腦輸入這組配對碼";
    c.append(hint);
  }
  if (S.pairing.qr) {
    const q = document.createElement("p");
    q.textContent = "請用手機相機掃描這個 QR 碼，在手機網頁上輸入新電腦螢幕上的 6 位數代碼，再用 Face ID 同意。";
    c.append(q);
    const img = document.createElement("img");
    img.src = "/api/qr.svg?for=pair&id=" + encodeURIComponent(S.pairing.id);
    img.alt = "配對用的 QR 碼";
    c.append(img);
  }
  c.append(mkBtn("取消", async () => {
    try {
      await post("/api/pair/cancel", {});
      await loadState();
    } catch (e) {
      if (e.message !== "auth") setStatus(errText(e.message));
    }
  }));
  return c;
}

async function removeMachine(id) {
  if (busy) return;
  busy = true;
  setActions(true);
  setStatus("請看電腦螢幕上跳出的視窗。");
  try {
    const r = await post(`/api/machines/${encodeURIComponent(id)}/remove`, {});
    approvalPanel(r.approval, r.approval_url);
  } catch (e) {
    if (e.message !== "auth") setStatus(errText(e.message));
  } finally {
    busy = false;
    setActions(false);
    await loadState();
  }
}

function renderMachines() {
  const sec = $("machines");
  sec.replaceChildren();
  const c = document.createElement("div");
  c.className = "card";
  const me = document.createElement("p");
  me.textContent = "這台電腦：" + (S.machine.name || "") + "（" + S.machine.words + " · " + S.machine.fp + "）";
  c.append(me);
  const hd = document.createElement("p");
  hd.textContent = "信任記錄：seq " + S.head.seq + " · " + S.head.hash16;
  c.append(hd);
  c.append(mkBtn("新增電腦", () => { runOp(() => post("/api/pair/start", {})); }));
  sec.append(c);
  if (S.pairing && S.pairing.state === "pending") sec.append(pairPanel());
  const h = document.createElement("h2");
  h.textContent = "已加入的電腦";
  const ul = document.createElement("ul");
  S.machines.forEach((m) => {
    const li = document.createElement("li");
    const t = document.createElement("span");
    t.textContent = m.words + " · " + m.fp;
    li.append(t);
    if (m.me) {
      const b = document.createElement("span");
      b.className = "badge";
      b.textContent = "這台";
      li.append(b);
    }
    if (m.cloud_unconfirmed) {
      const note = document.createElement("span");
      note.textContent = "（未能向雲端確認狀態）";
      li.append(note);
    }
    if (m.status !== "active") {
      const b = document.createElement("span");
      b.className = "badge off";
      b.textContent = "已移除";
      li.append(b);
    } else {
      const active = document.createElement("span");
      active.textContent = m.cloud_retired ? "使用中（雲端顯示配對確認失敗、已自行退出；建議按「移除」正式撤銷）" : "使用中";
      li.append(active);
      if (!m.me) {
        const rm = mkBtn("移除", () => { removeMachine(m.id); });
        rm.classList.add("danger");
        li.append(rm);
      }
    }
    ul.append(li);
  });
  sec.append(h, ul);
}

function renderRecovery() {
  const sec = $("recovery");
  sec.replaceChildren();
  const c = document.createElement("div");
  c.className = "card";
  const st = document.createElement("p");
  st.textContent = S.recovery.kit ? "恢復碼：已設定" : "恢復碼：還沒設定";
  c.append(st);
  const live = (S.recovery.cards || []).filter((x) => !x.revoked);
  if (live.length) {
    c.append(mkBtn("測試恢復卡", () => { runOp(() => post("/api/recovery/card/test", {})); }));
    const rv = mkBtn("停用恢復卡", () => { runOp(() => post("/api/recovery/card/revoke", {})); });
    rv.classList.add("danger");
    c.append(rv);
  }
  c.append(mkBtn("建立恢復卡", () => { runOp(() => post("/api/recovery/card/create", {})); }));
  sec.append(c);
  const ul = document.createElement("ul");
  (S.recovery.cards || []).forEach((card) => {
    const li = document.createElement("li");
    let txt = "恢復卡 · 建立於 " + new Date(card.created).toLocaleString("zh-TW");
    if (card.locked_until > Date.now()) {
      txt += " · 已鎖定到 " + new Date(card.locked_until).toLocaleString("zh-TW");
    }
    if (card.revoked) txt += " · 已停用";
    li.textContent = txt;
    ul.append(li);
  });
  sec.append(ul);
  (S.recovery.pending || []).forEach((p) => {
    const d = document.createElement("div");
    d.className = "banner";
    const t = document.createElement("p");
    t.textContent = "有人正在用恢復碼或恢復卡加入一台電腦，" + new Date(p.effective).toLocaleString("zh-TW") + " 會生效。如果不是你，請按「取消」。";
    const btn = mkBtn("取消", () => {
      runOp(() => post("/api/recovery/cancel", { recover_seq: p.seq }));
    });
    btn.classList.add("danger");
    d.append(t, btn);
    sec.append(d);
  });
}

function renderAbout() {
  const sec = $("about");
  sec.replaceChildren();
  const c = document.createElement("div");
  c.className = "card";
  if (typeof S.version === "string" && S.version) {
    const p = document.createElement("p");
    p.textContent = "lionkey 版本：" + S.version;
    c.append(p);
  }
  if (typeof S.update === "string" && S.update) {
    const p = document.createElement("p");
    p.textContent = "有新版本：請在終端機執行 lionkey update";
    c.append(p);
  }
  c.append(mkBtn("登出", async () => {
    try {
      await post("/api/logout", {});
      setStatus("已登出。你可以關閉這個分頁。");
    } catch (e) {
      if (e.message !== "auth") setStatus(errText(e.message));
    }
  }));
  sec.append(c);
}

async function loadProfiles() {
  try {
    P = await getJSON("/api/ai-profiles");
    profilesErr = null;
  } catch (e) {
    if (e.message === "auth") return;
    P = null;
    profilesErr = e.message;
    setStatus(errText(e.message));
  }
  if (currentTab === "profiles") renderProfiles();
}

function formatProviderSpec(spec) {
  const eq = spec.indexOf("=");
  if (eq === -1) return spec;
  return spec.slice(0, eq) + "：" + spec.slice(eq + 1);
}

function profileCard(p) {
  const wrap = document.createElement("div");
  wrap.className = "profile-item";

  const c = document.createElement("div");
  c.className = "card";

  const title = document.createElement("h2");
  title.className = "profile-name";
  title.textContent = p.name;
  c.append(title);

  const cmdP = document.createElement("p");
  cmdP.className = "profile-meta";
  cmdP.textContent = "指令：" + (p.command || []).join(" ");
  c.append(cmdP);

  const chatP = document.createElement("p");
  chatP.className = "profile-meta";
  chatP.textContent = "對話金鑰：" + (p.chat ? formatProviderSpec(p.chat) : "不使用");
  c.append(chatP);

  const keysEntries = Object.keys(p.keys || {}).sort().map((k) => k + "：" + p.keys[k]);
  const keysP = document.createElement("p");
  keysP.className = "profile-meta";
  keysP.textContent = "服務金鑰：" + (keysEntries.length ? keysEntries.join("、") : "不使用");
  c.append(keysP);

  const actions = document.createElement("div");
  actions.className = "row";
  actions.append(mkBtn("編輯", () => {
    profileForm = { mode: "edit", profile: p };
    renderProfiles();
  }));
  const del = mkBtn("刪除", async () => {
    if (!window.confirm("確定刪除設定組「" + p.name + "」？")) return;
    try {
      await post("/api/ai-profiles/delete", { name: p.name });
      if (profileForm && profileForm.profile && profileForm.profile.name === p.name) {
        profileForm = null;
      }
      setStatus("已刪除。");
      await loadProfiles();
    } catch (e) {
      if (e.message !== "auth") setStatus(errText(e.message));
    }
  });
  del.classList.add("danger");
  actions.append(del);
  c.append(actions);

  const hint = document.createElement("div");
  hint.className = "row profile-hint";
  const launchCmd = "lionkey ai --profile " + p.name;
  const code = document.createElement("code");
  code.textContent = launchCmd;
  const copyBtn = mkBtn("複製", () => {
    if (!navigator.clipboard || !navigator.clipboard.writeText) {
      setStatus("無法複製。");
      return;
    }
    navigator.clipboard.writeText(launchCmd).then(
      () => { setStatus("已複製。"); },
      () => { setStatus("無法複製。"); }
    );
  });
  hint.append(code, copyBtn);

  wrap.append(c, hint);
  return wrap;
}

function renderProfileForm() {
  const isEdit = profileForm.mode === "edit";
  const existing = profileForm.profile || { name: "", command: [], chat: "", keys: {} };
  const tools = (P && P.tools) ? P.tools : [];
  const chatProviders = (P && P.providers && P.providers.chat) ? P.providers.chat : ["anthropic", "openai"];
  const allProviders = (P && P.providers && P.providers.all) ? P.providers.all : [];
  const chatSet = new Set(chatProviders);
  const serviceProviders = allProviders.filter((id) => !chatSet.has(id));
  const itemLabels = (S && S.items ? S.items : []).map((it) => it.label);

  const c = document.createElement("div");
  c.className = "card";

  const heading = document.createElement("h2");
  heading.className = "profile-name";
  heading.textContent = isEdit ? "編輯設定組" : "新增設定組";
  c.append(heading);

  const nameField = document.createElement("div");
  nameField.className = "field";
  const nameLab = document.createElement("label");
  nameLab.textContent = "名稱";
  const nameInp = document.createElement("input");
  nameInp.type = "text";
  nameInp.className = "label-input";
  nameInp.value = existing.name || "";
  if (isEdit) nameInp.disabled = true;
  nameField.append(nameLab, nameInp);
  c.append(nameField);

  const toolField = document.createElement("div");
  toolField.className = "field";
  const toolLab = document.createElement("label");
  toolLab.textContent = "AI 工具";
  const toolRow = document.createElement("div");
  toolRow.className = "row";
  const toolSel = document.createElement("select");
  tools.forEach((t) => {
    const opt = document.createElement("option");
    opt.value = t;
    opt.textContent = t;
    toolSel.append(opt);
  });
  const otherOpt = document.createElement("option");
  otherOpt.value = "__other__";
  otherOpt.textContent = "其他…";
  toolSel.append(otherOpt);

  const customCmdInp = document.createElement("input");
  customCmdInp.type = "text";
  customCmdInp.className = "label-input";

  const existingCmd = existing.command || [];
  if (isEdit) {
    if (existingCmd.length === 1 && tools.indexOf(existingCmd[0]) !== -1) {
      toolSel.value = existingCmd[0];
    } else {
      toolSel.value = "__other__";
      customCmdInp.value = existingCmd.join(" ");
    }
  } else if (tools.length === 0) {
    toolSel.value = "__other__";
  }

  const syncToolInput = () => {
    customCmdInp.classList.toggle("hidden", toolSel.value !== "__other__");
  };
  toolSel.addEventListener("change", syncToolInput);
  syncToolInput();
  toolRow.append(toolSel, customCmdInp);
  toolField.append(toolLab, toolRow);
  c.append(toolField);

  const chatField = document.createElement("div");
  chatField.className = "field";
  const chatLab = document.createElement("label");
  chatLab.textContent = "對話金鑰";
  const chatSel = document.createElement("select");
  const chatNone = document.createElement("option");
  chatNone.value = "";
  chatNone.textContent = "不使用";
  chatSel.append(chatNone);

  const seenChatOpts = new Set([""]);
  chatProviders.forEach((prov) => {
    itemLabels.forEach((label) => {
      const val = prov + "=" + label;
      if (seenChatOpts.has(val)) return;
      seenChatOpts.add(val);
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = prov + "：" + label;
      chatSel.append(opt);
    });
  });
  if (existing.chat && !seenChatOpts.has(existing.chat)) {
    const opt = document.createElement("option");
    opt.value = existing.chat;
    opt.textContent = formatProviderSpec(existing.chat);
    chatSel.append(opt);
  }
  chatSel.value = existing.chat || "";
  chatField.append(chatLab, chatSel);
  c.append(chatField);

  const svcField = document.createElement("div");
  svcField.className = "field";
  const svcLab = document.createElement("label");
  svcLab.textContent = "服務金鑰";
  svcField.append(svcLab);

  const svcList = document.createElement("div");
  svcList.className = "profile-services";
  const svcControls = [];
  const existingKeys = existing.keys || {};
  serviceProviders.forEach((prov) => {
    const row = document.createElement("div");
    row.className = "row";

    const cbLab = document.createElement("label");
    cbLab.className = "switch";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    const span = document.createElement("span");
    span.textContent = prov;
    cbLab.append(cb, span);

    const sel = document.createElement("select");
    const noneOpt = document.createElement("option");
    noneOpt.value = "";
    noneOpt.textContent = "不使用";
    sel.append(noneOpt);
    const seenLabels = new Set([""]);
    itemLabels.forEach((label) => {
      if (seenLabels.has(label)) return;
      seenLabels.add(label);
      const opt = document.createElement("option");
      opt.value = label;
      opt.textContent = label;
      sel.append(opt);
    });
    if (existingKeys[prov] && !seenLabels.has(existingKeys[prov])) {
      const opt = document.createElement("option");
      opt.value = existingKeys[prov];
      opt.textContent = existingKeys[prov];
      sel.append(opt);
    }

    const hasVal = !!existingKeys[prov];
    cb.checked = hasVal;
    sel.value = hasVal ? existingKeys[prov] : "";
    sel.disabled = !hasVal;
    cb.addEventListener("change", () => {
      sel.disabled = !cb.checked;
      if (!cb.checked) sel.value = "";
    });

    svcControls.push({ prov, cb, sel });
    row.append(cbLab, sel);
    svcList.append(row);
  });
  svcField.append(svcList);
  c.append(svcField);

  const btnRow = document.createElement("div");
  btnRow.className = "row";
  const saveBtn = mkBtn("儲存", async () => {
    const name = nameInp.value.trim();
    const command = toolSel.value === "__other__"
      ? customCmdInp.value.trim().split(/\s+/).filter(Boolean)
      : [toolSel.value];
    const chat = chatSel.value;
    const keys = {};
    svcControls.forEach((ctrl) => {
      if (ctrl.cb.checked && ctrl.sel.value) {
        keys[ctrl.prov] = ctrl.sel.value;
      }
    });
    saveBtn.disabled = true;
    try {
      await post("/api/ai-profiles/save", {
        name,
        command,
        chat,
        keys,
        replace: isEdit
      });
      profileForm = null;
      setStatus("已儲存。");
      await loadProfiles();
    } catch (e) {
      if (e.message !== "auth") setStatus(errText(e.message));
    } finally {
      saveBtn.disabled = false;
    }
  });
  const cancelBtn = mkBtn("取消", () => {
    profileForm = null;
    renderProfiles();
  });
  btnRow.append(saveBtn, cancelBtn);
  c.append(btnRow);
  return c;
}

function renderProfiles() {
  const sec = $("profiles");
  sec.replaceChildren();
  if (profilesErr) {
    const d = document.createElement("div");
    d.className = "banner";
    const t = document.createElement("p");
    t.textContent = errText(profilesErr);
    d.append(t);
    sec.append(d);
    return;
  }
  if (!P) return;

  const head = document.createElement("div");
  head.className = "row";
  head.append(mkBtn("新增設定組", () => {
    profileForm = { mode: "add", profile: null };
    renderProfiles();
  }));
  sec.append(head);

  if (profileForm) {
    sec.append(renderProfileForm());
  }

  (P.profiles || []).forEach((p) => {
    sec.append(profileCard(p));
  });
}

function render() {
  if (!S) return;
  document.querySelectorAll("#tabs button").forEach((b) => {
    const on = b.dataset.tab === currentTab;
    b.classList.toggle("active", on);
    if (on) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
  ["keys", "profiles", "machines", "recovery", "about"].forEach((t) => {
    $(t).classList.toggle("hidden", t !== currentTab);
  });
  if (currentTab === "keys") renderKeys();
  else if (currentTab === "profiles") renderProfiles();
  else if (currentTab === "machines") renderMachines();
  else if (currentTab === "recovery") renderRecovery();
  else renderAbout();
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("#tabs button").forEach((b) => {
    b.addEventListener("click", () => {
      currentTab = b.dataset.tab;
      render();
      if (currentTab === "profiles") loadProfiles();
    });
  });
  loadState();
});
