/* GSaralCloud RAG Admin Console — dependency-free SPA.
 * Security notes:
 *  - All dynamic text is rendered with textContent (never innerHTML) → no XSS sinks.
 *  - Access token lives in memory only; the refresh token is an HttpOnly SameSite=strict cookie.
 *  - Every screen is backed by server-side authorisation; hiding a menu item is cosmetic only.
 */
"use strict";

const state = { token: null, me: null };

// ── DOM helpers ──────────────────────────────────────────────────────────────
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of [].concat(children)) {
    if (c === null || c === undefined || c === false) continue;
    node.appendChild(typeof c === "string" || typeof c === "number" ? document.createTextNode(String(c)) : c);
  }
  return node;
}
const $ = (id) => document.getElementById(id);
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }
function toast(msg, isError = false) {
  const t = $("toast"); t.textContent = msg; t.className = "toast" + (isError ? " error" : "");
  clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.add("hidden"), 5000);
}
const tier = (code) => el("span", { class: "tier " + (code || ""), text: code || "—" });
const status = (s) => el("span", { class: "status " + (s || ""), text: s || "" });
const money = (v) => "$" + Number(v || 0).toFixed(4);
// Server timestamps are UTC; show them in the viewer's local time zone (e.g. IST).
function fmtTime(ts) {
  if (!ts) return "";
  const iso = /[zZ]|[+-]\d\d:\d\d$/.test(ts) ? ts : ts + "Z";
  const d = new Date(iso);
  return isNaN(d) ? ts : d.toLocaleString();
}
function table(headers, rows) {
  return el("table", {}, [
    el("thead", {}, el("tr", {}, headers.map((h) => el("th", { text: h })))),
    el("tbody", {}, rows.length ? rows.map((r) => el("tr", {}, r.map((c) => el("td", {}, [c === undefined || c === null ? "" : c])))) :
      [el("tr", {}, el("td", { colspan: headers.length, class: "hint", text: "No records" }))]),
  ]);
}
function field(label, input, hint) {
  return el("div", {}, [el("label", {}, [label, hint ? el("span", { class: "hint", text: " — " + hint }) : null]), input]);
}

// ── API client ───────────────────────────────────────────────────────────────
async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (state.token) headers["Authorization"] = "Bearer " + state.token;
  if (opts.json !== undefined) { headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.json); }
  // Never wait silently: abort after 90 s (uploads 5 min) and show a clear error instead of "Thinking…".
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs || (opts.body instanceof FormData ? 300000 : 90000));
  let res;
  try {
    res = await fetch(path, { method: opts.method || "GET", headers, body: opts.body, credentials: "same-origin", signal: ctrl.signal });
  } catch (e) {
    const err = new Error(e.name === "AbortError"
      ? "The server did not answer in time. Check `docker compose logs api` (LLM / embeddings / OpenSearch may be slow or unreachable)."
      : "Cannot reach the API server. Is the rag-api container running?");
    err.status = 0; throw err;
  } finally { clearTimeout(timer); }
  if (res.status === 401 && !opts._retried && path !== "/api/v1/auth/refresh") {
    if (await refresh()) return api(path, Object.assign({}, opts, { _retried: true }));
  }
  const text = await res.text();
  let data = null; try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
  if (!res.ok) {
    const detail = data && data.detail ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : res.statusText;
    const err = new Error(detail); err.status = res.status; throw err;
  }
  return { data, headers: res.headers };
}
async function refresh() {
  try {
    const res = await fetch("/api/v1/auth/refresh", { method: "POST", credentials: "same-origin",
      headers: { "X-Requested-With": "gsaral-ui" } });
    if (!res.ok) return false;
    const data = await res.json();
    state.token = data.access_token; state.me = data.user; return true;
  } catch (_) { return false; }
}
const has = (perm) => state.me && (state.me.global_permissions.includes(perm) ||
  Object.values(state.me.scoped_permissions).some((p) => p.includes(perm)));
const subsWith = (perm) => !state.me ? [] : state.me.global_permissions.includes(perm) ? null :
  Object.entries(state.me.scoped_permissions).filter(([, p]) => p.includes(perm)).map(([c]) => c);

// ── Shell ────────────────────────────────────────────────────────────────────
const ROUTES = [
  { path: "/", label: "Overview", show: () => true, render: viewOverview },
  { path: "/ask", label: "Ask (test as me)", show: () => has("query:ask"), render: viewAsk },
  { section: "Data" },
  { path: "/upload", label: "Upload data", show: () => has("ingest:upload"), render: viewUpload },
  { path: "/jobs", label: "Ingestion jobs", show: () => has("ingest:read"), render: viewJobs },
  { section: "Access" },
  { path: "/users", label: "Users", show: () => has("sub:read_users"), render: viewUsers },
  { path: "/groups", label: "Groups & roles", show: () => has("sub:manage_groups"), render: viewGroups },
  { path: "/subscriptions", label: "Subscriptions", show: () => has("platform:manage_subscriptions"), render: viewSubscriptions },
  { section: "Operations" },
  { path: "/finops", label: "FinOps", show: () => has("sub:view_finops"), render: viewFinOps },
  { path: "/audit", label: "Audit log", show: () => has("sub:view_audit"), render: viewAudit },
  { path: "/me", label: "My account & API keys", show: () => true, render: viewMe },
];

function renderShell() {
  const who = clear($("whoami"));
  const nav = clear($("nav"));
  if (!state.me) { nav.classList.add("hidden"); return; }
  nav.classList.remove("hidden");
  who.append(
    el("span", { text: state.me.display_name + " (" + state.me.user_code + ")" }),
    ...(state.me.home_subscriptions.length ? state.me.home_subscriptions.map(tier) : [el("span", { class: "tier", text: state.me.is_main_admin ? "MainAdmin" : "no tier" })]),
    el("button", { text: "Sign out", onclick: logout }),
  );
  const current = location.hash.replace(/^#/, "") || "/";
  let pendingSection = null;
  for (const r of ROUTES) {
    if (r.section) { pendingSection = r.section; continue; }
    if (!r.show()) continue;
    if (pendingSection) { nav.append(el("div", { class: "section", text: pendingSection })); pendingSection = null; }
    nav.append(el("a", { href: "#" + r.path, class: current === r.path ? "active" : "", text: r.label }));
  }
}

async function router() {
  const view = clear($("view"));
  if (!state.me) { renderShell(); return viewLogin(view); }
  if (state.me.must_change_password) { renderShell(); return viewChangePassword(view, true); }
  renderShell();
  const path = (location.hash.replace(/^#/, "") || "/").split("?")[0];
  const route = ROUTES.find((r) => r.path === path && r.show()) || ROUTES[0];
  try { await route.render(view); } catch (e) { view.append(el("div", { class: "card", text: "Error: " + e.message })); }
}

async function logout() {
  await fetch("/api/v1/auth/logout", { method: "POST", credentials: "same-origin" });
  state.token = null; state.me = null; location.hash = "#/"; router();
}

// ── Login / password ─────────────────────────────────────────────────────────
async function viewLogin(view) {
  const providers = (await api("/api/v1/auth/providers")).data;
  const login = el("input", { autocomplete: "username", placeholder: "e.g. M001 or G001" });
  const pw = el("input", { type: "password", autocomplete: "current-password" });
  const err = new URLSearchParams(location.hash.split("?")[1] || "").get("error");
  async function submit(ev) {
    ev.preventDefault();
    try {
      const { data } = await api("/api/v1/auth/login", { method: "POST", json: { login: login.value, password: pw.value, mode: "cookie" } });
      state.token = data.access_token; state.me = data.user; location.hash = "#/"; router();
    } catch (e) { toast(e.message, true); }
  }
  view.append(el("div", { class: "card login" }, [
    el("h1", { text: "Sign in" }),
    el("p", { class: "sub", text: "GSaralCloud reusable RAG framework" }),
    err ? el("p", { class: "status failed", text: "Single sign-on did not complete (" + err + ")." }) : null,
    providers.sso.enabled ? el("div", {}, [
      el("button", { class: "primary", text: "Sign in with " + providers.sso.provider, onclick: () => { location.href = providers.sso.login_url; } }),
      providers.local_login ? el("p", { class: "hint", text: "or use a local account" }) : null,
    ]) : null,
    providers.local_login ? el("form", { onsubmit: submit }, [
      field("User code or email", login), field("Password", pw),
      el("div", { class: "actions" }, el("button", { class: "primary", type: "submit", text: "Sign in" })),
    ]) : null,
  ]));
}

function viewChangePassword(view, forced) {
  const cur = el("input", { type: "password", autocomplete: "current-password" });
  const nw = el("input", { type: "password", autocomplete: "new-password" });
  const nw2 = el("input", { type: "password", autocomplete: "new-password" });
  async function submit(ev) {
    ev.preventDefault();
    if (nw.value !== nw2.value) return toast("Passwords do not match", true);
    try {
      const { data } = await api("/api/v1/auth/change-password", { method: "POST", json: { current_password: cur.value, new_password: nw.value } });
      state.token = data.access_token; await refreshMe(); toast("Password changed"); router();
    } catch (e) { toast(e.message, true); }
  }
  view.append(el("div", { class: "card login" }, [
    el("h1", { text: "Change password" }),
    forced ? el("p", { class: "sub", text: "This is a seeded/temporary password. Choose your own to continue." }) : null,
    el("form", { onsubmit: submit }, [
      field("Current password", cur), field("New password", nw, "12+ chars, upper, lower, digit, symbol"), field("Repeat new password", nw2),
      el("div", { class: "actions" }, el("button", { class: "primary", type: "submit", text: "Update password" })),
    ]),
  ]));
}
async function refreshMe() { state.me = (await api("/api/v1/auth/me")).data; }

// ── Overview ─────────────────────────────────────────────────────────────────
async function viewOverview(view) {
  view.append(el("h1", { text: "Overview" }),
    el("p", { class: "sub", text: "Your access, your subscriptions and platform health at a glance." }));
  const me = state.me;
  view.append(el("div", { class: "card" }, [
    el("h2", { text: "Your access" }),
    table(["Item", "Value"], [
      ["User", me.display_name + " (" + me.user_code + ")"],
      ["Groups", el("span", {}, me.groups.map((g) => el("span", { class: "pill", text: g })))],
      ["Home subscriptions", el("span", {}, me.home_subscriptions.map(tier))],
      ["Data visible to you", el("span", {}, me.visible_subscriptions.map(tier))],
      ["Clearance", me.clearance],
      ["Sign-in method", me.auth_method],
    ]),
  ]));
  try {
    const budget = (await api("/api/v1/finops/me")).data;
    view.append(el("div", { class: "card" }, [el("h2", { text: "Your budget this month" }), budgetBars(budget)]));
  } catch (_) { /* no budget data */ }
  const isAdmin = has("sub:read_users") || has("sub:view_finops") || has("ingest:read");
  if (isAdmin) try {
    const ov = (await api("/api/v1/admin/overview")).data;
    view.append(el("h2", { text: "Subscriptions" }), el("div", { class: "grid" }, ov.subscriptions.map((s) =>
      el("div", { class: "card kpi" }, [
        el("div", {}, [tier(s.code), " ", s.name, s.is_active ? "" : " (inactive)"]),
        el("div", { class: "value", text: String(s.users) + " users" }),
        el("div", { class: "label", text: s.indexed_chunks + " indexed chunks · default model " + s.default_model }),
        el("div", { class: "label", text: "Monthly budget $" + s.monthly_budget_usd }),
      ]))));
  } catch (_) { /* no admin scope */ }
}
function budgetBars(b) {
  function bar(label, spent, limit) {
    const pct = limit > 0 ? Math.min(100, (100 * spent) / limit) : 0;
    const fill = el("span"); fill.style.width = pct + "%";
    return el("div", {}, [el("div", { class: "label", text: label + ": " + money(spent) + (limit > 0 ? " of $" + limit : " (unlimited)") }), el("div", { class: "bar" }, fill)]);
  }
  return el("div", {}, [
    bar("Subscription " + (b.subscription || ""), b.subscription_spent_usd, b.subscription_budget_usd),
    el("br"), bar("You", b.user_spent_usd, b.user_budget_usd),
    b.warning ? el("p", { class: "status processing", text: "⚠ " + b.warning }) : null,
    b.exhausted ? el("p", { class: "status failed", text: b.exhausted }) : null,
  ]);
}

// ── Ask ─────────────────────────────────────────────────────────────────────
async function viewAsk(view) {
  const q = el("textarea", { placeholder: "Ask a question about your organisation's documents…" });
  const mode = el("select", {}, [el("option", { value: "ask", text: "Standard RAG" }),
    has("query:agentic") ? el("option", { value: "ask-agentic", text: "Agentic RAG" }) : null]);
  const out = el("div");
  async function run() {
    if (!q.value.trim()) return toast("Type a question first", true);
    const started = Date.now();
    const thinking = el("p", { class: "loading", text: "Thinking…" });
    const tick = setInterval(() => { thinking.textContent = "Thinking… " + Math.round((Date.now() - started) / 1000) + " s"; }, 1000);
    clear(out).append(thinking);
    try { await runInner(); } finally { clearInterval(tick); }
  }
  async function runInner() {
    try {
      const { data, headers } = await api("/api/v1/" + mode.value, { method: "POST", json: { query: q.value, top_k: 5, use_hybrid: true } });
      clear(out).append(el("div", { class: "card" }, [
        el("div", { class: "answer", text: data.answer }),
        el("h2", { text: "Sources" }),
        el("ul", {}, (data.sources || []).map((s) => el("li", { text: typeof s === "string" ? s : (s.url || s.title || JSON.stringify(s)) }))),
        el("p", { class: "hint", text: "Cost of this request: $" + (headers.get("X-Request-Cost-USD") || "0") +
          (headers.get("X-Budget-Warning") ? " · ⚠ " + headers.get("X-Budget-Warning") : "") }),
      ]));
    } catch (e) { clear(out).append(el("p", { class: "status failed", text: e.message })); }
  }
  view.append(el("h1", { text: "Ask (as " + state.me.user_code + ")" }),
    el("p", { class: "sub", text: "Answers only use data from: " + state.me.visible_subscriptions.join(", ") + ". Use this to verify subscription isolation." }),
    el("div", { class: "card" }, [field("Question", q), field("Mode", mode), el("div", { class: "actions" }, el("button", { class: "primary", text: "Ask", onclick: run }))]), out);
}

// ── Upload (asks Golden / Silver / Bronze first) ────────────────────────────
async function viewUpload(view) {
  const targets = (await api("/api/v1/ingest/subscriptions")).data;
  let chosen = null;
  const choice = el("div", { class: "tier-choice" });
  targets.subscriptions.forEach((s) => {
    const radio = el("input", { type: "radio", name: "sub", value: s.code });
    const lab = el("label", {}, [radio, tier(s.code), " ", s.name, el("div", { class: "hint", text: "holds data up to: " + s.max_classification })]);
    radio.addEventListener("change", () => {
      chosen = s.code; choice.querySelectorAll("label").forEach((l) => l.classList.remove("selected")); lab.classList.add("selected");
      Array.from(cls.options).forEach((o) => { o.disabled = targets.classifications.indexOf(o.value) > targets.classifications.indexOf(s.max_classification); });
      if (cls.selectedOptions[0] && cls.selectedOptions[0].disabled) cls.value = "internal";
    });
    choice.append(lab);
  });
  const files = el("input", { type: "file", multiple: true, accept: ".pdf,.txt,.md,.csv,.json,.html,.htm,.docx" });
  const cls = el("select", {}, targets.classifications.map((c) => el("option", { value: c, text: c, selected: c === "internal" })));
  const acl = el("input", { placeholder: "empty = everyone in the subscription; or group:GoldenUser, user:G002" });
  const dept = el("input", { placeholder: "optional, e.g. Wealth" });
  const tags = el("input", { placeholder: "comma separated" });
  const title = el("input", { placeholder: "optional (single file)" });
  const result = el("div");
  async function submit() {
    if (!chosen) return toast(targets.question, true);
    if (!files.files.length) return toast("Choose at least one file", true);
    const fd = new FormData();
    for (const f of files.files) fd.append("files", f);
    fd.append("subscription", chosen); fd.append("classification", cls.value); fd.append("acl", acl.value);
    if (dept.value) fd.append("department", dept.value);
    fd.append("tags", tags.value); if (title.value) fd.append("title", title.value);
    try {
      const { data } = await api("/api/v1/ingest/upload", { method: "POST", body: fd });
      clear(result).append(el("div", { class: "card" }, [el("h2", { text: "Queued for " + data.subscription }),
        table(["File", "Status", "Doc ID", "Note"], data.results.map((r) => [r.file, status(r.status), r.doc_id || "", r.duplicate ? "duplicate (already ingested)" : (r.error || "")]))]));
      toast("Upload accepted. Track progress under Ingestion jobs.");
    } catch (e) { toast(e.message, true); }
  }
  async function sync() {
    if (!chosen) return toast(targets.question, true);
    try {
      const { data } = await api("/api/v1/ingest/sync", { method: "POST", json: { subscription: chosen, source: "drop_folder" } });
      toast("Drop folder " + chosen + ": queued " + data.queued.length + ", duplicates " + data.skipped_duplicates.length + ", rejected " + data.rejected.length);
    } catch (e) { toast(e.message, true); }
  }
  view.append(el("h1", { text: "Upload client data" }),
    el("p", { class: "sub", text: "Every document belongs to exactly one subscription. Chunking, embedding and hybrid indexing run automatically." }),
    el("div", { class: "card" }, [
      el("div", { class: "question", text: "1. " + targets.question }), choice,
      el("h2", { text: "2. Files" }), files,
      el("div", { class: "row" }, [field("Classification", cls), field("Department (ABAC)", dept)]),
      field("Access list", acl, "who inside the subscription may see it"),
      el("div", { class: "row" }, [field("Tags", tags), field("Title", title)]),
      el("div", { class: "actions" }, [el("button", { class: "primary", text: "Upload & ingest", onclick: submit }),
        el("button", { text: "Sync pre-defined drop folder", onclick: sync })]),
      el("p", { class: "hint", text: "Drop folder layout: data/client_drop/<GOLD|SILVER|BRONZE>/file.pdf (+ optional file.pdf.meta.json)" }),
    ]), result);
}

async function viewJobs(view) {
  const rows = (await api("/api/v1/ingest/jobs")).data;
  const canDelete = has("ingest:delete");
  view.append(el("h1", { text: "Ingestion jobs" }), el("div", { class: "card" }, table(
    ["When", "Tier", "File", "Status", "Chunks", "Class.", "ACL", "Cost", "By", ""],
    rows.map((j) => [fmtTime(j.created_at), tier(j.subscription), j.file, status(j.status),
      j.chunks, j.classification, (j.acl || []).join(", "), money(j.cost_usd), j.uploaded_by,
      canDelete && j.status === "indexed" ? el("button", { class: "danger", text: "Delete", onclick: async () => {
        if (!confirm("Delete all chunks of " + j.file + " from " + j.subscription + "?")) return;
        try { await api("/api/v1/ingest/documents/" + encodeURIComponent(j.doc_id) + "?subscription=" + j.subscription, { method: "DELETE" }); toast("Deleted"); router(); }
        catch (e) { toast(e.message, true); } } }) : (j.error ? el("span", { class: "hint", text: j.error }) : "")]))));
}

// ── Users ───────────────────────────────────────────────────────────────────
async function viewUsers(view) {
  const [users, groups] = await Promise.all([api("/api/v1/admin/users"), api("/api/v1/admin/groups").catch(() => ({ data: [] }))]);
  const editable = groups.data.filter((g) => g.editable);
  view.append(el("h1", { text: "Users" }),
    el("p", { class: "sub", text: "Dummy users (G001…) become real users by setting a corporate email and switching to SSO." }));
  if (has("sub:manage_users")) view.append(userForm(editable));
  view.append(el("div", { class: "card" }, table(["Code", "Name", "Email", "Tiers", "Groups", "Auth", "Active", ""],
    users.data.map((u) => [u.user_code + (u.is_dummy ? " (dummy)" : ""), u.display_name, u.email || "", el("span", {}, u.subscriptions.map(tier)),
      el("span", {}, u.groups.map((g) => el("span", { class: "pill", text: g }))), u.auth_provider, u.is_active ? "yes" : "no",
      u.user_code === state.me.user_code ? "" : el("div", { class: "actions" }, [
        el("button", { text: u.is_active ? "Disable" : "Enable", onclick: () => patchUser(u.user_code, { is_active: !u.is_active }) }),
        u.auth_provider === "local" ? el("button", { text: "Convert to SSO", onclick: () => convertSSO(u) }) : null,
        u.auth_provider === "local" ? el("button", { text: "Reset password", onclick: () => resetPw(u.user_code) }) : null,
      ])]))));
}
function userForm(groups) {
  const code = el("input", { placeholder: "e.g. G004" }), name = el("input"), email = el("input", { placeholder: "optional" });
  const grp = el("select", {}, groups.map((g) => el("option", { value: g.name, text: g.name + (g.subscription ? " (" + g.subscription + ")" : "") })));
  const dept = el("input", { placeholder: "e.g. Wealth" });
  const clr = el("select", {}, ["public", "internal", "confidential", "restricted"].map((c) => el("option", { value: c, text: c, selected: c === "internal" })));
  const auth = el("select", {}, [el("option", { value: "local", text: "Local (temporary password)" }), el("option", { value: "oidc", text: "SSO (needs email)" })]);
  const out = el("div");
  async function suggest() {
    const g = groups.find((x) => x.name === grp.value); if (!g || !g.subscription) return;
    try { code.value = (await api("/api/v1/admin/users/next-code?prefix=" + g.subscription[0])).data.user_code; } catch (_) {}
  }
  grp.addEventListener("change", suggest); setTimeout(suggest, 0);
  async function create() {
    try {
      const { data } = await api("/api/v1/admin/users", { method: "POST", json: { user_code: code.value, display_name: name.value, email: email.value || null,
        groups: [grp.value], auth_provider: auth.value, attributes: { department: dept.value || undefined, clearance: clr.value } } });
      clear(out).append(data.temporary_password ? el("div", { class: "secret", text: "Temporary password for " + data.user_code + ": " + data.temporary_password + "  (shown once)" }) : el("p", { text: "Created " + data.user_code }));
      toast("User created");
    } catch (e) { toast(e.message, true); }
  }
  return el("div", { class: "card" }, [el("h2", { text: "Add user" }),
    el("div", { class: "row" }, [field("Group", grp), field("User code", code), field("Display name", name)]),
    el("div", { class: "row" }, [field("Email", email), field("Department", dept), field("Clearance", clr), field("Sign-in", auth)]),
    el("div", { class: "actions" }, el("button", { class: "primary", text: "Create user", onclick: create })), out]);
}
async function patchUser(code, body) { try { await api("/api/v1/admin/users/" + code, { method: "PATCH", json: body }); toast("Saved"); router(); } catch (e) { toast(e.message, true); } }
async function convertSSO(u) {
  const email = prompt("Corporate email of the real person for " + u.user_code + ":", u.email || "");
  if (!email) return; await patchUser(u.user_code, { email, auth_provider: "oidc" });
}
async function resetPw(code) {
  if (!confirm("Reset password for " + code + "? Their sessions will be revoked.")) return;
  try { const { data } = await api("/api/v1/admin/users/" + code + "/reset-password", { method: "POST" }); alert("Temporary password for " + code + ":\n" + data.temporary_password + "\n\nShare it securely. It is shown only once."); }
  catch (e) { toast(e.message, true); }
}

// ── Groups ──────────────────────────────────────────────────────────────────
async function viewGroups(view) {
  const [groups, roles] = await Promise.all([api("/api/v1/admin/groups"), api("/api/v1/admin/roles")]);
  view.append(el("h1", { text: "Groups & roles" }),
    el("p", { class: "sub", text: "GoldenAdmin / SilverAdmin / BronzeAdmin sit under MainAdmin and are managed only by MainAdmin." }));
  view.append(el("div", { class: "card" }, table(["Group", "Tier", "Parent", "Roles", "Members", "IdP group", ""],
    groups.data.map((g) => [g.name + (g.is_admin_group ? " (admin)" : ""), g.subscription ? tier(g.subscription) : "platform", g.parent || "",
      el("span", {}, g.roles.map((r) => el("span", { class: "pill", text: r }))), el("span", {}, g.members.map((m) => el("span", { class: "pill", text: m }))),
      g.external_group_name || "",
      g.editable ? el("div", { class: "actions" }, [
        el("button", { text: "Add member", onclick: async () => { const c = prompt("User code to add to " + g.name); if (c) await patchGroup(g.name, { add_members: [c.toUpperCase()] }); } }),
        el("button", { text: "Remove member", onclick: async () => { const c = prompt("User code to remove from " + g.name); if (c) await patchGroup(g.name, { remove_members: [c.toUpperCase()] }); } }),
      ]) : ""]))));
  view.append(el("h2", { text: "Roles" }), el("div", { class: "card" }, table(["Role", "Permissions"],
    roles.data.roles.map((r) => [r.name, el("span", {}, r.permissions.map((p) => el("span", { class: "pill", text: p })))]))));
}
async function patchGroup(name, body) { try { await api("/api/v1/admin/groups/" + encodeURIComponent(name), { method: "PATCH", json: body }); toast("Saved"); router(); } catch (e) { toast(e.message, true); } }

// ── Subscriptions (MainAdmin) ───────────────────────────────────────────────
async function viewSubscriptions(view) {
  const subs = (await api("/api/v1/admin/subscriptions")).data;
  view.append(el("h1", { text: "Subscriptions" }),
    el("p", { class: "sub", text: "Only MainAdmin can add a subscription type. Creating one also creates <Name>Admin and <Name>User groups and default roles." }));
  view.append(el("div", { class: "card" }, table(["Tier", "Rank", "Inherits lower", "Budget/mo", "Per user", "Default model", "Allowed models", "Max class.", "Rate/min", "Features", "Active", ""],
    subs.map((s) => [tier(s.code), s.rank, s.inherits_lower_tiers ? "yes" : "no", "$" + s.monthly_budget_usd, "$" + s.per_user_monthly_budget_usd,
      s.default_model, (s.allowed_models || []).join(", ") || "any", s.max_classification, s.rate_limit_per_minute,
      Object.entries(s.features || {}).filter(([, v]) => v).map(([k]) => k).join(", "), s.is_active ? "yes" : "no",
      el("button", { text: "Edit budget", onclick: async () => {
        const v = prompt("Monthly budget (USD) for " + s.code, s.monthly_budget_usd); if (v === null) return;
        try { await api("/api/v1/admin/subscriptions/" + s.code, { method: "PATCH", json: { monthly_budget_usd: Number(v) } }); toast("Saved"); router(); } catch (e) { toast(e.message, true); } } })]))));
  const code = el("input", { placeholder: "PLATINUM" }), name = el("input", { placeholder: "Platinum" }), rank = el("input", { type: "number", value: "40" });
  const budget = el("input", { type: "number", value: "1000" }), model = el("input", { value: "gpt-4o" }), maxc = el("select", {}, [0, 1, 2, 3].map((n) => el("option", { value: n, text: String(n), selected: n === 3 })));
  async function create() {
    try {
      const { data } = await api("/api/v1/admin/subscriptions", { method: "POST", json: { code: code.value, name: name.value, rank: Number(rank.value),
        monthly_budget_usd: Number(budget.value), default_model: model.value, max_classification: Number(maxc.value), features: { agentic: true } } });
      toast("Created " + data.subscription.code + " with groups " + data.groups.join(", ")); router();
    } catch (e) { toast(e.message, true); }
  }
  view.append(el("div", { class: "card" }, [el("h2", { text: "Add subscription type" }),
    el("div", { class: "row" }, [field("Code", code), field("Name", name), field("Rank", rank, "higher = premium")]),
    el("div", { class: "row" }, [field("Monthly budget USD", budget), field("Default model", model), field("Max classification", maxc, "0 public … 3 restricted")]),
    el("div", { class: "actions" }, el("button", { class: "primary", text: "Create subscription", onclick: create }))]));
}

// ── FinOps ──────────────────────────────────────────────────────────────────
async function viewFinOps(view) {
  const days = 30;
  const [usage, recs] = await Promise.all([api("/api/v1/finops/usage?days=" + days), api("/api/v1/finops/recommendations?days=" + days)]);
  const u = usage.data, inr = recs.data.usd_to_inr;
  view.append(el("h1", { text: "FinOps" }), el("p", { class: "sub", text: "Last " + days + " days. Every request is metered (LLM + embeddings + overhead)." }),
    el("div", { class: "grid" }, [
      el("div", { class: "card kpi" }, [el("div", { class: "label", text: "Total spend" }), el("div", { class: "value", text: money(u.total_cost_usd) }), el("div", { class: "label", text: "≈ ₹" + (u.total_cost_usd * inr).toFixed(2) })]),
      el("div", { class: "card kpi" }, [el("div", { class: "label", text: "Requests" }), el("div", { class: "value", text: String(u.total_requests) })]),
      el("div", { class: "card kpi" }, [el("div", { class: "label", text: "Cost / request" }), el("div", { class: "value", text: money(u.total_requests ? u.total_cost_usd / u.total_requests : 0) })]),
    ]),
    el("h2", { text: "How to reduce cost" }),
    ...recs.data.recommendations.map((r) => el("div", { class: "card rec " + r.severity }, [el("strong", { text: r.title }), el("p", { text: r.detail }),
      r.estimated_monthly_saving_usd ? el("p", { class: "hint", text: "Estimated saving ≈ $" + r.estimated_monthly_saving_usd + "/month" }) : null])),
    el("h2", { text: "By subscription" }), el("div", { class: "card" }, usageTable(u.by_subscription, true)),
    el("h2", { text: "By user (who is doing what)" }), el("div", { class: "card" }, usageTable(u.by_user)),
    el("h2", { text: "By model" }), el("div", { class: "card" }, usageTable(u.by_model)),
    el("h2", { text: "By endpoint" }), el("div", { class: "card" }, usageTable(u.by_endpoint)));
}
function usageTable(rows, isTier) {
  return table(["Key", "Requests", "Cost", "Prompt tok", "Completion tok", "Cache hit", "Avg ms"],
    rows.map((r) => [isTier ? tier(r.key) : (r.key || "—"), r.requests, money(r.cost_usd), r.prompt_tokens, r.completion_tokens, Math.round(r.cache_hit_rate * 100) + "%", r.avg_latency_ms]));
}

// ── Audit ───────────────────────────────────────────────────────────────────
async function viewAudit(view) {
  const dec = el("select", {}, [el("option", { value: "", text: "all decisions" }), ...["allow", "deny", "info"].map((d) => el("option", { value: d, text: d }))]);
  const usr = el("input", { placeholder: "user code" });
  const out = el("div", { class: "card" });
  async function load() {
    const qs = new URLSearchParams({ limit: "300" }); if (dec.value) qs.set("decision", dec.value); if (usr.value) qs.set("user_code", usr.value);
    const rows = (await api("/api/v1/admin/audit?" + qs)).data;
    clear(out).append(table(["When", "User", "Tier", "Action", "Decision", "Resource", "Reason", "IP"],
      rows.map((r) => [fmtTime(r.ts), r.user_code || "—", r.subscription ? tier(r.subscription) : "", r.action, status(r.decision), r.resource, r.reason, r.ip])));
  }
  view.append(el("h1", { text: "Audit log" }), el("p", { class: "sub", text: "Who did what, when — including every denied access." }),
    el("div", { class: "card row" }, [field("Decision", dec), field("User", usr), el("button", { class: "primary", text: "Filter", onclick: load })]), out);
  await load();
}

// ── Me ──────────────────────────────────────────────────────────────────────
async function viewMe(view) {
  view.append(el("h1", { text: "My account" }));
  if (state.me.auth_method !== "oidc") viewChangePassword(view, false);
  const keys = (await api("/api/v1/auth/api-keys")).data;
  const name = el("input", { placeholder: "e.g. ci-pipeline" }); const out = el("div");
  view.append(el("div", { class: "card" }, [el("h2", { text: "API keys (machine access with your permissions)" }),
    table(["Name", "Key", "Expires", "Last used", ""], keys.map((k) => [k.name, k.display, k.expires_at || "", k.last_used_at || "never",
      k.revoked ? "revoked" : el("button", { class: "danger", text: "Revoke", onclick: async () => { await api("/api/v1/auth/api-keys/" + k.id, { method: "DELETE" }); router(); } })])),
    el("div", { class: "row" }, [field("New key name", name), el("button", { class: "primary", text: "Create key", onclick: async () => {
      try { const { data } = await api("/api/v1/auth/api-keys", { method: "POST", json: { name: name.value || "key", expires_in_days: 90 } });
        clear(out).append(el("div", { class: "secret", text: data.api_key + "  — copy now, it will not be shown again" })); } catch (e) { toast(e.message, true); } } })]), out]));
}

// ── Boot ────────────────────────────────────────────────────────────────────
window.addEventListener("hashchange", router);
(async function boot() { if (await refresh()) { /* signed in via cookie (password or SSO) */ } router(); })();
