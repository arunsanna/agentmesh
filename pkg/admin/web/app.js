"use strict";
// AgentMesh admin console. No external requests; the token lives in sessionStorage only.
const KEY = "agentmesh_admin_token";
const $ = (id) => document.getElementById(id);
let agents = [];

function show(el, on) { el.hidden = !on; }
function showError(msg) { $("error").textContent = msg; show($("error"), true); show($("notice"), false); }
function showNotice(msg) { $("notice").textContent = msg; show($("notice"), true); show($("error"), false); }
function clearMessages() { show($("error"), false); show($("notice"), false); }

async function api(method, path, body) {
  const headers = { Authorization: "Bearer " + (sessionStorage.getItem(KEY) || "") };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  let res;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch (e) {
    throw new Error("Cannot reach the admin API: " + e.message);
  }
  if (res.status === 401) {
    logout();
    throw new Error("Token rejected. Log in again.");
  }
  if (res.status === 204) return null;
  let data = null;
  try { data = await res.json(); } catch (_) { /* no body */ }
  if (!res.ok) throw new Error((data && data.error) || "Request failed with status " + res.status);
  return data;
}

function logout() {
  sessionStorage.removeItem(KEY);
  show($("login-view"), true); show($("app-view"), false); show($("logout"), false);
  $("token").value = "";
}

function lines(text) { return text.split(/[\n,]/).map((s) => s.trim()).filter((s) => s !== ""); }

// Build the rule fields into container; returns a function reading them back.
function ruleFields(container, rule, prefix) {
  container.replaceChildren();
  const mk = (tag, attrs) => Object.assign(document.createElement(tag), attrs);
  const field = (label, input) => {
    const l = mk("label", { htmlFor: input.id, textContent: label });
    container.append(l, input);
  };
  const allowed = mk("textarea", { id: prefix + "-allowed", value: (rule.allowed_tools || []).join("\n") });
  const blocked = mk("textarea", { id: prefix + "-blocked", value: (rule.blocked_tools || []).join("\n") });
  const trade = mk("input", { id: prefix + "-trade", type: "number", min: "0", step: "any", value: rule.max_trade_value ?? "" });
  const recips = mk("input", { id: prefix + "-recips", type: "number", min: "0", step: "any", value: rule.max_recipients ?? "" });
  const ro = mk("input", { id: prefix + "-ro", type: "checkbox", checked: !!rule.read_only });
  field("Allowed tools (one per line; empty means no allowlist)", allowed);
  field("Blocked tools (one per line)", blocked);
  field("Max trade value (empty means no limit)", trade);
  field("Max email recipients (empty means no limit)", recips);
  const rl = mk("label", { className: "check" });
  rl.append(ro, document.createTextNode("Read only"));
  container.append(rl);
  return () => {
    const out = { allowed_tools: lines(allowed.value), blocked_tools: lines(blocked.value) };
    if (trade.value !== "") out.max_trade_value = Number(trade.value);
    if (recips.value !== "") out.max_recipients = Number(recips.value);
    if (ro.checked) out.read_only = true;
    if (rule.test_mode) out.test_mode = true;
    return out;
  };
}

function renderAgents() {
  const body = $("agent-rows");
  body.replaceChildren();
  show($("no-agents"), agents.length === 0);
  for (const a of agents) {
    const tr = document.createElement("tr");
    const cells = [a.id, (a.allowed_tools || []).join(", ") || "(no allowlist)", (a.blocked_tools || []).join(", ")];
    cells.forEach((text, i) => {
      const td = document.createElement("td");
      if (i === 0) td.className = "id";
      td.textContent = text;
      tr.append(td);
    });
    const act = document.createElement("td");
    const edit = Object.assign(document.createElement("button"), { type: "button", textContent: "Edit", className: "secondary" });
    edit.onclick = () => startEdit(a);
    const del = Object.assign(document.createElement("button"), { type: "button", textContent: "Delete", className: "danger" });
    del.onclick = () => removeAgent(a.id);
    act.append(edit, del);
    tr.append(act);
    body.append(tr);
  }
}

let readEdit = null, editId = null;
function startEdit(a) {
  editId = a.id;
  $("edit-id").textContent = a.id;
  readEdit = ruleFields($("edit-fields"), a, "edit");
  show($("edit-section"), true);
  $("edit-section").scrollIntoView();
}

async function removeAgent(id) {
  if (!window.confirm("Delete agent " + id + "? Requests from it will then fall under the default rule.")) return;
  try {
    await api("DELETE", "/api/agents?id=" + encodeURIComponent(id));
    if (editId === id) show($("edit-section"), false);
    await refresh();
    showNotice("Deleted " + id);
  } catch (e) { showError(e.message); }
}

let readDefault = null;
async function refresh() {
  const [list, def, files] = await Promise.all([api("GET", "/api/agents"), api("GET", "/api/default-policy"), api("GET", "/api/policy-files")]);
  agents = list.agents;
  $("domain").textContent = list.trusted_domain;
  renderAgents();
  readDefault = ruleFields($("default-fields"), def, "default");
  const ul = $("policy-files");
  ul.replaceChildren();
  for (const f of files.files) ul.append(Object.assign(document.createElement("li"), { textContent: f }));
}

async function enter() {
  show($("login-view"), false); show($("app-view"), true); show($("logout"), true);
  try { await refresh(); } catch (e) { showError(e.message); }
}

$("login-form").onsubmit = async (ev) => {
  ev.preventDefault();
  clearMessages();
  sessionStorage.setItem(KEY, $("token").value.trim());
  $("token").value = "";
  try {
    await api("GET", "/api/agents");
    await enter();
  } catch (e) {
    sessionStorage.removeItem(KEY);
    showError(e.message);
  }
};
$("logout").onclick = () => { clearMessages(); logout(); };

$("create-form").onsubmit = async (ev) => {
  ev.preventDefault();
  const id = $("create-id").value.trim();
  try {
    await api("POST", "/api/agents", { id, allowed_tools: [], blocked_tools: [] });
    $("create-id").value = "";
    await refresh();
    showNotice("Registered " + id);
    startEdit(agents.find((a) => a.id === id));
  } catch (e) { showError(e.message); }
};

$("edit-form").onsubmit = async (ev) => {
  ev.preventDefault();
  try {
    await api("PUT", "/api/agents?id=" + encodeURIComponent(editId), readEdit());
    await refresh();
    showNotice("Saved " + editId + ". New rules apply to the next request.");
  } catch (e) { showError(e.message); }
};
$("edit-cancel").onclick = () => show($("edit-section"), false);

$("default-form").onsubmit = async (ev) => {
  ev.preventDefault();
  try {
    await api("PUT", "/api/default-policy", readDefault());
    await refresh();
    showNotice("Saved the default rule. It applies to the next request.");
  } catch (e) { showError(e.message); }
};

if (sessionStorage.getItem(KEY)) enter();
