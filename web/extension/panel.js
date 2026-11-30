// DevTools panel for Obsidra. It scrolls nothing on its own: it listens to the requests the
// Network panel already captured, lets the operator pick one, strips the headers that carry
// their identity by default, and posts the rest to the import endpoint. The request is never
// sent again from here: the capture is evidence, the worker decides what to test.

const MAX_REQUESTS = 200;
// Headers that carry the operator's own credentials. They are dropped from both sides by
// default: a request Cookie or Authorization header, and a response Set-Cookie, which is a
// live session token just as much as the request side is.
const IDENTITY_HEADERS = new Set([
  "cookie",
  "set-cookie",
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
]);

const el = (id) => document.getElementById(id);
const state = { requests: [], selected: -1 };

function setStatus(text) {
  el("status").textContent = text;
}

function headerMap(headers) {
  const out = {};
  for (const h of headers || []) {
    if (!h || !h.name) continue;
    // HTTP/2 pseudo headers are not part of a replayable request head.
    if (h.name.startsWith(":")) continue;
    out[h.name] = h.value ?? "";
  }
  return out;
}

function withoutIdentity(headers) {
  const out = {};
  for (const [name, value] of Object.entries(headers)) {
    if (IDENTITY_HEADERS.has(name.toLowerCase())) continue;
    out[name] = value;
  }
  return out;
}

function bodyText(request) {
  const text = request?.postData?.text;
  return typeof text === "string" ? text : "";
}

function render() {
  el("count").textContent = String(state.requests.length);
  const list = el("requests");
  list.textContent = "";
  state.requests.forEach((entry, index) => {
    const li = document.createElement("li");
    li.setAttribute("aria-selected", index === state.selected ? "true" : "false");
    const method = document.createElement("span");
    method.className = "method";
    method.textContent = entry.request?.method || "?";
    const url = document.createElement("span");
    url.className = "url";
    url.textContent = entry.request?.url || "";
    li.append(method, url);
    li.addEventListener("click", () => {
      state.selected = index;
      el("import").disabled = !el("task").value || !el("base").value.trim();
      render();
      setStatus(`selected ${entry.request?.method} ${entry.request?.url}`);
    });
    list.append(li);
  });
}

// Feed the list from the Network panel. onRequestFinished gives the request and, when the
// response was captured, its status and headers.
chrome.devtools.network.onRequestFinished.addListener((entry) => {
  const request = entry.request || {};
  if (!/^https?:/i.test(request.url || "")) return;
  const headers = headerMap(request.headers);
  const responseHeaders = headerMap(entry.response?.headers);
  const requestBody = bodyText(request);
  let responseBody = "";
  try {
    const content = entry.response?.content;
    if (content && typeof content.text === "string") responseBody = content.text;
  } catch {
    responseBody = "";
  }
  state.requests.push({
    request: { method: request.method, url: request.url, headers },
    response: { status: entry.response?.status, headers: responseHeaders, body: responseBody },
    requestBody,
  });
  if (state.requests.length > MAX_REQUESTS) state.requests.splice(0, state.requests.length - MAX_REQUESTS);
  render();
});

async function loadTasks() {
  const base = el("base").value.trim().replace(/\/+$/, "");
  const token = el("token").value.trim();
  if (!base || !token) {
    setStatus("set the URL and token first");
    return;
  }
  setStatus("loading tasks...");
  try {
    const res = await fetch(`${base}/api/tasks`, { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    const tasks = Array.isArray(data.tasks) ? data.tasks : [];
    const select = el("task");
    select.textContent = "";
    for (const task of tasks) {
      const option = document.createElement("option");
      option.value = String(task.id);
      option.textContent = task.name || task.description || task.id;
      select.append(option);
    }
    if (tasks.length === 0) {
      const option = document.createElement("option");
      option.value = "";
      option.textContent = "no tasks yet";
      select.append(option);
    }
    setStatus(`${tasks.length} task${tasks.length === 1 ? "" : "s"} loaded`);
  } catch (err) {
    setStatus(`could not load tasks: ${err.message}`);
  }
}

async function importSelected() {
  const index = state.selected;
  const entry = state.requests[index];
  const base = el("base").value.trim().replace(/\/+$/, "");
  const token = el("token").value.trim();
  const taskId = el("task").value;
  if (!entry || !base || !token || !taskId) {
    setStatus("pick a request, a task and a connected instance first");
    return;
  }
  const includeIdentity = el("identity").checked;
  const requestHeaders = includeIdentity ? entry.request.headers : withoutIdentity(entry.request.headers);
  const responseHeaders = includeIdentity ? entry.response.headers : withoutIdentity(entry.response.headers);
  const body = {
    task_id: taskId,
    create_intent: true,
    exchange: {
      url: entry.request.url,
      method: entry.request.method,
      headers: requestHeaders,
      body: entry.requestBody || undefined,
      status: entry.response.status || undefined,
      response_headers: entry.response.status ? responseHeaders : undefined,
      response_body: entry.response.status ? entry.response.body || undefined : undefined,
    },
  };
  setStatus("importing...");
  try {
    const res = await fetch(`${base}/api/traffic/import`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    setStatus(
      data.new
        ? `imported ${data.traffic_id}${data.intent_id ? `, intent ${data.intent_id}` : ""}`
        : `already imported as ${data.traffic_id}`,
    );
  } catch (err) {
    setStatus(`import failed: ${err.message}`);
  }
}

function saveSettings() {
  chrome.storage.local.set(
    { obsidraBase: el("base").value.trim(), obsidraToken: el("token").value.trim() },
    () => setStatus("settings saved in this browser profile"),
  );
}

// Restore what this browser profile already knows. storage.local keeps the token out of
// network captures and out of the page context; it is still plain text on disk.
chrome.storage.local.get(["obsidraBase", "obsidraToken"], (stored) => {
  if (stored?.obsidraBase) el("base").value = stored.obsidraBase;
  if (stored?.obsidraToken) el("token").value = stored.obsidraToken;
});

el("load").addEventListener("click", loadTasks);
el("save").addEventListener("click", saveSettings);
el("import").addEventListener("click", importSelected);
el("task").addEventListener("change", () => {
  el("import").disabled = !el("task").value || state.selected < 0 || !el("base").value.trim();
});
render();
