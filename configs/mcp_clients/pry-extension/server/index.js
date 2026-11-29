#!/usr/bin/env node
// pry Claude Desktop extension: a stdio <-> streamable-HTTP MCP bridge.
//
// Claude Desktop talks MCP over this process's stdin/stdout (one JSON-RPC
// message per line). Each message is POSTed to the pry orchestrator's
// /mcp endpoint, and every JSON-RPC message in the reply (plain JSON or an
// SSE stream) is written back to stdout.
//
// No dependencies (Node 18+ fetch). Unlike `npx mcp-remote`, this:
//   * needs no npm download at start-up;
//   * keeps running when the orchestrator is down: Desktop gets a clear
//     error instead of "Server disconnected", and the bridge reconnects
//     on its own once `pry start` brings the orchestrator up;
//   * survives orchestrator restarts: an expired session is re-initialized
//     with the client's original `initialize` params, and Desktop is told
//     to refresh its tool list.
//
// Only stdout carries protocol messages. Diagnostics go to stderr, which
// Desktop writes to its MCP log for this extension.

"use strict";

// Set from the extension's settings. An unset optional setting can arrive
// as the literal "${user_config.x}" placeholder, so treat that as empty.
const setting = (name) => {
  const v = (process.env[name] || "").trim();
  return v.startsWith("${") ? "" : v;
};
const URL_ = setting("PRY_MCP_URL") || "http://127.0.0.1:8765/mcp";
const TOKEN = setting("PRY_MCP_TOKEN");
const RETRY_MS = 5000;
const VERSION = "0.0.1";

const log = (...a) => process.stderr.write(`[pry-bridge] ${a.join(" ")}\n`);

function send(msg) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

function errorReply(id, message, code = -32000) {
  send({ jsonrpc: "2.0", id, error: { code, message } });
}

const isRequest = (m) => m && typeof m.method === "string" && m.id !== undefined && m.id !== null;
const isNotification = (m) => m && typeof m.method === "string" && (m.id === undefined || m.id === null);

// ----------------------------------------------------------------- upstream

let clientInit = null;        // params of Desktop's initialize request
let sessionId = null;         // Mcp-Session-Id from the orchestrator
let protocolVersion = null;   // negotiated version, sent as MCP-Protocol-Version
let connecting = null;        // in-flight ensureSession() promise
let wasOnline = false;        // to announce list_changed after a (re)connect
let retryTimer = null;
let getStream = null;         // AbortController of the GET notification stream
let needsSession = true;      // false for a stateless server (no session id)
let initResult = null;        // orchestrator's initialize result
let answeredOffline = false;  // we answered initialize/list calls ourselves

function headers(extra = {}) {
  const h = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    ...extra,
  };
  if (sessionId) h["Mcp-Session-Id"] = sessionId;
  if (protocolVersion) h["MCP-Protocol-Version"] = protocolVersion;
  if (TOKEN) h.Authorization = `Bearer ${TOKEN}`;
  return h;
}

class Offline extends Error {}
class SessionGone extends Error {}

function offlineMessage(detail) {
  return (
    `pry orchestrator is not reachable at ${URL_} (${detail}). ` +
    "Start it with `pry start` (or scripts\\start_orchestrator.ps1); " +
    "this connector reconnects on its own once it is up."
  );
}

// Read every JSON-RPC message out of a fetch Response and hand each to `onMsg`.
async function readMessages(res, onMsg) {
  const type = (res.headers.get("content-type") || "").toLowerCase();
  if (type.includes("text/event-stream")) {
    const reader = res.body.getReader();
    const dec = new TextDecoder();
    let buf = "";
    let data = [];
    const flush = () => {
      if (!data.length) return;
      const text = data.join("\n");
      data = [];
      try {
        onMsg(JSON.parse(text));
      } catch {
        log("dropped unparseable SSE data:", text.slice(0, 200));
      }
    };
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl).replace(/\r$/, "");
        buf = buf.slice(nl + 1);
        if (line === "") flush();
        else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
        // event:, id:, retry: and comments carry nothing we need
      }
    }
    flush();
    return;
  }
  const text = await res.text();
  if (!text.trim()) return;
  const body = JSON.parse(text);
  for (const m of Array.isArray(body) ? body : [body]) onMsg(m);
}

async function post(msg, onMsg) {
  let res;
  try {
    res = await fetch(URL_, { method: "POST", headers: headers(), body: JSON.stringify(msg) });
  } catch (e) {
    throw new Offline(e.cause?.code || e.message);
  }
  if (res.status === 404 && sessionId) {
    await res.body?.cancel();
    throw new SessionGone();
  }
  if (res.status === 202 || res.status === 204) {
    await res.body?.cancel();
    return res;
  }
  if (!res.ok) {
    const text = (await res.text()).slice(0, 300);
    const hint = res.status === 401 || res.status === 403
      ? " - set the bearer token in the extension settings (mcp.auth_token)"
      : "";
    const err = new Error(`HTTP ${res.status} from ${URL_}${hint}${text ? ": " + text : ""}`);
    err.status = res.status;
    throw err;
  }
  await readMessages(res, onMsg);
  return res;
}

// Initialize an upstream session with Desktop's own initialize params.
async function ensureSession() {
  if (sessionId || (protocolVersion && !needsSession)) return;
  if (connecting) return connecting;
  connecting = (async () => {
    sessionId = null;
    protocolVersion = null;
    let result = null;
    let res;
    try {
      res = await fetch(URL_, {
        method: "POST",
        headers: headers(),
        body: JSON.stringify({ jsonrpc: "2.0", id: "pry-bridge-init", method: "initialize", params: clientInit }),
      });
    } catch (e) {
      throw new Offline(e.cause?.code || e.message);
    }
    if (!res.ok) {
      const text = (await res.text()).slice(0, 300);
      throw new Error(`initialize: HTTP ${res.status}${text ? ": " + text : ""}`);
    }
    sessionId = res.headers.get("mcp-session-id");
    needsSession = !!sessionId;
    await readMessages(res, (m) => {
      if (m.id === "pry-bridge-init") result = m;
      else forwardFromServer(m);
    });
    if (!result || result.error) {
      sessionId = null;
      throw new Error(`initialize failed: ${JSON.stringify(result?.error || "no reply")}`);
    }
    protocolVersion = result.result?.protocolVersion || null;
    await post({ jsonrpc: "2.0", method: "notifications/initialized" }, forwardFromServer);
    initResult = result.result;
    log(`connected to ${URL_}`, sessionId ? `(session ${sessionId.slice(0, 8)}…)` : "");
    openGetStream();
    if (wasOnline || answeredOffline) {
      // tools may differ after a restart, or were empty while offline
      for (const kind of ["tools", "prompts", "resources"]) {
        send({ jsonrpc: "2.0", method: `notifications/${kind}/list_changed` });
      }
    }
    wasOnline = true;
    answeredOffline = false;
  })();
  try {
    await connecting;
  } catch (e) {
    sessionId = null;
    protocolVersion = null;
    needsSession = true;
    throw e;
  } finally {
    connecting = null;
  }
}

function scheduleRetry() {
  if (retryTimer || !clientInit) return;
  retryTimer = setTimeout(async () => {
    retryTimer = null;
    try {
      await ensureSession();
    } catch {
      scheduleRetry();
    }
  }, RETRY_MS);
}

function dropSession(reason) {
  if (sessionId || protocolVersion) log(`session dropped (${reason})`);
  sessionId = null;
  protocolVersion = null;
  needsSession = true;
  if (getStream) {
    getStream.abort();
    getStream = null;
  }
}

// Optional server -> client stream for notifications not tied to a request.
async function openGetStream() {
  if (getStream || !sessionId) return;
  const ctrl = new AbortController();
  getStream = ctrl;
  try {
    const h = headers();
    delete h["Content-Type"];
    h.Accept = "text/event-stream";
    const res = await fetch(URL_, { method: "GET", headers: h, signal: ctrl.signal });
    if (!res.ok) {
      await res.body?.cancel();
      return; // 405: server offers no GET stream; that's fine
    }
    await readMessages(res, forwardFromServer);
  } catch {
    // aborted, or the orchestrator went away
  } finally {
    if (getStream === ctrl) getStream = null;
  }
}

function forwardFromServer(m) {
  send(m);
}

// ---------------------------------------------------------------- dispatch

async function forward(msg, retried = false) {
  try {
    await ensureSession();
    await post(msg, forwardFromServer);
  } catch (e) {
    if (e instanceof SessionGone && !retried) {
      dropSession("orchestrator restarted");
      return forward(msg, true);
    }
    if (e instanceof Offline) {
      dropSession(e.message);
      scheduleRetry();
      if (isRequest(msg)) {
        if (msg.method === "ping") send({ jsonrpc: "2.0", id: msg.id, result: {} });
        else if (/^(tools|prompts|resources)\/list$/.test(msg.method)) {
          // an empty list keeps Desktop's UI sane; list_changed follows on reconnect
          const key = msg.method.split("/")[0];
          send({ jsonrpc: "2.0", id: msg.id, result: { [key]: [] } });
          answeredOffline = true;
        } else errorReply(msg.id, offlineMessage(e.message));
      }
      return;
    }
    log("error:", e.message);
    if (isRequest(msg)) errorReply(msg.id, e.message);
  }
}

async function handleInitialize(msg) {
  clientInit = msg.params || {};
  try {
    await ensureSession();
    send({ jsonrpc: "2.0", id: msg.id, result: initResult });
  } catch (e) {
    const detail = e.message;
    log("orchestrator unavailable at initialize:", detail);
    // Answer locally so Desktop keeps the connector instead of marking it
    // failed; tools appear via list_changed once the orchestrator is up.
    answeredOffline = true;
    send({
      jsonrpc: "2.0",
      id: msg.id,
      result: {
        protocolVersion: clientInit.protocolVersion || "2025-06-18",
        capabilities: {
          tools: { listChanged: true },
          prompts: { listChanged: true },
          resources: { listChanged: true },
        },
        serverInfo: { name: "pry", version: `bridge-${VERSION} (orchestrator offline)` },
        instructions: offlineMessage(detail),
      },
    });
    scheduleRetry();
  }
}

function handle(msg) {
  if (msg.method === "initialize" && isRequest(msg)) return handleInitialize(msg);
  if (!clientInit) {
    // Anything before initialize (e.g. a version-discovery probe): we only
    // speak the initialize handshake.
    if (isRequest(msg)) errorReply(msg.id, `Method not found: ${msg.method}`, -32601);
    return;
  }
  if (isNotification(msg) && msg.method === "notifications/initialized") return; // sent by ensureSession
  if (isNotification(msg) && !sessionId && !protocolVersion) return; // nowhere to deliver it
  return forward(msg);
}

// -------------------------------------------------------------------- stdin

let pending = "";
let inflight = 0;
let stdinClosed = false;

function maybeExit() {
  if (stdinClosed && inflight === 0) shutdown(0);
}

process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  pending += chunk;
  let nl;
  while ((nl = pending.indexOf("\n")) >= 0) {
    const line = pending.slice(0, nl).trim();
    pending = pending.slice(nl + 1);
    if (!line) continue;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      log("ignored non-JSON input:", line.slice(0, 200));
      continue;
    }
    inflight++;
    Promise.resolve(handle(msg))
      .catch((e) => log("unexpected:", e.stack || e.message))
      .finally(() => {
        inflight--;
        maybeExit();
      });
  }
});
process.stdin.on("end", () => {
  stdinClosed = true;
  maybeExit();
});

let shuttingDown = false;
async function shutdown(code) {
  if (shuttingDown) return;
  shuttingDown = true;
  clearTimeout(retryTimer);
  if (getStream) getStream.abort();
  if (sessionId) {
    try {
      await fetch(URL_, { method: "DELETE", headers: headers(), signal: AbortSignal.timeout(1000) });
    } catch {
      /* best effort */
    }
  }
  process.exit(code);
}
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => shutdown(0));

log(`pry bridge ${VERSION} -> ${URL_}${TOKEN ? " (bearer token set)" : ""}`);
