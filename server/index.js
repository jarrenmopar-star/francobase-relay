// francobase-relay — public mailbox relay for the FrancoBase core.
// Node stdlib only. No dependencies.
//
// The VM cannot host Cloudflare Tunnel (egress proxy MITMs TLS and breaks
// HTTP/2 + Go ClientHellos; direct egress to the edge is gateway-blocked;
// QUIC/UDP is blocked). So this relay is the tunnel instead:
//   public request -> Render service (this file) -> queued job
//   VM client long-polls /poll -> forwards job to local core (127.0.0.1:8080)
//   VM client POSTs /result -> waiting public request is answered.
// Everything on the VM->relay leg is plain HTTPS (http/1.1), which the
// egress proxy handles fine (same as curl).
//
// Env: PORT (Render sets it), RELAY_TOKEN (shared secret for the VM leg).
// Public leg is open by design — the core's own auth (relay keys / JWT)
// gates sensitive actions. Body cap 25 MB, queue cap 100 jobs.
// 2026-12-05: raised from 1 MB — AdForge MP4 downloads are ~2.5 MB and
// PNGs run up to ~700 KB (base64 inflates them ~4/3 on the /result leg),
// so the old cap 502'd every video download. The VM client caps results
// at 20 MB (MAX_RESULT_BODY in bin/relay-tunnel-client.js); keep the two
// in step.
"use strict";
const http = require("http");

const PORT = Number(process.env.PORT || 8899);
const TOKEN = process.env.RELAY_TOKEN || "";
const POLL_HOLD_MS = 20000;
const PUBLIC_WAIT_MS = 45000;
const MAX_BODY = 25 * 1024 * 1024;
const MAX_QUEUE = 100;

let seq = 0;
const queue = [];            // jobs waiting for the VM client
const pending = new Map();   // jobId -> { res, timer } (public request waiting)
const waiters = [];          // poll responses waiting for a job

function rid() {
  seq += 1;
  return "job_" + Date.now().toString(36) + "_" + seq + "_" +
    Math.random().toString(36).slice(2, 8);
}
function authed(req) {
  if (!TOKEN) return true; // no token configured: allow (dev only)
  const h = req.headers["x-relay-token"];
  if (h && h === TOKEN) return true;
  try {
    const u = new URL(req.url, "http://x");
    if (u.searchParams.get("token") === TOKEN) return true;
  } catch (e) { /* ignore */ }
  return false;
}
function readBody(req, cap, cb) {
  const chunks = [];
  let size = 0, tooBig = false;
  req.on("data", (c) => {
    size += c.length;
    if (size > cap) { tooBig = true; return; }
    chunks.push(c);
  });
  req.on("end", () => cb(tooBig ? null : Buffer.concat(chunks), tooBig));
  req.on("error", () => cb(null, true));
}
function json(res, status, obj) {
  const b = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, { "content-type": "application/json", "content-length": b.length });
  res.end(b);
}
function deliver(job) {
  // Give a queued job to the oldest LIVE waiting poll, else leave it queued.
  // A waiter goes stale when its poller disconnects early (client restart,
  // curl timeout) — the timer alone does not remove it until it fires, so
  // sending to a dead response would silently LOSE the job (this 504'd a
  // live request on 2026-12-04). Prune dead waiters as we go.
  while (waiters.length > 0) {
    const w = waiters[0];
    if (w.res.destroyed || w.res.writableEnded) { waiters.shift(); clearTimeout(w.timer); continue; }
    waiters.shift();
    clearTimeout(w.timer);
    json(w.res, 200, job);
    return true;
  }
  return false;
}

const server = http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  const path = u.pathname;

  if (req.method === "GET" && path === "/health") {
    return json(res, 200, { ok: true, service: "francobase-relay", queue: queue.length, pending: pending.size });
  }
  if (req.method === "GET" && path === "/") {
    const html = "<h1>FrancoBase Relay</h1><p>Public tunnel to the WantPrompt core.</p>" +
      "<p>Relay API: <a href=\"/functions/relay?action=health\">/functions/relay?action=health</a></p>" +
      "<p>Health: <a href=\"/health\">/health</a></p>";
    res.writeHead(200, { "content-type": "text/html" });
    return res.end(html);
  }

  // ---- VM leg: long-poll for work ----
  if (req.method === "GET" && path === "/poll") {
    if (!authed(req)) return json(res, 401, { ok: false, error: "bad token" });
    for (let i = waiters.length - 1; i >= 0; i--) {
      if (waiters[i].res.destroyed || waiters[i].res.writableEnded) { clearTimeout(waiters[i].timer); waiters.splice(i, 1); }
    }
    if (queue.length > 0) return json(res, 200, queue.shift());
    const timer = setTimeout(() => {
      const i = waiters.findIndex((w) => w.res === res);
      if (i >= 0) waiters.splice(i, 1);
      if (!res.writableEnded && !res.destroyed) { res.writeHead(204); res.end(); }
    }, POLL_HOLD_MS);
    waiters.push({ res, timer });
    // NOTE: do NOT use req.on("close") here — Node fires "close" on the
    // request as soon as its (empty) body is read, which would kill the
    // long-poll instantly. The 25s timer above is the only cleanup.
    return;
  }

  // ---- VM leg: post a finished result ----
  if (req.method === "POST" && path === "/result") {
    if (!authed(req)) return json(res, 401, { ok: false, error: "bad token" });
    return readBody(req, MAX_BODY, (buf, tooBig) => {
      if (tooBig || !buf) return json(res, 413, { ok: false, error: "result too large" });
      let r;
      try { r = JSON.parse(buf.toString("utf8")); } catch (e) { return json(res, 400, { ok: false, error: "bad json" }); }
      const p = pending.get(r.id);
      if (!p) return json(res, 404, { ok: false, error: "no such pending request" });
      clearTimeout(p.timer);
      pending.delete(r.id);
      const body = Buffer.from(r.bodyB64 || "", "base64");
      const headers = Object.assign({}, r.headers || {});
      delete headers["content-length"];
      delete headers["connection"];
      delete headers["transfer-encoding"];
      headers["content-length"] = String(body.length);
      if (!p.res.writableEnded && !p.res.destroyed) { p.res.writeHead(r.status || 200, headers); p.res.end(body); }
      return json(res, 200, { ok: true });
    });
  }

  // ---- Public leg: queue the request, wait for the VM ----
  if (queue.length >= MAX_QUEUE) return json(res, 503, { ok: false, error: "relay busy" });
  return readBody(req, MAX_BODY, (buf, tooBig) => {
    if (tooBig || !buf) return json(res, 413, { ok: false, error: "body too large" });
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (["host", "connection", "content-length", "transfer-encoding"].includes(k)) continue;
      headers[k] = v;
    }
    const job = {
      id: rid(),
      method: req.method,
      path: req.url, // includes query string, forwarded verbatim to the core
      headers,
      bodyB64: buf.toString("base64"),
    };
    if (deliver(job)) {
      // A poller took it immediately; still register the pending waiter.
    } else {
      queue.push(job);
    }
    const timer = setTimeout(() => {
      pending.delete(job.id);
      if (!res.writableEnded) json(res, 504, { ok: false, error: "relay timeout — VM client offline or slow" });
      const qi = queue.findIndex((j) => j.id === job.id);
      if (qi >= 0) queue.splice(qi, 1);
    }, PUBLIC_WAIT_MS);
    pending.set(job.id, { res, timer });
    // NOTE: no req.on("close") here either — "close" fires on request
    // completion, not on client disconnect. The 30s timer is the cleanup.
  });
});

server.listen(PORT, () => {
  console.log("francobase-relay listening on " + PORT + " (token " + (TOKEN ? "set" : "MISSING") + ")");
});
