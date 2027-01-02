// francobase-relay v3 — public mailbox relay for the FrancoBase core.
// Node stdlib only. No dependencies.
//
// Why a mailbox: the VM cannot host Cloudflare Tunnel (egress proxy MITMs
// TLS and breaks HTTP/2 + Go ClientHellos; direct egress is intercepted;
// QUIC/UDP blocked). So: public request -> this Render service -> queued
// job -> VM client long-polls /poll (plain HTTPS/1.1, proxy-safe) ->
// forwards to local core -> POSTs /result -> public request answered.
//
// v3 (2026-12-16) vs v2:
//  - Parallel: many VM pollers at once (v2 client was strictly serial, so
//    one slow job head-of-line blocked health + every MCP call).
//  - Edge cache for safe public GETs (server-card, health, trends, ...)
//    with stale-if-error, so repeat reads never enter the mailbox.
//  - gzip on both VM legs + public leg; header fidelity preserved.
//  - Lease/redelivery for idempotent methods, result retry tolerance,
//    heartbeat-aware health, per-IP rate + concurrency limits, pending cap.
//  - Fail-closed VM auth, header-only token, constant-time compare.
// Backward compatible: a v2 client (plain JSON, header token) still works,
// and a v3 client works against a v2 server (it just gets no cache/gzip).
"use strict";
const http = require("http");
const crypto = require("crypto");
const zlib = require("zlib");

const VERSION = "3.7.0-locker";
const PORT = Number(process.env.PORT || 8899);
const TOKEN = process.env.RELAY_TOKEN || "";
const POLL_HOLD_MS = Number(process.env.RELAY_POLL_HOLD_MS || 50000);
const PUBLIC_WAIT_MS = Number(process.env.RELAY_PUBLIC_WAIT_MS || 45000);
// Hosted MCP termination: /mcp* edge-proxied to a hosted service when set,
// mailbox remains the fallback on any upstream error.
const MCP_UPSTREAM = (process.env.MCP_UPSTREAM || "").replace(/\/$/, "");
// Embedded hosted MCP termination: /mcp* answered in-process by the bundled
// WantPrompt MCP handler, so no second Render service (and no card-on-file
// step) is needed. Kill switch: MCP_EMBED=0 reverts /mcp* to the mailbox.
// State persists in Neon when NEON_DIRECT_URL is set on this service;
// without it Pro keys/attestation seed are ephemeral across restarts.
let mcpEmbed = null, mcpStateMode = "off";
if (process.env.MCP_EMBED !== "0") {
  try { mcpEmbed = require("./mcp/server.js"); mcpStateMode = "starting"; }
  catch (e) { console.error("mcp embed load failed, mailbox fallback:", e.message); }
}
const MAX_BODY = 25 * 1024 * 1024;        // public request body cap
const MAX_RESULT_WIRE = 40 * 1024 * 1024; // /result JSON (20 MB body, b64+gzip)
const MAX_QUEUE = 100;
const MAX_PENDING = 256;
const MAX_CACHE_ENTRIES = 128;
const MAX_CACHE_BODY = 512 * 1024;
const LEASE_MS = Number(process.env.RELAY_LEASE_MS || 35000);                   // idempotent job redelivery lease
const MAX_ATTEMPTS = 2;
const RATE_PER_MIN = 3000; // above MCP Pro 1200/min so relay never throttles a paying key first                 // per public IP
const RATE_BURST = 600;
const MAX_CONCURRENT_PER_IP = 128;
const CLIENT_ALIVE_MS = Number(process.env.RELAY_CLIENT_ALIVE_MS || 65000);

const queue = [];              // jobs waiting for a VM poller
const pending = new Map();     // jobId -> {res, timer, cacheKey, cacheRule, reqHeaders, method, ip}
const delivered = new Map();   // jobId -> {job, leasedAt, attempts}
const waiters = [];            // poll responses waiting for a job
const cache = new Map();       // key -> {status, headers, body, storedAt, ttlMs, staleMs}
const buckets = new Map();
const inflightCache = new Map(); // cacheKey -> {waiters:[{req,res,timer}], staleEntry}     // ip -> {tokens, updatedAt, concurrent}
let lastClientAt = 0;
let cacheHits = 0, cacheMisses = 0, cacheStale = 0;
let jobsDone = 0, jobsTimedOut = 0, jobsRedelivered = 0;

const startedAt = Date.now();
// ---- Latency layer v3.4: deterministic RPC cache + SWR + coalescing +
// precompressed bodies + histogram. Stateless read-only MCP only.
const rpcCache=new Map(); const rpcInflight=new Map();
const latHist={n:0,sum:0,max:0,buckets:{50:0,100:0,250:0,500:0,1000:0,2500:0,inf:0},hits:0,misses:0,coalesced:0};
const CACHEABLE_TOOLS=new Set(["search_prompts","get_prompt","list_categories","count_tokens","check_injection","lint_system_prompt","recommend_prompts","get_related_prompts","list_prompts_by_category","list_prompts_by_token_budget","get_prompt_as_markdown","validate_variables","scan_prompt","estimate_cost","convert_prompt_format","convert_to_skill_md","export_as_skill","redact_secrets","get_trends"]);
function rpcKey(buf){try{const m=JSON.parse(buf.toString("utf8"));if(Array.isArray(m))return null;
 if(["tools/list","prompts/list","resources/list","resources/templates/list","ping","initialize"].includes(m.method))return m.method+JSON.stringify(m.params||{});
 if(m.method==="tools/call"&&CACHEABLE_TOOLS.has(m.params?.name))return "call:"+m.params.name+JSON.stringify(m.params.arguments||{});
}catch(e){}return null}
function latRecord(ms){latHist.n++;latHist.sum+=ms;latHist.max=Math.max(latHist.max,ms);
 for(const b of [50,100,250,500,1000,2500])if(ms<=b){latHist.buckets[b]++;return}latHist.buckets.inf++}
function rpcId(buf){try{const m=JSON.parse(buf.toString("utf8"));return Array.isArray(m)?undefined:m.id}catch(e){return undefined}}
function sendCached(req,res,e,tag,t0,id){const ae=req.headers["accept-encoding"]||"";
 // Cached body carries the FIRST caller's JSON-RPC id; rewrite to this
 // request's id or strict clients (Glama) time out waiting for their id.
 let body=e.body;
 if(id!==undefined){try{const o=JSON.parse(body.toString("utf8"));if(o&&typeof o==="object"&&!Array.isArray(o)&&o.id!==id){o.id=id;body=Buffer.from(JSON.stringify(o))}}catch(_){}}
 const rewritten=body!==e.body;
 const useBr=!rewritten&&e.br&&ae.includes("br"),useGz=!rewritten&&!useBr&&e.gz&&ae.includes("gzip");
 res.writeHead(e.status,{"content-type":"application/json","access-control-allow-origin":"*",
  "x-relay-cache":tag,"x-cache-age-ms":String(Date.now()-e.at),
  "server-timing":`cache;dur=${Date.now()-t0}`,"cache-control":"public, max-age=60, stale-while-revalidate=300",
  ...(useBr?{"content-encoding":"br"}:useGz?{"content-encoding":"gzip"}:{}),"vary":"accept-encoding"});
 res.end(useBr?e.br:useGz?e.gz:body)}


function rid() { return "job_" + crypto.randomUUID(); }

function authed(req) {
  if (!TOKEN) return false; // fail closed (v2 failed open in dev mode)
  const h = req.headers["x-relay-token"];
  if (typeof h !== "string" || h.length !== TOKEN.length) return false;
  return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(TOKEN));
}

function clientIp(req) {
  const xff = req.headers["x-forwarded-for"];
  if (typeof xff === "string" && xff.trim()) { const parts = xff.split(","); return parts[parts.length - 1].trim(); } // rightmost = trusted proxy entry
  return req.socket.remoteAddress || "unknown";
}

function rateOk(ip) {
  const now = Date.now();
  let b = buckets.get(ip);
  if (!b) { b = { tokens: RATE_BURST, updatedAt: now, concurrent: 0 }; buckets.set(ip, b); }
  const refill = ((now - b.updatedAt) / 60000) * RATE_PER_MIN;
  b.tokens = Math.min(RATE_BURST, b.tokens + refill);
  b.updatedAt = now;
  if (b.tokens < 1) return false;
  b.tokens -= 1;
  return true;
}

function readBody(req, cap, cb) {
  if (req._buf) return cb(req._buf, false);
  const chunks = [];
  let size = 0, done = false;
  const timer = setTimeout(() => { finish(null, true); req.destroy(); }, 60000);
  const finish = (buf, tooBig) => {
    if (!done) { done = true; clearTimeout(timer); cb(buf, tooBig); }
  };
  req.on("data", (c) => {
    size += c.length;
    if (size > cap) { finish(null, true); req.destroy(); return; }
    chunks.push(c);
  });
  req.on("end", () => finish(Buffer.concat(chunks), false));
  req.on("error", () => finish(null, true));
  req.on("aborted", () => finish(null, true));
}

const HOP_HEADERS = new Set([
  "connection", "keep-alive", "proxy-connection", "te", "trailer",
  "transfer-encoding", "upgrade", "content-length", "host",
]);
function sanitizeHeaders(headers) {
  const out = {};
  for (const [k, v] of Object.entries(headers || {})) {
    const key = String(k).toLowerCase();
    if (HOP_HEADERS.has(key)) continue;
    if (!/^[a-z0-9!#$%&'*+.^_`|~-]+$/.test(key)) continue;
    const val = Array.isArray(v) ? v.join(", ") : String(v);
    if (/[\r\n]/.test(val) || val.length > 8192) continue;
    out[key] = val;
  }
  return out;
}

function acceptsGzip(req) {
  const ae = req.headers["accept-encoding"];
  return typeof ae === "string" && /\bgzip\b/.test(ae);
}
const COMPRESSIBLE = /^(text\/|application\/(json|javascript|xml|xhtml)|image\/svg)/;

function sendBuffer(req, res, status, headers, body, extra) {
  if (res.writableEnded || res.destroyed) return;
  const h = Object.assign({"x-content-type-options":"nosniff","x-frame-options":"DENY","referrer-policy":"strict-origin-when-cross-origin","permissions-policy":"camera=(), microphone=(), geolocation=()","strict-transport-security":"max-age=31536000; includeSubDomains"}, headers, extra || {});
  let payload = body;
  if (req.method !== "HEAD" && body.length > 1024 && !h["content-encoding"] &&
      COMPRESSIBLE.test(h["content-type"] || "") && acceptsGzip(req)) {
    payload = zlib.gzipSync(body, { level: 6 });
    h["content-encoding"] = "gzip";
    h["vary"] = "accept-encoding";
  }
  h["content-length"] = String(req.method === "HEAD" ? body.length : payload.length);
  try {
    res.writeHead(status, h);
    res.end(req.method === "HEAD" ? undefined : payload);
  } catch (e) { try { res.destroy(); } catch (_) {} }
}
function json(req, res, status, obj, extra) {
  sendBuffer(req, res, status,
    { "content-type": "application/json", "cache-control": "no-store" },
    Buffer.from(JSON.stringify(obj)), extra);
}

// ---- Edge cache rules: only safe, public, unauthenticated GETs ----
function cacheRule(req, u) {
  if (req.method !== "GET" && req.method !== "HEAD") return null;
  if (req.headers.authorization || req.headers.cookie ||
      req.headers["x-api-key"] || req.headers["x-relay-token"]) return null;
  const p = u.pathname;
  if (p === "/mcp/server-card") return { ttlMs: 300000, staleMs: 3600000 };
  if (p === "/mcp/health" || p === "/functions/relay" && u.searchParams.get("action") === "health" && [...u.searchParams.keys()].length === 1)
    return { ttlMs: 15000, staleMs: 120000 };
  if (p === "/mcp/api/v1/trends" || p === "/mcp/api/v1/trends/all")
    return { ttlMs: 60000, staleMs: 600000 };
  if (p === "/mcp/api/v1/skills" || p === "/mcp/api/v1/x402" ||
      p === "/mcp/api/v1/attestation/public-key" || p === "/mcp/api/v1/bounty/stats" ||
      p.startsWith("/.well-known/") || p.startsWith("/mcp/.well-known/"))
    return { ttlMs: 120000, staleMs: 3600000 };
  return null;
}
function cacheGet(key, rule) {
  const e = cache.get(key);
  if (!e) return null;
  const age = Date.now() - e.storedAt;
  if (age <= rule.ttlMs) return { entry: e, age, stale: false };
  if (age <= rule.ttlMs + rule.staleMs) return { entry: e, age, stale: true };
  cache.delete(key);
  return null;
}
function cachePut(key, rule, status, headers, body) {
  if (status !== 200 || body.length > MAX_CACHE_BODY) return;
  if (headers["set-cookie"] || /no-store|private/.test(headers["cache-control"] || "")) return;
  if (cache.size >= MAX_CACHE_ENTRIES && !cache.has(key)) {
    cache.delete(cache.keys().next().value); // evict oldest
  }
  const h = Object.assign({}, headers);
  delete h["content-encoding"]; // body is stored decoded
  cache.set(key, { status, headers: h, body, storedAt: Date.now() });
}

// ---- Job delivery with leases ----
function pruneWaiters() {
  for (let i = waiters.length - 1; i >= 0; i--) {
    if (waiters[i].res.destroyed || waiters[i].res.writableEnded) {
      clearTimeout(waiters[i].timer); waiters.splice(i, 1);
    }
  }
}
function sendJob(waiter, job) {
  const payload = Buffer.from(JSON.stringify(job));
  const headers = { "content-type": "application/json", "cache-control": "no-store" };
  let body = payload;
  if (waiter.gzip && payload.length > 4096) {
    body = zlib.gzipSync(payload, { level: 6 });
    headers["content-encoding"] = "gzip";
  }
  headers["content-length"] = String(body.length);
  try { waiter.res.writeHead(200, headers); waiter.res.end(body); return true; }
  catch (e) { return false; }
}
function deliver(job) {
  pruneWaiters();
  while (waiters.length > 0) {
    const w = waiters.shift();
    clearTimeout(w.timer);
    if (sendJob(w, job)) {
      const prev = delivered.get(job.id);
      delivered.set(job.id, { job, leasedAt: Date.now(), attempts: (prev ? prev.attempts : 0) + 1 });
      return true;
    }
  }
  return false;
}
const IDEMPOTENT = new Set(["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]);
function sweepLeases() {
  const now = Date.now();
  for (const [id, d] of delivered) {
    if (!pending.has(id)) { delivered.delete(id); continue; }
    if (now - d.leasedAt < LEASE_MS) continue;
    if (IDEMPOTENT.has(d.job.method) && d.attempts < MAX_ATTEMPTS) {
      delivered.delete(id);
      jobsRedelivered += 1;
      if (!deliver(d.job)) queue.unshift(d.job);
    }
    // Non-idempotent jobs are never auto-redelivered: the core may already
    // have executed them. They resolve via /result or the public timeout.
  }
}
setInterval(sweepLeases, 5000).unref();
setInterval(() => { // prune idle rate buckets so the map cannot grow forever
  const now = Date.now();
  for (const [ip, b] of buckets)
    if (b.concurrent === 0 && now - b.updatedAt > 600000) buckets.delete(ip);
}, 60000).unref();

function healthObj() {
  const ago = lastClientAt ? Date.now() - lastClientAt : null;
  return {
    ok: true, service: "francobase-relay", version: VERSION,
    queue: queue.length, pending: pending.size, waiters: waiters.length,
    inflight: delivered.size,
    client_alive: waiters.length > 0 || (ago !== null && ago < CLIENT_ALIVE_MS),
    last_client_ms_ago: ago,
    cache: { hits: cacheHits, misses: cacheMisses, stale: cacheStale, entries: cache.size },
    jobs: { done: jobsDone, timed_out: jobsTimedOut, redelivered: jobsRedelivered },
    mcp_embed: mcpEmbed ? { prompts: mcpEmbed.prompts, tools: mcpEmbed.tools, state: mcpStateMode } : null,
    uptime_s: Math.round((Date.now() - startedAt) / 1000),
  };
}


// Locker + Governor MVP: neutral agent state, 1h TTL free, monotonic seq.
const locker=new Map(), gov=new Map();
function lockerBody(req,cb){const c=[];let n=0;req.on('data',d=>{n+=d.length;if(n>65536)req.destroy();else c.push(d)});req.on('end',()=>{try{cb(JSON.parse(Buffer.concat(c)||'{}'))}catch{cb({})}})}
function lockerRoute(req,res,path,u){
 if(path==='/state/ckpt'&&req.method==='POST')return lockerBody(req,b=>{
  if(!b.task_id||typeof b.seq!=='number')return json(req,res,400,{ok:false,error:'task_id and numeric seq required'});
  const cur=locker.get(b.task_id);
  if(cur&&b.seq<=cur.seq)return json(req,res,409,{ok:false,error:'seq must increase',latest_seq:cur.seq});
  const e={task_id:b.task_id,seq:b.seq,state_sha:b.state_sha||null,blob:b.blob||null,expires:Date.now()+3600000};
  locker.set(b.task_id,e);json(req,res,200,{ok:true,ckpt_id:b.task_id+':'+b.seq,expires:new Date(e.expires).toISOString()})});
 if(path==='/state/resume'&&req.method==='GET'){const id=u.searchParams.get('task_id');const e=locker.get(id);
  if(!e||e.expires<Date.now())return json(req,res,404,{ok:false,error:'no checkpoint (expired or never written)'});
  const g=gov.get(id);return json(req,res,200,{ok:true,latest_ckpt:e,budget_remaining:g?g.ceiling-g.spent:null})}
 if(path==='/gov/open'&&req.method==='POST')return lockerBody(req,b=>{
  if(!b.task_id||!b.ceiling)return json(req,res,400,{ok:false,error:'task_id and ceiling required'});
  gov.set(b.task_id,{ceiling:b.ceiling,spent:0});json(req,res,200,{ok:true,envelope:{task_id:b.task_id,ceiling:b.ceiling}})});
 if(path==='/gov/debit'&&req.method==='POST')return lockerBody(req,b=>{
  const g=gov.get(b.task_id);if(!g)return json(req,res,404,{ok:false,error:'no envelope'});
  g.spent+=(b.amount||1);
  if(g.spent>=g.ceiling)return json(req,res,402,{ok:false,error:'budget exhausted',ckpt_id:locker.has(b.task_id)?b.task_id+':'+locker.get(b.task_id).seq:null,resume_hint:'/state/resume?task_id='+b.task_id});
  json(req,res,200,{ok:true,remaining:g.ceiling-g.spent,warn:g.spent/g.ceiling>=0.9})});
 return false;
}

const server = http.createServer((req, res) => {
  let u;
  try { u = new URL(req.url, "http://x"); }
  catch (e) { return json(req, res, 400, { ok: false, error: "bad url" }); }
  const path = u.pathname;

  if(path.startsWith("/state/")||path.startsWith("/gov/")){lockerRoute(req,res,path,u);return}
  if (req.method === "GET" && path === "/health") return json(req, res, 200, healthObj());
  if (req.method === "GET" && path === "/health/deep") {
    const h = healthObj();
    return json(req, res, h.client_alive ? 200 : 503, h);
  }
  // Edge-answer noise paths: an external checker HEADs / every ~15-20s;
  // forwarding those through the mailbox burned worker slots for a 404.
  if ((req.method === "GET" || req.method === "HEAD") && path === "/favicon.ico")
    return sendBuffer(req, res, 204, { "cache-control": "public, max-age=86400" }, Buffer.alloc(0));
  if (req.method === "GET" && path === "/robots.txt")
    return sendBuffer(req, res, 200, { "content-type": "text/plain" }, Buffer.from("User-agent: *\nAllow: /\n"));
  if ((req.method === "GET" || req.method === "HEAD") && path === "/") {
    const html = "<h1>FrancoBase Relay</h1><p>Public tunnel to the WantPrompt core.</p>" +
      "<p>Relay API: <a href=\"/functions/relay?action=health\">/functions/relay?action=health</a></p>" +
      "<p>Health: <a href=\"/health\">/health</a></p>";
    return sendBuffer(req, res, 200, { "content-type": "text/html" }, Buffer.from(html));
  }

  // ---- VM leg: long-poll for work ----
  if (req.method === "GET" && path === "/poll") {
    if (!authed(req)) return json(req, res, 401, { ok: false, error: "bad token" });
    lastClientAt = Date.now();
    sweepLeases();
    pruneWaiters();
    const waiter = { res, gzip: acceptsGzip(req), timer: null };
    if (queue.length > 0) {
      const job = queue.shift();
      if (sendJob(waiter, job)) {
        const prev = delivered.get(job.id);
        delivered.set(job.id, { job, leasedAt: Date.now(), attempts: (prev ? prev.attempts : 0) + 1 });
        return;
      }
      queue.unshift(job); // send failed; fall through to waiting
    }
    waiter.timer = setTimeout(() => {
      const i = waiters.indexOf(waiter);
      if (i >= 0) waiters.splice(i, 1);
      if (!res.writableEnded && !res.destroyed) { res.writeHead(204); res.end(); }
    }, POLL_HOLD_MS);
    waiters.push(waiter);
    // NOTE: no req.on("close") — Node fires it when the empty request body
    // is read, which would kill the long-poll instantly.
    return;
  }

  // ---- VM leg: post a finished result ----
  if (req.method === "POST" && path === "/result") {
    if (!authed(req)) return json(req, res, 401, { ok: false, error: "bad token" });
    lastClientAt = Date.now();
    return readBody(req, MAX_RESULT_WIRE, (buf, tooBig) => {
      if (tooBig || !buf) return json(req, res, 413, { ok: false, error: "result too large" });
      let raw = buf;
      if ((req.headers["content-encoding"] || "").includes("gzip")) {
        try { raw = zlib.gunzipSync(buf, { maxOutputLength: MAX_RESULT_WIRE }); }
        catch (e) { return json(req, res, 400, { ok: false, error: "bad gzip" }); }
      }
      let r;
      try { r = JSON.parse(raw.toString("utf8")); }
      catch (e) { return json(req, res, 400, { ok: false, error: "bad json" }); }
      if (!r || typeof r.id !== "string") return json(req, res, 400, { ok: false, error: "bad id" });
      const p = pending.get(r.id);
      delivered.delete(r.id);
      if (!p) return json(req, res, 404, { ok: false, error: "no such pending request" });
      clearTimeout(p.timer);
      pending.delete(r.id);
      jobsDone += 1;
      const status = Number.isInteger(r.status) && r.status >= 100 && r.status <= 599 ? r.status : 200;
      let body = Buffer.from(typeof r.bodyB64 === "string" ? r.bodyB64 : "", "base64");
      const headers = sanitizeHeaders(r.headers);
      // Normalize gzip bodies (v3 client flag or core's own encoding) to
      // decoded bytes so caching and re-compression stay correct.
      if ((r.bodyGzip || headers["content-encoding"] === "gzip") && body.length > 0) {
        try {
          body = zlib.gunzipSync(body, { maxOutputLength: 64 * 1024 * 1024 });
          if (headers["content-encoding"] === "gzip") delete headers["content-encoding"];
        } catch (e) { /* keep raw bytes + original encoding header */ }
      }
      if (p.cacheKey && p.cacheRule) cachePut(p.cacheKey, p.cacheRule, status, headers, body);
      const extra = p.cacheKey ? { "x-relay-cache": "MISS" } : undefined;
      // Answer with the original public request's encoding preferences.
      sendBuffer(p.req, p.res, status, headers, body, extra);
      if (p.cacheKey && inflightCache.has(p.cacheKey)) {
        const group = inflightCache.get(p.cacheKey);
        inflightCache.delete(p.cacheKey);
        for (const w of group.waiters) {
          clearTimeout(w.timer);
          sendBuffer(w.req, w.res, status, headers, body, { "x-relay-cache": "COALESCED" });
        }
      }
      return json(req, res, 200, { ok: true });
    });
  }

  // ---- Public leg ----
  // CORS preflight answered at edge: browsers were paying a full mailbox
  // round trip (or failing) before every JSON POST.
  if (req.method === "OPTIONS" && req.headers.origin &&
      req.headers["access-control-request-method"]) {
    return sendBuffer(req, res, 204, {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
      "access-control-allow-headers": req.headers["access-control-request-headers"] ||
        "authorization, content-type, x-api-key, mcp-session-id, mcp-protocol-version",
      "access-control-max-age": "86400",
      "vary": "origin, access-control-request-headers",
    }, Buffer.alloc(0));
  }
  const ip = clientIp(req);
  if (!rateOk(ip)) return json(req, res, 429, { ok: false, error: "rate limited" }, { "retry-after": "10" });
  const bucket = buckets.get(ip);
  if (bucket.concurrent >= MAX_CONCURRENT_PER_IP)
    return json(req, res, 429, { ok: false, error: "too many concurrent requests" }, { "retry-after": "5" });

  // Stateful MCP paths stay on the VM mailbox (durable Pro keys, claim,
  // attestation seed, bounty); stateless free traffic answers in-process.
  const statefulMcp = req.headers.authorization || path === "/mcp/claim" ||
    path.startsWith("/mcp/api/v1/attestation") || path.startsWith("/mcp/api/v1/bounty");
  // CRUD tools are stateful (durable VM namespace): buffer POST /mcp, route
  // CRUD/generate-save to mailbox, everything else to embed with replay.
  if (mcpEmbed && (mcpStateMode === "neon" || mcpStateMode === "file") && !statefulMcp && req.method === "POST" && path === "/mcp") {
    return readBody(req, MAX_BODY, (buf, tooBig) => {
      if (tooBig || !buf) return json(req, res, 413, { ok: false, error: "body too large" });
      let toolName = "";
      try { const m = JSON.parse(buf.toString("utf8")); const one = Array.isArray(m) ? m[0] : m;
        if (one && one.method === "tools/call") toolName = (one.params && one.params.name) || ""; } catch (e) {}
      const CRUD = ["create_prompt","get_my_prompt","list_my_prompts","update_prompt","delete_prompt","prompt_history","rollback_prompt","evaluate_prompt_to_version","ci_gate_prompt","ab_route_prompt","agent_config"];
      if (CRUD.includes(toolName)) { req._buf = buf; /* fall through to mailbox below via re-dispatch */
        return mailboxDispatch(req, res, u, ip, bucket, path); }
      const t0=Date.now(); const ck=rpcKey(buf); const reqId=rpcId(buf);
      if(ck){const e=rpcCache.get(ck);
        if(e&&Date.now()-e.at<60000){latHist.hits++;latRecord(Date.now()-t0);return sendCached(req,res,e,"HIT",t0,reqId)}
        if(rpcInflight.has(ck)){latHist.coalesced++;rpcInflight.get(ck).push({req,res,t0,id:reqId});return}
        rpcInflight.set(ck,[]);}
      const { Readable } = require("stream");
      const fake = Readable.from([buf]);
      fake.headers = req.headers; fake.method = req.method; fake.url = req.url; fake.socket = req.socket;
      if(ck){const chunks=[];const ow=res.write.bind(res),oe=res.end.bind(res);let status=200;
        const owh=res.writeHead.bind(res);res.writeHead=(s,h)=>{status=s;return owh(s,h)};
        res.write=(c,...a)=>{if(c)chunks.push(Buffer.from(c));return ow(c,...a)};
        res.end=(c,...a)=>{if(c&&typeof c!=="function")chunks.push(Buffer.from(c));
          const body=Buffer.concat(chunks);const ms=Date.now()-t0;latRecord(ms);latHist.misses++;
          if(status===200&&body.length>0&&body.length<512*1024){const e={status,body,at:Date.now(),
            gz:zlib.gzipSync(body,{level:9}),br:zlib.brotliCompressSync(body)};
            if(rpcCache.size>=256)rpcCache.delete(rpcCache.keys().next().value);
            rpcCache.set(ck,e);
            for(const w of rpcInflight.get(ck)||[])sendCached(w.req,w.res,e,"COALESCED",w.t0,w.id);}
          rpcInflight.delete(ck);
          try{res.setHeader("server-timing",`embed;dur=${ms}`);res.setHeader("x-relay-cache","MISS")}catch(_){}
          return oe(c,...a)};}
      try { return mcpEmbed.handler(fake, res); }
      catch (e) { console.error("mcp embed handler error:", e.message);
        if (!res.headersSent && !res.writableEnded) return json(req, res, 500, { ok: false, error: "mcp embed error" }); }
    });
  }
  if (mcpEmbed && (mcpStateMode === "neon" || mcpStateMode === "file") && !statefulMcp && (path === "/mcp" || path.startsWith("/mcp/"))) {
    try { return mcpEmbed.handler(req, res); }
    catch (e) {
      console.error("mcp embed handler error:", e.message);
      if (!res.headersSent && !res.writableEnded)
        return json(req, res, 500, { ok: false, error: "mcp embed error" });
      try { res.destroy(); } catch (_) {}
      return;
    }
  }

  return mailboxDispatch(req, res, u, ip, bucket, path);
});

function mailboxDispatch(req, res, u, ip, bucket, path) {
  const rule = cacheRule(req, u);
  const key = rule ? req.method + " " + req.url : null;
  let staleEntry = null;
  if (rule) {
    const hit = cacheGet(key, rule);
    if (hit && !hit.stale) {
      cacheHits += 1;
      return sendBuffer(req, res, hit.entry.status, hit.entry.headers, hit.entry.body,
        { "x-relay-cache": "HIT", age: String(Math.floor(hit.age / 1000)) });
    }
    if (hit) staleEntry = hit;
    cacheMisses += 1;
    // Client known-dead: serve stale now instead of a 45s timeout first.
    if (staleEntry && (!lastClientAt || Date.now() - lastClientAt >= CLIENT_ALIVE_MS)) {
      cacheStale += 1;
      return sendBuffer(req, res, staleEntry.entry.status, staleEntry.entry.headers, staleEntry.entry.body,
        { "x-relay-cache": "STALE", age: String(Math.floor(staleEntry.age / 1000)) });
    }
  }

  // Client known-dead: fail fast with 503 instead of hanging 45s.
  const clientDead = waiters.length === 0 &&
    (!lastClientAt || Date.now() - lastClientAt >= CLIENT_ALIVE_MS) &&
    Date.now() - startedAt > Number(process.env.RELAY_DEAD_GRACE_MS || 60000);
  const upstreamRoutable = MCP_UPSTREAM && (u.pathname === "/mcp" || u.pathname.startsWith("/mcp/"));
  if (clientDead && !staleEntry && !upstreamRoutable)
    return json(req, res, 503, { ok: false, error: "relay offline — VM client not connected" },
      { "retry-after": "10" });

  if (queue.length >= MAX_QUEUE || pending.size >= MAX_PENDING) {
    if (staleEntry) {
      cacheStale += 1;
      return sendBuffer(req, res, staleEntry.entry.status, staleEntry.entry.headers, staleEntry.entry.body,
        { "x-relay-cache": "STALE", age: String(Math.floor(staleEntry.age / 1000)) });
    }
    return json(req, res, 503, { ok: false, error: "relay busy" }, { "retry-after": "5" });
  }

  bucket.concurrent += 1;
  let released = false;
  const release = () => { if (!released) { released = true; bucket.concurrent = Math.max(0, bucket.concurrent - 1); } };
  res.on("finish", release);
  res.on("close", release);

  // Request coalescing: simultaneous misses for one cacheable GET share a
  // single mailbox job instead of stampeding the tunnel.
  if (key && inflightCache.has(key)) {
    const group = inflightCache.get(key);
    const waiter = { req, res, timer: null };
    waiter.timer = setTimeout(() => {
      const i = group.waiters.indexOf(waiter);
      if (i >= 0) group.waiters.splice(i, 1);
      if (group.staleEntry && !res.writableEnded) {
        cacheStale += 1;
        return sendBuffer(req, res, group.staleEntry.entry.status,
          group.staleEntry.entry.headers, group.staleEntry.entry.body,
          { "x-relay-cache": "STALE" });
      }
      json(req, res, 504, { ok: false, error: "relay timeout — VM client offline or slow" });
    }, PUBLIC_WAIT_MS);
    group.waiters.push(waiter);
    return;
  }

  if (key) inflightCache.set(key, { waiters: [], staleEntry });
  return readBody(req, MAX_BODY, (buf, tooBig) => {
    if (tooBig || !buf) {
      if (key && inflightCache.has(key)) {
        const group = inflightCache.get(key);
        inflightCache.delete(key);
        for (const w of group.waiters) {
          clearTimeout(w.timer);
          json(w.req, w.res, 502, { ok: false, error: "relay upstream error" });
        }
      }
      return json(req, res, 413, { ok: false, error: "body too large" });
    }
    const answerAll = (status, headers, body) => {
      if (key && rule) cachePut(key, rule, status, headers, body);
      sendBuffer(req, res, status, headers, body, key ? { "x-relay-cache": "MISS" } : undefined);
      if (key && inflightCache.has(key)) {
        const group = inflightCache.get(key);
        inflightCache.delete(key);
        for (const w of group.waiters) {
          clearTimeout(w.timer);
          sendBuffer(w.req, w.res, status, headers, body, { "x-relay-cache": "COALESCED" });
        }
      }
    };
    const queueMailbox = () => {
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (HOP_HEADERS.has(k)) continue;
      headers[k] = v;
    }
    headers["x-forwarded-for"] = ip;
    headers["x-forwarded-proto"] = "https";
    const job = {
      id: rid(), method: req.method, path: req.url,
      headers, bodyB64: buf.toString("base64"),
    };
    const timer = setTimeout(() => {
      pending.delete(job.id);
      delivered.delete(job.id);
      const qi = queue.findIndex((j) => j.id === job.id);
      if (qi >= 0) queue.splice(qi, 1);
      jobsTimedOut += 1;
      if (key && inflightCache.has(key)) {
        const group = inflightCache.get(key);
        inflightCache.delete(key);
        for (const w of group.waiters) {
          clearTimeout(w.timer);
          if (group.staleEntry && !w.res.writableEnded) {
            cacheStale += 1;
            sendBuffer(w.req, w.res, group.staleEntry.entry.status,
              group.staleEntry.entry.headers, group.staleEntry.entry.body,
              { "x-relay-cache": "STALE" });
          } else {
            json(w.req, w.res, 504, { ok: false, error: "relay timeout — VM client offline or slow" });
          }
        }
      }
      if (staleEntry && !res.writableEnded) {
        cacheStale += 1;
        return sendBuffer(req, res, staleEntry.entry.status, staleEntry.entry.headers, staleEntry.entry.body,
          { "x-relay-cache": "STALE", age: String(Math.floor(staleEntry.age / 1000)) });
      }
      json(req, res, 504, { ok: false, error: "relay timeout — VM client offline or slow" });
    }, PUBLIC_WAIT_MS);
    pending.set(job.id, { req, res, timer, cacheKey: key, cacheRule: rule });
    if (!deliver(job)) queue.push(job);
    };
    if (upstreamRoutable) {
      const fwdHeaders = {};
      for (const h of ["content-type", "authorization", "accept", "x-api-key",
                       "mcp-session-id", "mcp-protocol-version", "user-agent"])
        if (req.headers[h]) fwdHeaders[h] = req.headers[h];
      if (!["GET", "HEAD"].includes(req.method)) fwdHeaders["content-length"] = buf.length;
      const target = new URL(MCP_UPSTREAM + req.url);
      const lib = target.protocol === "https:" ? require("https") : require("http");
      const upReq = lib.request(target, { method: req.method, headers: fwdHeaders, timeout: 30000 }, (up) => {
        const chunks = [];
        up.on("data", c => chunks.push(c));
        up.on("end", () => {
          jobsDone += 1;
          answerAll(up.statusCode, sanitizeHeaders(up.headers), Buffer.concat(chunks));
        });
      });
      upReq.on("timeout", () => upReq.destroy(new Error("upstream timeout")));
      upReq.on("error", () => queueMailbox());
      if (!["GET", "HEAD"].includes(req.method)) upReq.write(buf);
      upReq.end();
      return;
    }
    queueMailbox();
  });
}

server.headersTimeout = 15000;
server.requestTimeout = 120000;
server.keepAliveTimeout = 65000;
server.on("connection",s=>{s.setNoDelay(true);s.setKeepAlive(true,30000)});
server.maxRequestsPerSocket = 1000;

if (mcpEmbed && typeof mcpEmbed.init === 'function') mcpEmbed.init()
  .then((mode) => { mcpStateMode = mode; console.log("mcp embed ready, state=" + mode); setTimeout(prewarm,500); setInterval(prewarm,240000).unref(); })
  .catch((e) => { mcpStateMode = "failed: " + String(e.message).slice(0,160); console.error("mcp embed init failed, mailbox fallback:", e.message); });
if (mcpEmbed && typeof mcpEmbed.init !== 'function') mcpStateMode = 'file';
// Cold-killer: prewarm RPC cache at boot + refresh every 4m so first real
// user never pays embed compute; external pings (hook + GH Actions) stop
// Render spin-down. Self-requests go through full cache path.
function prewarm(){const bodies=[
 {jsonrpc:"2.0",id:1,method:"tools/list"},
 {jsonrpc:"2.0",id:1,method:"prompts/list",params:{}},
 {jsonrpc:"2.0",id:1,method:"tools/call",params:{name:"search_prompts",arguments:{query:"resume",limit:5}}},
 {jsonrpc:"2.0",id:1,method:"ping"}];
 bodies.forEach((b,i)=>setTimeout(()=>{const d=JSON.stringify(b);
  const r=http.request({host:"127.0.0.1",port:PORT,path:"/mcp",method:"POST",
   headers:{"content-type":"application/json","content-length":Buffer.byteLength(d),"x-prewarm":"1"}},
   res=>{res.resume()});r.on("error",()=>{});r.end(d)},i*250))}
server.listen(PORT, () => {
  console.log("francobase-relay v" + VERSION + " listening on " + PORT +
    " (token " + (TOKEN ? "set" : "MISSING — VM leg fail-closed") + ")");
});
