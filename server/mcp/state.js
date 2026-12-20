'use strict';
// Durable state for hosted MCP: Neon Postgres over its HTTP SQL API when a
// working connection is configured; otherwise local files (VM fallback).
// Docs: pro-keys {keys:[...]}, bounty [...], attest-seed {seed:hex}, user-prompts {namespaces:{}}
//
// Credential-source order matters: NEON_DIRECT_URL is the MCP state's own
// credential and is tried FIRST. FB_PG_* belong to FrancoBase and may point
// at a different database/password — they are only a fallback candidate.
// Previously FB_PG_* shadowed NEON_DIRECT_URL entirely, so a FrancoBase
// password that Neon rejects made state init fail auth even when a correct
// NEON_DIRECT_URL was set. Each candidate is tried in turn; only a candidate
// that actually answers SQL becomes the active connection.
//
// `hosted` is true ONLY after Neon init succeeds. Previously it was
// `!!CONN`, so on auth failure callers still read/wrote the (empty) Neon
// cache and never touched files — state silently vanished. Now a failed
// Neon init means hosted=false and callers use real file persistence.
const CANDIDATES = [];
if (process.env.NEON_DIRECT_URL) CANDIDATES.push({ label: 'NEON_DIRECT_URL', conn: process.env.NEON_DIRECT_URL });
if (process.env.FB_PG_HOST && process.env.FB_APP_DB_PASSWORD) {
  CANDIDATES.push({ label: 'FB_PG_*', conn: 'postgresql://' + encodeURIComponent(process.env.FB_PG_USER || 'neondb_owner') + ':' +
    encodeURIComponent(process.env.FB_APP_DB_PASSWORD) + '@' + process.env.FB_PG_HOST + ':' +
    (process.env.FB_PG_PORT || '5432') + '/' + (process.env.FB_PG_DATABASE || 'neondb') + '?sslmode=require' });
}
const cache = {};
let ready = false;
let mode = 'starting'; // 'neon' | 'file'
let activeConn = '';
async function sql(query, params, conn) {
  // Neon HTTP SQL API lives on the pooler host; direct host 404s, and the
  // connection string in the header must name the pooler host too.
  const u = new URL(conn || activeConn);
  const first = u.hostname.split('.')[0];
  if (!first.endsWith('-pooler')) u.hostname = first + '-pooler' + u.hostname.slice(first.length);
  const host = u.hostname;
  const connStr = u.toString();
  const r = await fetch(`https://${host}/sql`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Neon-Connection-String': connStr },
    body: JSON.stringify({ query, params: params || [] }),
    signal: AbortSignal.timeout(15000),
  });
  if (!r.ok) throw new Error('neon sql ' + r.status + ' ' + (await r.text()).slice(0, 200));
  return r.json();
}
async function init() {
  for (const cand of CANDIDATES) {
    try {
      await sql('CREATE TABLE IF NOT EXISTS wp_mcp_state (k text PRIMARY KEY, v jsonb NOT NULL, updated_at timestamptz DEFAULT now())', [], cand.conn);
      const out = await sql('SELECT k, v FROM wp_mcp_state', [], cand.conn);
      for (const row of out.rows || []) cache[row.k] = row.v;
      activeConn = cand.conn;
      mode = 'neon';
      ready = true;
      console.log('mcp state: neon via ' + cand.label);
      return 'neon';
    } catch (e) {
      console.error('mcp state: ' + cand.label + ' failed:', e.message);
    }
  }
  mode = 'file';
  ready = true;
  if (CANDIDATES.length) console.error('mcp state: all Neon candidates failed, file fallback (hosted=false)');
  return 'file';
}
function get(k, fallback) { return k in cache ? cache[k] : fallback; }
function set(k, v) {
  cache[k] = v;
  if (mode !== 'neon' || !activeConn) return;
  sql('INSERT INTO wp_mcp_state(k,v,updated_at) VALUES($1,$2::jsonb,now()) ON CONFLICT(k) DO UPDATE SET v=$2::jsonb, updated_at=now()',
    [k, JSON.stringify(v)]).catch(e => console.error('state persist failed', k, e.message));
}
module.exports = { init, get, set, get hosted() { return mode === 'neon'; }, get ready() { return ready; }, get mode() { return mode; } };
