'use strict';
// Durable state for hosted MCP: Neon Postgres over its HTTP SQL API when
// NEON_DIRECT_URL is set; otherwise local files (VM fallback behavior).
// Docs: pro-keys {keys:[...]}, bounty [...], attest-seed {seed:hex}
const fs = require('fs');
const path = require('path');
const CONN = (process.env.FB_PG_HOST && process.env.FB_APP_DB_PASSWORD)
  ? 'postgresql://' + encodeURIComponent(process.env.FB_PG_USER || 'neondb_owner') + ':' +
    encodeURIComponent(process.env.FB_APP_DB_PASSWORD) + '@' + process.env.FB_PG_HOST + ':' +
    (process.env.FB_PG_PORT || '5432') + '/' + (process.env.FB_PG_DATABASE || 'neondb') + '?sslmode=require'
  : (process.env.NEON_DIRECT_URL || '');
const cache = {};
let ready = false;
async function sql(query, params) {
  // Neon HTTP SQL API lives on the pooler host; direct host 404s, and the
  // connection string in the header must name the pooler host too.
  const u = new URL(CONN);
  const first = u.hostname.split('.')[0];
  if (!first.endsWith('-pooler')) u.hostname = first + '-pooler' + u.hostname.slice(first.length);
  const host = u.hostname;
  const conn = u.toString();
  const r = await fetch(`https://${host}/sql`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Neon-Connection-String': conn },
    body: JSON.stringify({ query, params: params || [] }),
    signal: AbortSignal.timeout(15000),
  });
  if (!r.ok) throw new Error('neon sql ' + r.status + ' ' + (await r.text()).slice(0,200));
  return r.json();
}
async function init() {
  if (!CONN) { ready = true; return 'file'; }
  try { return await initNeon(); }
  catch (e) { console.error('neon state failed, file fallback:', e.message); ready = true; return 'file'; }
}
async function initNeon() {
  await sql('CREATE TABLE IF NOT EXISTS wp_mcp_state (k text PRIMARY KEY, v jsonb NOT NULL, updated_at timestamptz DEFAULT now())');
  const out = await sql('SELECT k, v FROM wp_mcp_state');
  for (const row of out.rows || []) cache[row.k] = row.v;
  ready = true;
  return 'neon';
}
function get(k, fallback) { return k in cache ? cache[k] : fallback; }
function set(k, v) {
  cache[k] = v;
  if (!CONN) return;
  sql('INSERT INTO wp_mcp_state(k,v,updated_at) VALUES($1,$2::jsonb,now()) ON CONFLICT(k) DO UPDATE SET v=$2::jsonb, updated_at=now()',
    [k, JSON.stringify(v)]).catch(e => console.error('state persist failed', k, e.message));
}
module.exports = { init, get, set, hosted: !!CONN, get ready() { return ready; } };
