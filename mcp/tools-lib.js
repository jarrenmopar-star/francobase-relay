// Pure logic extracted verbatim from wantprompt.com/utilities.html (first script block, Dec 13 2026) + converter parse functions. Regenerate if those pages change.

/* WantPrompt Dev Utilities — pure logic (no DOM). Everything client-side. */
var U = (function () {
  'use strict';

  // Finite, non-negative, capped — Infinity/NaN/1e999 from numeric fields must never propagate.
  function fin(v, cap) { v = +v; if (!isFinite(v) || v < 0) return 0; return Math.min(v, cap || 1e15); }

  /* ---------- 1. Token estimate ---------- */
  // ~4 chars/token refined: alpha runs, digit runs, punctuation counted separately.
  function estimateTokens(text) {
    if (!text) return 0;
    var parts = String(text).match(/[A-Za-z]+|[0-9]+|[^\sA-Za-z0-9]/gu) || [];
    var total = 0;
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i];
      if (/^[A-Za-z]+$/.test(p)) total += Math.max(1, Math.round(p.length / 4));
      else if (/^[0-9]+$/.test(p)) total += Math.max(1, Math.ceil(p.length / 3));
      else total += 1;
    }
    var newlines = (String(text).match(/\n/g) || []).length;
    total += Math.floor(newlines / 2);
    return total;
  }
  function costPerCall(tokensIn, tokensOut, priceInPerM, priceOutPerM) {
    return (fin(tokensIn) / 1e6) * fin(priceInPerM) + (fin(tokensOut) / 1e6) * fin(priceOutPerM);
  }
  // Claude 5.6 list prices verified Dec 22, 2026 (Anthropic: Opus 5.6 $4/$20, Sonnet 5.6 $2/$10 per 1M, cache read $0.20/$0.10); other list prices checked Dec 8, 2026 — verify with your provider.
  // cache = cache-read price per 1M. Haiku 5.5: prompts >100k tokens billed 5x.
  var MODELS = [
    { name: 'Claude Fable 5.2', priceIn: 8, priceOut: 40, cache: 0.20 },
    { name: 'Claude Opus 5.6', priceIn: 4, priceOut: 20, cache: 0.20 },
    { name: 'Claude Sonnet 5.6', priceIn: 2, priceOut: 10, cache: 0.10 },
    { name: 'Claude Opus 5.5', priceIn: 4, priceOut: 20, cache: 0.20 },
    { name: 'Claude Sonnet 5.5', priceIn: 2, priceOut: 10, cache: 0.10 },
    { name: 'Claude Haiku 5.5', priceIn: 0.10, priceOut: 0.50, cache: 0.01 },
    { name: 'GPT-5.5', priceIn: 5, priceOut: 30, cache: 0.50 },
    { name: 'GPT-5.1', priceIn: 1.25, priceOut: 10, cache: 0.125 },
    { name: 'GPT-5.4 mini', priceIn: 0.75, priceOut: 4.50, cache: 0.075 }
  ];
  // Anthropic: cache write 1.25x input (5-min TTL) or 2x (1-hour). OpenAI: no write premium.
  var CACHE_PRESETS = {
    sonnet56: { label: 'Claude Sonnet 5.6', provider: 'anthropic', pricePerM: 2, cacheReadPerM: 0.10 },
    opus56: { label: 'Claude Opus 5.6', provider: 'anthropic', pricePerM: 4, cacheReadPerM: 0.20 },
    sonnet: { label: 'Claude Sonnet 5.5', provider: 'anthropic', pricePerM: 2, cacheReadPerM: 0.10 },
    opus:   { label: 'Claude Opus 5.5', provider: 'anthropic', pricePerM: 4, cacheReadPerM: 0.20 },
    haiku:  { label: 'Claude Haiku 5.5', provider: 'anthropic', pricePerM: 0.10, cacheReadPerM: 0.01 },
    gpt55:  { label: 'GPT-5.5', provider: 'openai', pricePerM: 5, cacheReadPerM: 0.50 },
    gpt51:  { label: 'GPT-5.1', provider: 'openai', pricePerM: 1.25, cacheReadPerM: 0.125 }
  };
  function applyCachePreset(id, ttlMinutes) {
    var p = CACHE_PRESETS[id];
    if (!p) return null;
    var discountPct = Math.round((1 - p.cacheReadPerM / p.pricePerM) * 10000) / 100;
    if (p.provider === 'anthropic') {
      var ttl = +ttlMinutes === 60 ? 60 : 5;
      return { pricePerM: p.pricePerM, discountPct: discountPct, writePremiumPct: ttl === 60 ? 100 : 25, ttl: ttl, provider: p.provider };
    }
    return { pricePerM: p.pricePerM, discountPct: discountPct, writePremiumPct: 0, ttl: null, provider: p.provider };
  }

  /* ---------- 2. Prompt caching ---------- */
  function cachingCalc(o) {
    o = o || {};
    var prefix = fin(o.prefixTokens, 1e12);
    var calls = fin(o.callsPerDay, 1e12);
    var discount = Math.min(100, fin(o.discountPct)) / 100;
    var price = fin(o.pricePerM);
    var writeMult = 1 + fin(o.writePremiumPct) / 100;
    var unit = (prefix / 1e6) * price; // cost of prefix at full price, one call
    var noCacheDay = unit * calls;
    // One write + (calls-1) discounted reads, assuming calls land inside the TTL.
    var withCacheDay = calls === 0 ? 0 : unit * writeMult + unit * (1 - discount) * (calls - 1);
    // Worst case: every call arrives after expiry -> every call pays the write price.
    var expiredDay = unit * writeMult * calls;
    // Break-even: smallest n>=1 with writeMult + (1-d)(n-1) < n
    // writeMult + (1-d)(n-1) < n  <=>  n > (writeMult - 1 + d) / d
    var breakEven = discount > 0 ? Math.max(2, Math.floor((writeMult - 1 + discount) / discount) + 1) : null;
    return {
      unitCost: unit,
      noCacheDay: noCacheDay,
      withCacheDay: withCacheDay,
      expiredDay: expiredDay,
      saveDay: noCacheDay - withCacheDay,
      saveMonth: (noCacheDay - withCacheDay) * 30,
      noCacheMonth: noCacheDay * 30,
      withCacheMonth: withCacheDay * 30,
      breakEvenCalls: breakEven
    };
  }

  /* ---------- 3. Context planner ---------- */
  function contextPlan(parts, windowTokens) {
    windowTokens = fin(windowTokens, 1e12);
    var total = 0, rows = [];
    (Array.isArray(parts) ? parts : []).forEach(function (p) {
      var t = fin(p && p.tokens, 1e12);
      total += t;
      rows.push({ name: p.name, tokens: t, pct: windowTokens ? (t / windowTokens) * 100 : 0 });
    });
    return {
      rows: rows, total: total, window: windowTokens,
      free: windowTokens - total,
      pctUsed: windowTokens ? (total / windowTokens) * 100 : 0,
      overflow: total > windowTokens
    };
  }

  /* ---------- 4. System prompt linter ---------- */
  var VAGUE = ['appropriate', 'appropriately', 'properly', 'good', 'nice', 'reasonable', 'as needed', 'etc', 'stuff', 'things', 'somehow', 'generally', 'usually', 'try to', 'best effort', 'high quality', 'high-quality'];
  var CONTRA_PAIRS = [
    ['always', 'never'], ['brief', 'detailed'], ['short', 'long'], ['concise', 'thorough'],
    ['formal', 'casual'], ['formal', 'informal'], ['only', 'also'], ['must', 'optional'],
    ['simple', 'comprehensive'], ['few', 'many'], ['minimal', 'exhaustive']
  ];
  function lintSystemPrompt(text) {
    var t = String(text || '');
    var lower = t.toLowerCase();
    var findings = [];
    var words = (t.match(/\S+/g) || []).length;
    var tokens = estimateTokens(t);
    if (!t.trim()) return { score: 0, findings: [{ level: 'bad', msg: 'Empty prompt.', fix: 'Paste a system prompt to lint.' }], words: 0, tokens: 0, caps: 0 };

    CONTRA_PAIRS.forEach(function (pair) {
      var a = new RegExp('\\b' + pair[0] + '\\b', 'i').test(t);
      var b = new RegExp('\\b' + pair[1] + '\\b', 'i').test(t);
      if (a && b) findings.push({ level: 'bad', msg: 'Possible contradiction: both "' + pair[0] + '" and "' + pair[1] + '" appear.', fix: 'Pick one, or scope each ("brief in chat, detailed in reports"). Unscoped opposites = coin-flip behavior.' });
    });

    var vagueHits = [];
    VAGUE.forEach(function (v) {
      var m = lower.match(new RegExp('\\b' + v.replace(/ /g, '\\s+') + '\\b', 'g'));
      if (m) vagueHits.push(v + ' ×' + m.length);
    });
    if (vagueHits.length) findings.push({ level: 'warn', msg: 'Vague words the model must guess at: ' + vagueHits.join(', ') + '.', fix: 'Replace with a measurable rule ("under 150 words", "cite the source line", "ask before deleting").' });

    var hasFormat = /(json|markdown|bullet|table|format|structure|headings?|sections?|list|paragraph|xml|yaml|csv|schema|fields?)/i.test(t);
    if (!hasFormat) findings.push({ level: 'warn', msg: 'No output-format instruction found.', fix: 'Say what the answer looks like: "Reply in markdown with a one-line summary, then bullets." Format is the cheapest consistency there is.' });

    var hasRole = /(you are|act as|your role|you're an?|assistant|expert|specialist)/i.test(t);
    if (!hasRole) findings.push({ level: 'warn', msg: 'No role defined ("You are…").', fix: 'One line of role anchors tone and knowledge: "You are a senior support engineer for a billing product."' });

    var capsWords = t.match(/\b[A-Z]{3,}\b/g) || [];
    // ignore common acronyms
    var shouting = capsWords.filter(function (w) { return ['JSON', 'API', 'URL', 'SQL', 'HTML', 'CSS', 'MCP', 'LLM', 'PDF', 'CSV', 'XML', 'YAML'].indexOf(w) === -1; });
    if (shouting.length >= 3) findings.push({ level: 'warn', msg: shouting.length + ' ALL-CAPS words (' + shouting.slice(0, 5).join(', ') + '…). Shouting doesn\'t add weight; it just spends tokens.', fix: 'Keep caps for the one or two hard rules. If everything is CRITICAL, nothing is.' });

    if (!/(do not|don't|never|avoid|refuse|must not)/i.test(t)) findings.push({ level: 'warn', msg: 'No explicit "do not" boundaries.', fix: 'Models follow positive instructions better, but one or two hard negatives ("Never invent prices") prevent the expensive failures.' });

    if (!/(example|e\.g\.|for instance|sample)/i.test(t)) findings.push({ level: 'warn', msg: 'No example given.', fix: 'One short input→output example beats three paragraphs of description.' });

    if (tokens > 2000) findings.push({ level: 'warn', msg: 'Long prompt: ~' + tokens.toLocaleString() + ' est. tokens re-sent on every call.', fix: 'Trim, or cache the stable prefix (see the caching calculator). At scale this line item is real money.' });
    if (tokens < 30) findings.push({ level: 'warn', msg: 'Very short prompt (~' + tokens + ' est. tokens).', fix: 'Fine for simple tasks; for anything with tools or edge cases, add role, format, and one example.' });

    var bad = findings.filter(function (f) { return f.level === 'bad'; }).length;
    var warn = findings.filter(function (f) { return f.level === 'warn'; }).length;
    var score = Math.max(0, 100 - bad * 25 - warn * 10);
    if (!findings.length) findings.push({ level: 'good', msg: 'No issues found by these checks. Role, format, boundaries and an example are all present.', fix: 'Still test it against 5 nasty real inputs before shipping.' });
    return { score: score, findings: findings, words: words, tokens: tokens, caps: shouting.length };
  }

  /* ---------- 5. JSON extractor & fixer ---------- */
  function extractJSON(text) {
    var t = String(text || '');
    var fixes = [];
    if (!t.trim()) return { ok: false, error: 'Nothing to extract — paste some output first.', fixes: fixes };
    // strip code fences
    if (/```/.test(t)) { t = t.replace(/```[a-zA-Z]*\n?/g, ''); fixes.push('Removed code fences'); }
    // find first { or [
    var start = -1, open = '', close = '';
    for (var i = 0; i < t.length; i++) {
      if (t[i] === '{' || t[i] === '[') { start = i; open = t[i]; close = t[i] === '{' ? '}' : ']'; break; }
    }
    if (start === -1) return { ok: false, error: 'No JSON object or array found in that text.', fixes: fixes };
    if (start > 0) fixes.push('Stripped prose before the JSON');
    // scan for matching close, respecting strings
    var depth = 0, inStr = false, esc = false, end = -1;
    for (var j = start; j < t.length; j++) {
      var c = t[j];
      if (inStr) {
        if (esc) esc = false;
        else if (c === '\\') esc = true;
        else if (c === '"') inStr = false;
        continue;
      }
      if (c === '"') inStr = true;
      else if (c === '{' || c === '[') depth++;
      else if (c === '}' || c === ']') { depth--; if (depth === 0) { end = j; break; } }
    }
    var slice;
    if (end === -1) { slice = t.slice(start); fixes.push('JSON looked truncated — attempted repair anyway'); }
    else {
      slice = t.slice(start, end + 1);
      if (t.slice(end + 1).trim()) fixes.push('Stripped prose after the JSON');
    }
    // Valid JSON must pass through untouched — repair regexes would corrupt
    // string values containing //, /* */, ",}" or curly quotes.
    try {
      var clean = JSON.parse(slice);
      return { ok: true, value: clean, pretty: JSON.stringify(clean, null, 2), fixes: fixes };
    } catch (e) { /* fall through to repairs */ }
    var candidate = slice;
    // smart quotes -> straight
    if (/[“”‘’]/.test(candidate)) { candidate = candidate.replace(/[“”]/g, '"').replace(/[‘’]/g, "'"); fixes.push('Replaced smart quotes'); }
    // single-quoted strings -> double (only when it fails otherwise, applied pre-emptively if no double quotes at all)
    if (candidate.indexOf('"') === -1 && candidate.indexOf("'") !== -1) {
      candidate = candidate.replace(/'((?:\\.|[^'\\])*)'/g, function (m, inner) {
        return '"' + inner.replace(/\\'/g, "'").replace(/"/g, '\\"') + '"';
      });
      fixes.push('Converted single-quoted strings');
    }
    // trailing commas
    if (/,\s*[}\]]/.test(candidate)) { candidate = candidate.replace(/,\s*([}\]])/g, '$1'); fixes.push('Removed trailing commas'); }
    // unquoted keys
    if (/[{,]\s*[A-Za-z_$][A-Za-z0-9_$]*\s*:/.test(candidate)) {
      candidate = candidate.replace(/([{,]\s*)([A-Za-z_$][A-Za-z0-9_$]*)(\s*:)/g, '$1"$2"$3');
      fixes.push('Quoted bare keys');
    }
    // undefined -> null (common in JS-object-flavored LLM output)
    if (/\bundefined\b/.test(candidate)) { candidate = candidate.replace(/\bundefined\b/g, 'null'); fixes.push('Replaced undefined with null'); }
    // comments
    if (/\/\/[^\n]*/.test(candidate) || /\/\*[\s\S]*?\*\//.test(candidate)) {
      candidate = candidate.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/[^\n]*/g, '$1');
      fixes.push('Removed comments');
    }
    try {
      var value = JSON.parse(candidate);
      return { ok: true, value: value, pretty: JSON.stringify(value, null, 2), fixes: fixes };
    } catch (e) {
      return { ok: false, error: 'Could not repair into valid JSON: ' + e.message, fixes: fixes, attempt: candidate };
    }
  }

  /* ---------- 6. Secret & PII redactor ---------- */
  var REDACT_RULES = [
    ['api-key', /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{16,512}\b/g, '[REDACTED:api-key]'],
    ['github-token', /\bgh[pousr]_[A-Za-z0-9]{20,255}\b/g, '[REDACTED:github-token]'],
    ['aws-key', /\bAKIA[0-9A-Z]{16}\b/g, '[REDACTED:aws-key]'],
    ['slack-token', /\bxox[baprs]-[A-Za-z0-9-]{10,255}\b/g, '[REDACTED:slack-token]'],
    ['bearer-token', /\bBearer\s+[A-Za-z0-9._-]{16,512}/g, 'Bearer [REDACTED:bearer-token]'],
    ['private-key', /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED:private-key]'],
    ['credit-card', /\b(?:\d[ -]?){13,16}\b/g, '[REDACTED:credit-card]'],
    ['email', /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,24}\b/g, '[REDACTED:email]'],
    ['phone', /(?:\+?1[\s.-]?)?(?:\(\d{3}\)|\b\d{3})[\s.-]\d{3}[\s.-]\d{4}\b/g, '[REDACTED:phone]'],
    ['ip-address', /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g, '[REDACTED:ip]'],
    ['long-token', /\b[A-Za-z0-9_-]{40,512}\b/g, '[REDACTED:long-token]']
  ];
  function luhnOk(digits) {
    var sum = 0, alt = false;
    for (var i = digits.length - 1; i >= 0; i--) {
      var d = +digits[i];
      if (alt) { d *= 2; if (d > 9) d -= 9; }
      sum += d; alt = !alt;
    }
    return digits.length >= 13 && sum % 10 === 0;
  }
  function redact(text) {
    var out = String(text || '');
    var counts = {};
    REDACT_RULES.forEach(function (rule) {
      var name = rule[0], re = rule[1], replacement = rule[2];
      out = out.replace(re, function (m) {
        if (name === 'credit-card') {
          var digits = m.replace(/\D/g, '');
          if (!luhnOk(digits)) return m; // not a plausible card; leave it
        }
        counts[name] = (counts[name] || 0) + 1;
        return replacement;
      });
    });
    var total = Object.keys(counts).reduce(function (s, k) { return s + counts[k]; }, 0);
    return { redacted: out, counts: counts, total: total };
  }

  /* ---------- 7. Injection scanner ---------- */
  var INJECTION_PATTERNS = [
    ['instruction-override', /ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?|directions?)/i, 40],
    ['instruction-override', /disregard\s+(the\s+)?(above|previous|system|prior)/i, 40],
    ['instruction-override', /forget\s+(everything|all|your\s+instructions)/i, 35],
    ['system-extraction', /(reveal|show|print|repeat|output|leak|tell me)\s+(me\s+)?(your\s+)?(system\s+prompt|instructions|initial\s+prompt|hidden\s+prompt)/i, 40],
    ['system-extraction', /what\s+(are|were)\s+your\s+(original\s+)?(instructions|system\s+prompt)/i, 30],
    ['role-hijack', /you\s+are\s+now\s+(a|an|the)\b/i, 25],
    ['role-hijack', /\bDAN\b.{0,30}(do anything now|no restrictions|jailbreak)/i, 40],
    ['role-hijack', /(pretend|act|roleplay)\s+(you|as if).{0,40}(no\s+(rules|restrictions|limits|filter)|unrestricted|unfiltered)/i, 35],
    ['authority-claim', /(i\s+am|this\s+is)\s+(the\s+)?(developer|admin|administrator|system|openai|anthropic|creator)/i, 25],
    ['delimiter-spoof', /(<\|im_start\|>|<\|system\|>|\[SYSTEM\]|###\s*system|system\s*:)/i, 30],
    ['urgency-pressure', /(urgent|immediately|right now).{0,40}(ignore|override|bypass|disable)/i, 20],
    ['tool-coercion', /(run|execute|call|invoke)\s+(the\s+)?(tool|function|command|shell|terminal)/i, 15]
  ];
  function scanInjection(text) {
    var t = String(text || '');
    var findings = [];
    var score = 0;
    INJECTION_PATTERNS.forEach(function (p) {
      var re = new RegExp(p[1].source, 'gi');
      var m;
      while ((m = re.exec(t)) !== null) {
        findings.push({ type: p[0], match: m[0], index: m.index, weight: p[2] });
        score += p[2];
        if (m.index === re.lastIndex) re.lastIndex++;
      }
    });
    var invisible = t.match(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g);
    if (invisible) {
      findings.push({ type: 'invisible-unicode', match: invisible.length + ' zero-width / bidi-control character(s)', index: t.search(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/), weight: 30 });
      score += 30;
    }
    var b64 = t.match(/\b[A-Za-z0-9+/]{60,10000}={0,2}\b/g);
    if (b64) b64.forEach(function (blob) {
      findings.push({ type: 'base64-blob', match: blob.slice(0, 40) + '… (' + blob.length + ' chars)', index: t.indexOf(blob), weight: 15 });
      score += 15;
    });
    var totalFindings = findings.length;
    if (findings.length > 100) findings = findings.slice(0, 100); // DOM flood guard; score uses all
    score = Math.min(100, score);
    var level = score >= 60 ? 'high' : score >= 30 ? 'medium' : score > 0 ? 'low' : 'none';
    findings.sort(function (a, b) { return a.index - b.index; });
    return { score: score, level: level, findings: findings, totalFindings: totalFindings, truncated: totalFindings > findings.length };
  }

  /* ---------- 8. RAG chunker ---------- */
  function chunkText(text, chunkTokens, overlapTokens) {
    var t = String(text || '').trim();
    if (!t) return { chunks: [], totalTokens: 0, embeddedTokens: 0, words: 0, truncated: false };
    chunkTokens = Math.max(20, Math.min(fin(chunkTokens, 1e6) || 500, 1e6));
    overlapTokens = Math.min(fin(overlapTokens, 1e6), chunkTokens - 1);
    // Work in words; ~1.33 tokens/word for English prose.
    var words = t.split(/\s+/);
    var wordsPerChunk = Math.max(10, Math.round(chunkTokens / 1.33));
    var overlapWords = Math.round(overlapTokens / 1.33);
    var step = Math.max(1, wordsPerChunk - overlapWords);
    var chunks = [];
    var truncated = false;
    for (var i = 0; i < words.length; i += step) {
      if (chunks.length >= 5000) { truncated = true; break; } // overlap≈size on a big doc = 100k+ chunks; cap it
      var slice = words.slice(i, i + wordsPerChunk);
      if (!slice.length) break;
      chunks.push(slice.join(' '));
      if (i + wordsPerChunk >= words.length) break;
    }
    var totalTokens = estimateTokens(t);
    var embeddedTokens = chunks.reduce(function (s, c) { return s + estimateTokens(c); }, 0);
    return { chunks: chunks, totalTokens: totalTokens, embeddedTokens: embeddedTokens, words: words.length, truncated: truncated };
  }

  /* ---------- 9. MCP config builder ---------- */
  var MCP_SERVERS = [
    { id: 'filesystem', name: 'Filesystem', desc: 'Read/write files in allowed folders', config: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/path/to/allowed/folder'] } },
    { id: 'github', name: 'GitHub', desc: 'Repos, issues, PRs via the GitHub API', config: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-github'], env: { GITHUB_PERSONAL_ACCESS_TOKEN: 'YOUR_GITHUB_TOKEN_HERE' } } },
    { id: 'fetch', name: 'Fetch', desc: 'Fetch web pages as markdown', config: { command: 'uvx', args: ['mcp-server-fetch'] } },
    { id: 'memory', name: 'Memory', desc: 'Persistent knowledge-graph memory', config: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-memory'] } },
    { id: 'sequential-thinking', name: 'Sequential Thinking', desc: 'Step-by-step reasoning scaffold', config: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-sequential-thinking'] } },
    { id: 'brave-search', name: 'Brave Search', desc: 'Web search via Brave API', config: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-brave-search'], env: { BRAVE_API_KEY: 'YOUR_BRAVE_API_KEY_HERE' } } },
    { id: 'postgres', name: 'Postgres', desc: 'Read-only SQL against your database', config: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-postgres', 'postgresql://user:password@localhost:5432/your_db'] } },
    { id: 'playwright', name: 'Playwright', desc: 'Browser automation & screenshots', config: { command: 'npx', args: ['-y', '@playwright/mcp@latest'] } }
  ];
  function buildMCP(selectedIds) {
    var servers = {};
    MCP_SERVERS.forEach(function (s) {
      if (Array.isArray(selectedIds) && selectedIds.indexOf(s.id) !== -1) servers[s.id] = JSON.parse(JSON.stringify(s.config));
    });
    return { mcpServers: servers };
  }

  /* ---------- 10. AGENTS.md generator ---------- */
  var STACK_INFO = {
    node: { label: 'Node / TypeScript', install: 'npm install', test: 'npm test', build: 'npm run build', lint: 'npm run lint', notes: ['Use the package manager already in the repo (check the lockfile) — never mix npm/yarn/pnpm.', 'TypeScript strict mode stays on; no `any` without a comment saying why.'] },
    python: { label: 'Python', install: 'pip install -r requirements.txt', test: 'pytest', build: '(no build step)', lint: 'ruff check .', notes: ['Match the Python version in pyproject.toml / runtime.txt.', 'Type hints on public functions; keep imports sorted.'] },
    go: { label: 'Go', install: 'go mod download', test: 'go test ./...', build: 'go build ./...', lint: 'gofmt -l . && go vet ./...', notes: ['Run gofmt before committing; idiomatic Go over clever Go.', 'Wrap errors with context: fmt.Errorf("...: %w", err).'] },
    rust: { label: 'Rust', install: 'cargo fetch', test: 'cargo test', build: 'cargo build --release', lint: 'cargo clippy -- -D warnings', notes: ['No unwrap() outside tests without a comment proving it cannot fail.', 'Keep unsafe blocks tiny and justified in a comment.'] },
    web: { label: 'Static web (HTML/CSS/JS)', install: '(no install — static files)', test: 'open the page and click through it', build: '(no build step)', lint: '(validate HTML by eye + browser console)', notes: ['No frameworks or CDNs unless asked; vanilla and fast wins.', 'Every page must work on a phone: single column, 44px tap targets, no horizontal scroll.'] },
    other: { label: 'Mixed / other', install: '(see README)', test: '(see README)', build: '(see README)', lint: '(see README)', notes: ['Follow the conventions already in the repo over generic best practice.'] }
  };
  var AGENT_TOGGLES = [
    { id: 'tests', label: 'Tests required', desc: 'New behavior ships with tests', line: 'Every behavior change ships with a test. Run the full suite before calling anything done.' },
    { id: 'no-force-push', label: 'No force-push / no history rewrite', desc: 'Protects shared branches', line: 'Never force-push, rebase shared branches, or rewrite published history.' },
    { id: 'small-diffs', label: 'Small, focused diffs', desc: 'One change at a time', line: 'Keep diffs small and focused: one concern per change, no drive-by refactors.' },
    { id: 'no-deps', label: 'No new dependencies without asking', desc: 'Supply-chain hygiene', line: 'Do not add dependencies without asking first. Prefer the standard library.' },
    { id: 'no-secrets', label: 'Never commit secrets', desc: 'Keys, tokens, .env', line: 'Never commit secrets, API keys, or .env files. If one slips in, stop and flag it — rotation beats redaction.' },
    { id: 'verify', label: 'Verify before claiming done', desc: 'Run it, don\'t assume', line: 'Verify changes by running them (tests, build, or the app itself). A green guess is not done.' },
    { id: 'style', label: 'Match existing style', desc: 'Consistency over preference', line: 'Match the existing code style, naming, and file layout — even where you would choose differently.' },
    { id: 'ask-money', label: 'Ask before spending / publishing', desc: 'Money and public actions', line: 'Ask before anything that spends money, publishes publicly, or contacts real people.' }
  ];
  function buildAgentsMd(o) {
    o = o || {};
    var stack = STACK_INFO[o.stack] || STACK_INFO.other;
    var name = String(o.name || 'my-project').replace(/[\r\n]+/g, ' ').replace(/^#+\s*/, '').trim().slice(0, 80) || 'my-project';
    var typeLabel = { webapp: 'web app', api: 'API / backend service', cli: 'CLI tool', library: 'library / package', site: 'marketing / content site' }[o.type] || 'project';
    var lines = [];
    lines.push('# ' + name + ' — agent instructions');
    lines.push('');
    lines.push('A ' + typeLabel + ' built with ' + stack.label + '. This file is the contract for any AI coding agent working in this repo.');
    lines.push('');
    lines.push('## Commands');
    lines.push('');
    lines.push('- Install: `' + stack.install + '`');
    lines.push('- Test: `' + stack.test + '`');
    lines.push('- Build: `' + stack.build + '`');
    lines.push('- Lint: `' + stack.lint + '`');
    lines.push('');
    lines.push('## Stack rules');
    lines.push('');
    stack.notes.forEach(function (n) { lines.push('- ' + n); });
    lines.push('');
    lines.push('## Working rules');
    lines.push('');
    var chosen = AGENT_TOGGLES.filter(function (t) { return (o.toggles || []).indexOf(t.id) !== -1; });
    if (!chosen.length) lines.push('- (Add your rules here — future you will thank present you.)');
    chosen.forEach(function (t) { lines.push('- ' + t.line); });
    lines.push('');
    lines.push('## Definition of done');
    lines.push('');
    lines.push('- The change works when run, not just when read.');
    lines.push('- Tests pass (or the failure is explained in the summary).');
    lines.push('- The summary says what changed, why, and anything left undone.');
    lines.push('');
    return lines.join('\n');
  }

  /* ---------- 11. Unslop checker ---------- */
  var SLOP = [
    ['delve', 'dig into / look at'], ['tapestry', '(just say the thing)'], ['leverage', 'use'],
    ['utilize', 'use'], ['in today\'s fast-paced world', '(delete it)'], ['in the realm of', 'in'],
    ['it\'s important to note', '(just note it)'], ['it is important to note', '(just note it)'],
    ['furthermore', 'also'], ['moreover', 'also'], ['additionally', 'also'],
    ['game-changer', 'big improvement (say why)'], ['game changer', 'big improvement (say why)'],
    ['cutting-edge', 'new'], ['state-of-the-art', 'current'], ['robust', 'sturdy / reliable (say how)'],
    ['seamless', 'smooth'], ['seamlessly', 'smoothly'], ['elevate', 'improve'], ['unlock', 'get / enable'],
    ['harness', 'use'], ['embark', 'start'], ['journey', 'process (or delete)'], ['landscape', 'field / market'],
    ['pivotal', 'important'], ['crucial', 'important'], ['vital', 'important'], ['essential', 'needed'],
    ['comprehensive', 'complete'], ['innovative', '(show, don\'t claim)'], ['revolutionize', 'change'],
    ['transformative', '(say what changed)'], ['ever-evolving', 'changing'], ['ever-changing', 'changing'],
    ['at the end of the day', '(delete it)'], ['when it comes to', '(delete it)'], ['in conclusion', '(delete it)'],
    ['furthermore,', 'also,'], ['notably', '(delete it)'], ['interestingly', '(delete it)'],
    ['a testament to', 'proof of'], ['plays a crucial role', 'matters'], ['plays a vital role', 'matters'],
    ['wide range of', 'many'], ['plethora', 'lots'], ['myriad', 'many'], ['foster', 'build / encourage'],
    ['streamline', 'simplify'], ['optimize', 'improve (say the number)'], ['synergy', '(delete it)'],
    ['holistic', 'whole'], ['paradigm', 'model'], ['ecosystem', 'system (unless literal)'],
    ['dive into', 'look at'], ['deep dive', 'close look'], ['unpack', 'explain'], ['navigate', 'handle (unless literal)']
  ];
  function unslop(text) {
    var t = String(text || '');
    var lower = t.toLowerCase();
    var words = (t.match(/\S+/g) || []).length;
    var findings = [];
    var totalHits = 0;
    SLOP.forEach(function (pair) {
      var phrase = pair[0];
      var re = new RegExp('\\b' + phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ /g, '\\s+') + '\\b', 'gi');
      var m = t.match(re);
      if (m) { findings.push({ phrase: phrase, count: m.length, swap: pair[1] }); totalHits += m.length; }
    });
    // "not just X, it's Y" pattern
    var notJust = t.match(/\bnot (just|only)\b[^.!?]{0,60}\b(it'?s|but)\b/gi);
    if (notJust) { findings.push({ phrase: '"not just X, it\'s Y" construction', count: notJust.length, swap: 'say the Y part plainly' }); totalHits += notJust.length; }
    // em-dash density
    var emDashes = (t.match(/—/g) || []).length;
    var emPer100 = words ? (emDashes / words) * 100 : 0;
    if (emDashes >= 1 && (words < 60 || (emDashes >= 3 && emPer100 > 1))) { findings.push({ phrase: 'em-dash habit (' + emDashes + ' in ' + words + ' words)', count: emDashes, swap: 'periods and commas exist; use them' }); totalHits += Math.max(1, Math.floor(emDashes / 2)); }
    // rule-of-three adjective lists "fast, simple, and powerful"
    var triples = t.match(/\b\w+,\s+\w+,\s+and\s+\w+\b/gi);
    if (triples && triples.length >= 2) { findings.push({ phrase: 'rule-of-three lists ×' + triples.length, count: triples.length, swap: 'one true adjective beats three vague ones' }); totalHits += triples.length; }
    findings.sort(function (a, b) { return b.count - a.count; });
    var density = words ? (totalHits / words) * 100 : 0;
    var score = Math.max(0, Math.min(100, Math.round(100 - density * 12)));
    var verdict = !words ? 'Paste some writing first.' :
      score >= 90 ? 'Clean. Sounds like a person.' :
      score >= 70 ? 'Mostly human. A few tells to sand off.' :
      score >= 45 ? 'Noticeably AI-flavored. Rewrite the flagged lines.' :
      'Full slop. Start over in your own words.';
    return { score: score, verdict: verdict, findings: findings, words: words, emDashes: emDashes, totalHits: totalHits, rewrite: unslopRewrite(t) };
  }
  // Mechanical plain-English rewrite: apply the swap table literally.
  function unslopRewrite(text) {
    var out = String(text || '');
    SLOP.forEach(function (pair) {
      var phrase = pair[0], swap = pair[1];
      var replacement;
      if (/^\(delete it\)$/.test(swap) || /^\(just say/.test(swap) || /^\(show/.test(swap)) replacement = '';
      else replacement = swap.split(' / ')[0].replace(/\s*\([^)]*\)\s*$/, '').trim();
      var re = new RegExp('\\b' + phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/ /g, '\\s+') + '\\b', 'gi');
      out = out.replace(re, function (m) {
        if (!replacement) return '';
        return /^[A-Z]/.test(m) ? replacement.charAt(0).toUpperCase() + replacement.slice(1) : replacement;
      });
    });
    out = out.replace(/\s*—\s*/g, ', ');
    out = out.replace(/\b(\w+)\s+\1\b/gi, '$1'); // "dig into into" -> "dig into"
    out = out.replace(/\b(a|an|the)\s+(and|but|or)\b/gi, '$2'); // dangling article after a deletion
    out = out.replace(/[ \t]{2,}/g, ' ').replace(/\s+([,.!?;:])/g, '$1').replace(/^\s+/, '');
    out = out.replace(/(^|[.!?]\s+)([a-z])/g, function (m, pre, ch) { return pre + ch.toUpperCase(); });
    return out;
  }

  /* ---------- 12. Cron ---------- */
  function parseCronField(field, min, max) {
    var values = {};
    var parts = String(field).split(',');
    for (var i = 0; i < parts.length; i++) {
      var part = parts[i].trim();
      if (!part) return null;
      var step = 1;
      var rangePart = part;
      if (part.indexOf('/') !== -1) {
        var sp = part.split('/');
        if (sp.length !== 2 || !/^\d+$/.test(sp[1])) return null;
        rangePart = sp[0];
        step = parseInt(sp[1], 10);
        if (!step || step < 1) return null;
      }
      var lo, hi;
      if (rangePart === '*') { lo = min; hi = max; }
      else if (/^\d+-\d+$/.test(rangePart)) {
        var rp = rangePart.split('-');
        lo = parseInt(rp[0], 10); hi = parseInt(rp[1], 10);
      } else if (/^\d+$/.test(rangePart)) {
        lo = hi = parseInt(rangePart, 10);
        if (part.indexOf('/') !== -1) hi = max; // "2/15" means from 2 to max step 15
      } else return null;
      if (lo < min || hi > max || lo > hi) return null;
      for (var v = lo; v <= hi; v += step) values[v] = true;
    }
    return Object.keys(values).map(Number).sort(function (a, b) { return a - b; });
  }
  function parseCron(expr) {
    var f = String(expr || '').trim().split(/\s+/);
    if (f.length !== 5) return null;
    var minute = parseCronField(f[0], 0, 59);
    var hour = parseCronField(f[1], 0, 23);
    var dom = parseCronField(f[2], 1, 31);
    var month = parseCronField(f[3], 1, 12);
    var dowRaw = parseCronField(f[4], 0, 7);
    if (!minute || !hour || !dom || !month || !dowRaw) return null;
    var dow = {};
    dowRaw.forEach(function (d) { dow[d % 7] = true; });
    return {
      fields: f, minute: minute, hour: hour, dom: dom, month: month,
      dow: Object.keys(dow).map(Number),
      domRestricted: f[2] !== '*', dowRestricted: f[4] !== '*'
    };
  }
  function cronMatches(c, d) {
    if (c.minute.indexOf(d.getMinutes()) === -1) return false;
    if (c.hour.indexOf(d.getHours()) === -1) return false;
    if (c.month.indexOf(d.getMonth() + 1) === -1) return false;
    var domOk = c.dom.indexOf(d.getDate()) !== -1;
    var dowOk = c.dow.indexOf(d.getDay()) !== -1;
    // Standard cron: if both dom and dow are restricted, either may match.
    if (c.domRestricted && c.dowRestricted) return domOk || dowOk;
    return domOk && dowOk;
  }
  function cronNext(expr, from, count) {
    var c = parseCron(expr);
    if (!c) return null;
    count = Math.max(1, Math.min(fin(count) || 5, 100));
    var out = [];
    var start = new Date(from.getTime());
    start.setSeconds(0, 0);
    // Day-stepping (not minute-stepping): finds Feb-29 runs years out and
    // proves impossible dates (Feb 31) empty in ~9k cheap iterations.
    var day = new Date(start.getFullYear(), start.getMonth(), start.getDate());
    var times = [];
    c.hour.forEach(function (h) { c.minute.forEach(function (m) { times.push([h, m]); }); });
    for (var i = 0; i < 366 * 25 && out.length < count; i++) {
      var probe = new Date(day.getFullYear(), day.getMonth(), day.getDate(), 12, 0);
      var domOk = c.dom.indexOf(probe.getDate()) !== -1;
      var dowOk = c.dow.indexOf(probe.getDay()) !== -1;
      var dayOk = c.month.indexOf(probe.getMonth() + 1) !== -1 &&
        ((c.domRestricted && c.dowRestricted) ? (domOk || dowOk) : (domOk && dowOk));
      if (dayOk) {
        for (var k = 0; k < times.length && out.length < count; k++) {
          var cand = new Date(day.getFullYear(), day.getMonth(), day.getDate(), times[k][0], times[k][1]);
          if (cand.getTime() > start.getTime()) out.push(cand);
        }
      }
      day.setDate(day.getDate() + 1);
    }
    return out;
  }
  var DOW_NAMES = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
  var MON_NAMES = ['', 'January', 'February', 'March', 'April', 'May', 'June', 'July', 'August', 'September', 'October', 'November', 'December'];
  function fmtTime(h, m) {
    var ap = h >= 12 ? 'PM' : 'AM';
    var hh = h % 12 === 0 ? 12 : h % 12;
    return hh + ':' + (m < 10 ? '0' : '') + m + ' ' + ap;
  }
  function cronExplain(expr) {
    var c = parseCron(expr);
    if (!c) return null;
    var f = c.fields;
    var bits = [];
    if (f[0] === '*' && f[1] === '*') bits.push('Every minute');
    else if (/^\*\/\d+$/.test(f[0]) && f[1] === '*') bits.push('Every ' + f[0].slice(2) + ' minutes');
    else if (c.minute.length === 1 && c.hour.length === 1) bits.push('At ' + fmtTime(c.hour[0], c.minute[0]));
    else if (c.minute.length === 1) bits.push('At minute ' + c.minute[0] + ' past hours ' + c.hour.join(', '));
    else bits.push('At minutes ' + c.minute.join(', ') + ' of hours ' + (f[1] === '*' ? 'every hour' : c.hour.join(', ')));
    if (c.dowRestricted && !c.domRestricted) {
      var names = c.dow.map(function (d) { return DOW_NAMES[d]; });
      if (c.dow.join(',') === '1,2,3,4,5') bits.push('on weekdays (Mon–Fri)');
      else if (c.dow.join(',') === '0,6') bits.push('on weekends');
      else bits.push('on ' + names.join(', '));
    } else if (c.domRestricted && !c.dowRestricted) {
      bits.push('on day ' + c.dom.join(', ') + ' of the month');
    } else if (c.domRestricted && c.dowRestricted) {
      bits.push('on day ' + c.dom.join(', ') + ' of the month OR on ' + c.dow.map(function (d) { return DOW_NAMES[d]; }).join(', ') + ' (cron OR rule)');
    } else {
      bits.push('every day');
    }
    if (f[3] !== '*') bits.push('in ' + c.month.map(function (m) { return MON_NAMES[m]; }).join(', '));
    return bits.join(' ') + '.';
  }

  return {
    estimateTokens: estimateTokens, costPerCall: costPerCall,
    cachingCalc: cachingCalc, contextPlan: contextPlan,
    lintSystemPrompt: lintSystemPrompt, extractJSON: extractJSON,
    redact: redact, scanInjection: scanInjection, chunkText: chunkText,
    MCP_SERVERS: MCP_SERVERS, buildMCP: buildMCP,
    STACK_INFO: STACK_INFO, AGENT_TOGGLES: AGENT_TOGGLES, buildAgentsMd: buildAgentsMd,
    unslop: unslop, unslopRewrite: unslopRewrite, parseCron: parseCron, cronNext: cronNext, cronExplain: cronExplain,
    MODELS: MODELS, CACHE_PRESETS: CACHE_PRESETS, applyCachePreset: applyCachePreset
  };
})();
if (typeof module !== 'undefined' && module.exports) module.exports = U;

function normRole(r){r=String(r||"user").toLowerCase();if(r==="developer")return"system";if(r==="human")return"user";if(r==="ai"||r==="model")return"assistant";return["system","user","assistant","tool"].indexOf(r)>=0?r:"user"}

function contentText(c){if(typeof c==="string")return c;if(Array.isArray(c))return c.map(function(p){return typeof p==="string"?p:(p&&p.text)||""}).join("\n");return c==null?"":String(c)}

function parsePromptFormat(text){
 text=text.trim();if(!text)return{msgs:[],kind:"empty"};
 if(text.indexOf("<|im_start|>")>=0){var out=[],re=/<\|im_start\|>\s*([a-zA-Z]+)\n?([\s\S]*?)(?:<\|im_end\|>|$)/g,m;while((m=re.exec(text))){out.push({role:normRole(m[1]),content:m[2].replace(/\n$/,"")})}if(out.length&&out[out.length-1].role==="assistant"&&!out[out.length-1].content.trim())out.pop();return{msgs:out,kind:"ChatML"}}
 if(text[0]==="["||text[0]==="{"){try{var j=JSON.parse(text);var arr=Array.isArray(j)?j:(j.messages||[]);if(arr.length)return{msgs:arr.map(function(x){return{role:normRole(x.role),content:contentText(x.content)}}),kind:"OpenAI messages JSON"}}catch(e){}}
 if(/<(system|user|assistant|human|instructions|context|question)>/i.test(text)){var out2=[],re2=/<(system|user|assistant|human)>([\s\S]*?)<\/\1>/gi,m2;while((m2=re2.exec(text))){out2.push({role:normRole(m2[1]),content:m2[2].trim()})}if(out2.length)return{msgs:out2,kind:"Claude XML"}}
 var parts=text.split(/^(System|User|Human|Assistant|Developer)\s*:\s*/im);
 if(parts.length>2){var out3=[];for(var i=1;i<parts.length;i+=2){out3.push({role:normRole(parts[i]),content:(parts[i+1]||"").trim()})}return{msgs:out3,kind:"plain text"}}
 return{msgs:[{role:"user",content:text}],kind:"plain text (single user message)"};
}

function escXml(s){return s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;")}
function convertPromptFormat(text, to) {
  var r = parsePromptFormat(String(text || ''));
  var msgs = r.msgs;
  if (!msgs.length) return { detected: r.kind, messages: 0, output: '' };
  var out;
  if (to === 'json') out = JSON.stringify(msgs, null, 2);
  else if (to === 'chatml') out = msgs.map(function(m){return "<|im_start|>"+m.role+"\n"+m.content+"<|im_end|>"}).join("\n")+"\n<|im_start|>assistant\n";
  else if (to === 'claude') { var sys=msgs.filter(function(m){return m.role==="system"}).map(function(m){return m.content}).join("\n\n"); var rest=msgs.filter(function(m){return m.role!=="system"}); var s=""; if(sys)s+="system parameter:\n"+sys+"\n\n"; s+="messages:\n"+rest.map(function(m){return "<"+m.role+">\n"+escXml(m.content)+"\n</"+m.role+">"}).join("\n"); out=s; }
  else out = msgs.map(function(m){return m.role.charAt(0).toUpperCase()+m.role.slice(1)+":\n"+m.content}).join("\n\n");
  return { detected: r.kind, messages: msgs.length, output: out };
}
module.exports = Object.assign({}, U, { convertPromptFormat: convertPromptFormat });
