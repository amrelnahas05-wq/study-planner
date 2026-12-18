'use strict';
/* Cross-device sync endpoint for the Study Planner.
 *
 * One key per sync code. The browser owns the merge; this function is a small,
 * guarded key/value store with an optimistic-concurrency check so two devices
 * writing at the same moment cannot silently overwrite each other.
 *
 * Talks to the store over plain RESP on a TCP/TLS socket using only Node
 * built-ins, because the project only has REDIS_URL (a redis:// or rediss://
 * connection string). No npm dependencies, no build step.
 *
 *   GET  /api/sync with Authorization: Bearer <code> -> { v, t, d } or 404
 *   POST /api/sync with Authorization: Bearer <code>, body { ts, base, d }
 *        -> { v, t, d } or 409 { error:'conflict', v, t, d }
 */

const net = require('net');
const tls = require('tls');

const CODE_RE = /^[A-Za-z0-9_-]{20,128}$/;
const MAX_BODY = 2 * 1024 * 1024;      // request body ceiling (bytes)
const MAX_VALUE = 1900 * 1024;         // stored record ceiling (bytes)
const CONNECT_TIMEOUT_MS = 5000;
const CMD_TIMEOUT_MS = 5000;
const TOTAL_TIMEOUT_MS = 8500;         // stays inside the function's time limit
const KEY_PREFIX = 'study-planner:sync:';

/* Keeps the version bump and the write in one round trip. Uses only GET/SET/INCR
   so it works on any RESP server that allows scripting. Returns {1,newVersion}
   on success, {0,currentValue} when the caller's base is stale. */
const CAS_LUA = [
  "local cur=redis.call('GET',KEYS[2])",
  "if (not cur) or cur==ARGV[1] then",
  "  redis.call('SET',KEYS[1],ARGV[2])",
  "  redis.call('INCR',KEYS[2])",
  "  return {1,redis.call('GET',KEYS[2])}",
  "end",
  "return {0,redis.call('GET',KEYS[1])}"
].join(' ');

class StoreError extends Error {
  constructor(code, detail) {
    super(code);
    this.code = code;
    this.detail = detail || '';
  }
}

/* ---------- RESP ---------- */

const CRLF = Buffer.from('\r\n');

function encodeCommand(args) {
  const parts = [Buffer.from('*' + args.length + '\r\n')];
  for (let i = 0; i < args.length; i++) {
    const raw = args[i];
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(String(raw), 'utf8');
    parts.push(Buffer.from('$' + buf.length + '\r\n'), buf, CRLF);
  }
  return Buffer.concat(parts);
}

/* Parses one reply starting at `off`. Returns null when the buffer holds only
   part of it, otherwise { value } or { error } plus the offset just past it. */
function parseReply(buf, off) {
  if (off >= buf.length) return null;
  const type = buf[off];
  const lineEnd = buf.indexOf(CRLF, off + 1);
  if (lineEnd < 0) return null;
  const line = buf.toString('utf8', off + 1, lineEnd);
  const after = lineEnd + 2;
  switch (type) {
    case 43: // +simple string
      return { value: line, next: after };
    case 45: // -error
      return { error: line, next: after };
    case 58: // :integer
      return { value: Number(line), next: after };
    case 36: { // $bulk string
      const len = Number(line);
      if (!Number.isFinite(len)) return { error: 'bad bulk length', next: after };
      if (len < 0) return { value: null, next: after };
      if (buf.length < after + len + 2) return null;
      return { value: buf.toString('utf8', after, after + len), next: after + len + 2 };
    }
    case 42: { // *array
      const n = Number(line);
      if (!Number.isFinite(n)) return { error: 'bad array length', next: after };
      if (n < 0) return { value: null, next: after };
      const items = [];
      let p = after;
      for (let i = 0; i < n; i++) {
        const r = parseReply(buf, p);
        if (!r) return null;
        if (r.error !== undefined) return { error: r.error, next: r.next };
        items.push(r.value);
        p = r.next;
      }
      return { value: items, next: p };
    }
    default:
      return { error: 'unexpected reply type', next: after };
  }
}

function createClient(socket) {
  let buf = Buffer.alloc(0);
  const queue = [];
  let failed = null;

  const fail = (err) => {
    if (failed) return;
    failed = err;
    while (queue.length) queue.shift().reject(err);
    try { socket.destroy(); } catch (e) { /* already gone */ }
  };

  socket.on('data', (chunk) => {
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
    for (;;) {
      const r = parseReply(buf, 0);
      if (!r) break;
      buf = buf.subarray(r.next);
      const job = queue.shift();
      if (!job) break;
      if (r.error !== undefined) job.reject(new StoreError('redis_error', r.error));
      else job.resolve(r.value);
    }
  });
  socket.on('error', (e) => fail(new StoreError('unreachable', e && e.code)));
  socket.on('timeout', () => fail(new StoreError('timeout')));
  socket.on('close', () => fail(new StoreError('unreachable', 'closed')));

  return {
    cmd(args) {
      if (failed) return Promise.reject(failed);
      return new Promise((resolve, reject) => {
        queue.push({ resolve, reject });
        socket.write(encodeCommand(args));
      });
    },
    close() {
      try { socket.end(); } catch (e) { /* ignore */ }
      setTimeout(() => { try { socket.destroy(); } catch (e) { /* ignore */ } }, 20).unref();
    }
  };
}

function parseRedisUrl(raw) {
  const text = String(raw || '').trim();
  if (!text) return null;
  let u;
  try { u = new URL(text); } catch (e) { return null; }
  if (u.protocol !== 'redis:' && u.protocol !== 'rediss:') return null;
  if (!u.hostname) return null;
  let password = '';
  let username = '';
  try {
    password = u.password ? decodeURIComponent(u.password) : '';
    username = u.username ? decodeURIComponent(u.username) : '';
  } catch (e) {
    password = u.password || '';
    username = u.username || '';
  }
  const dbPart = String(u.pathname || '').replace(/^\//, '');
  const db = /^\d+$/.test(dbPart) ? Number(dbPart) : 0;
  return {
    tls: u.protocol === 'rediss:',
    host: u.hostname,
    port: Number(u.port) || 6379,
    username,
    password,
    db
  };
}

function openSocket(target, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = target.tls
      ? tls.connect({ host: target.host, port: target.port, servername: target.host })
      : net.connect({ host: target.host, port: target.port });
    const timer = setTimeout(() => done(new StoreError('timeout', 'connect')), timeoutMs);
    function done(err) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        try { socket.destroy(); } catch (e) { /* ignore */ }
        reject(err);
      } else {
        socket.setNoDelay(true);
        socket.setTimeout(CMD_TIMEOUT_MS);
        resolve(socket);
      }
    }
    socket.once(target.tls ? 'secureConnect' : 'connect', () => done(null));
    socket.once('error', (e) => done(new StoreError('unreachable', e && e.code)));
  });
}

async function withStore(fn) {
  const target = parseRedisUrl(process.env.REDIS_URL);
  if (!target) throw new StoreError('not_configured');
  const socket = await openSocket(target, CONNECT_TIMEOUT_MS);
  const client = createClient(socket);
  try {
    if (target.password) {
      await client.cmd(target.username ? ['AUTH', target.username, target.password] : ['AUTH', target.password]);
    }
    if (target.db) await client.cmd(['SELECT', String(target.db)]);
    return await fn(client);
  } finally {
    client.close();
  }
}

function withDeadline(promise) {
  let timer;
  const guard = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new StoreError('timeout')), TOTAL_TIMEOUT_MS);
  });
  return Promise.race([promise, guard]).finally(() => clearTimeout(timer));
}

/* ---------- record helpers ---------- */

function decodeRecord(raw) {
  if (raw == null) return null;
  let parsed;
  try { parsed = JSON.parse(raw); } catch (e) { throw new StoreError('corrupt'); }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new StoreError('corrupt');
  const d = parsed.d;
  if (!d || typeof d !== 'object' || Array.isArray(d)) throw new StoreError('corrupt');
  return { t: Number(parsed.t) || 0, d };
}

async function readRecord(client, dataKey, versionKey) {
  const [raw, ver] = await Promise.all([
    client.cmd(['GET', dataKey]),
    client.cmd(['GET', versionKey])
  ]);
  const rec = decodeRecord(raw);
  return {
    v: Number(ver) || 0,
    t: rec ? rec.t : 0,
    d: rec ? rec.d : null
  };
}

async function writeRecord(client, dataKey, versionKey, base, ts, payload) {
  const stored = JSON.stringify({ t: ts, d: payload });
  if (Buffer.byteLength(stored, 'utf8') > MAX_VALUE) throw new StoreError('too_large');

  let scripted = true;
  let reply;
  try {
    reply = await client.cmd(['EVAL', CAS_LUA, '2', dataKey, versionKey, String(base), stored]);
  } catch (e) {
    if (e instanceof StoreError && e.code === 'redis_error') scripted = false;
    else throw e;
  }

  if (scripted) {
    if (!Array.isArray(reply) || reply.length < 2) throw new StoreError('redis_error', 'bad eval reply');
    if (Number(reply[0]) === 1) return { ok: true, v: Number(reply[1]) || base + 1, t: ts, d: payload };
    const current = decodeRecord(reply[1]);
    const curVer = Number(await client.cmd(['GET', versionKey])) || 0;
    return { ok: false, current: { v: curVer, t: current ? current.t : 0, d: current ? current.d : null } };
  }

  // Store without scripting support: same check, two round trips.
  const curVer = Number(await client.cmd(['GET', versionKey])) || 0;
  if (curVer !== Number(base)) {
    const current = await readRecord(client, dataKey, versionKey);
    return { ok: false, current };
  }
  await client.cmd(['SET', dataKey, stored]);
  const next = Number(await client.cmd(['INCR', versionKey])) || curVer + 1;
  return { ok: true, v: next, t: ts, d: payload };
}

/* ---------- http plumbing ---------- */

function send(res, status, body) {
  const text = JSON.stringify(body);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.end(text);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    if (req.body !== undefined && req.body !== null) {
      if (Buffer.isBuffer(req.body)) return resolve(req.body);
      if (typeof req.body === 'string') return resolve(Buffer.from(req.body, 'utf8'));
      return resolve(Buffer.from(JSON.stringify(req.body), 'utf8'));
    }
    const chunks = [];
    let size = 0;
    let done = false;
    req.on('data', (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > limit) {
        done = true;
        reject(new StoreError('too_large'));
        if (typeof req.resume === 'function') req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (done) return;
      done = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      if (done) return;
      done = true;
      reject(err);
    });
  });
}

function sameOrigin(req) {
  const headers = (req && req.headers) || {};
  const origin = headers.origin;
  // No Origin header at all: a same-origin request or a non-browser client.
  if (!origin) return true;
  // "null" comes from file:// and sandboxed frames; treat it as cross-site.
  if (origin === 'null') return false;
  let host = '';
  try { host = new URL(origin).host; } catch (e) { return false; }
  const own = String(headers['x-forwarded-host'] || headers.host || '').split(',')[0].trim();
  return !!own && host === own;
}

function statusFor(code) {
  switch (code) {
    case 'bad_code':
    case 'bad_request':
      return 400;
    case 'too_large':
      return 413;
    case 'not_configured':
      return 503;
    case 'corrupt':
      return 502;
    case 'unreachable':
    case 'timeout':
    case 'redis_error':
      return 503;
    default:
      return 500;
  }
}

function publicError(code) {
  switch (code) {
    case 'bad_code': return 'That sync code is not valid.';
    case 'bad_request': return 'The request could not be read.';
    case 'too_large': return 'That is too much data to sync at once.';
    case 'not_configured': return 'Sync storage is not connected to this project.';
    case 'corrupt': return 'The stored copy could not be read.';
    case 'unreachable':
    case 'timeout':
    case 'redis_error':
      return 'Sync storage is not reachable right now.';
    default: return 'Sync failed.';
  }
}

/* ---------- handler ---------- */

module.exports = async function handler(req, res) {
  // Set before every branch so every response, including errors, is uncacheable.
  res.setHeader('Cache-Control', 'no-store');
  const method = String(req.method || 'GET').toUpperCase();

  if (method !== 'GET' && method !== 'POST') {
    res.setHeader('Allow', 'GET, POST');
    return send(res, 405, { error: 'method_not_allowed', message: 'Use GET or POST.' });
  }

  // Same-origin only: no CORS headers, and a cross-site browser request is refused.
  if (!sameOrigin(req)) {
    return send(res, 403, { error: 'forbidden_origin', message: 'This endpoint only answers its own site.' });
  }

  const headers = req.headers || {};
  const authorization = headers.authorization;
  let code = '';
  if (typeof authorization === 'string' && authorization.length) {
    const match = /^Bearer ([A-Za-z0-9_-]{20,128})$/i.exec(authorization);
    if (match) code = match[1];
  } else {
    const supplied = headers['x-sync-code'];
    if (typeof supplied === 'string') code = supplied;
  }
  if (!CODE_RE.test(code)) {
    return send(res, 401, { error: 'unauthorized', message: 'A valid sync code is required.' });
  }

  const dataKey = KEY_PREFIX + code;
  const versionKey = KEY_PREFIX + code + ':v';

  try {
    if (method === 'GET') {
      const rec = await withDeadline(withStore((client) => readRecord(client, dataKey, versionKey)));
      if (!rec.d) return send(res, 404, { error: 'not_found', message: 'No record for this code yet.' });
      return send(res, 200, { v: rec.v, t: rec.t, d: rec.d });
    }

    const declared = Number(req.headers && req.headers['content-length']);
    if (Number.isFinite(declared) && declared > MAX_BODY) {
      return send(res, 413, { error: 'too_large', message: publicError('too_large') });
    }

    let raw;
    try {
      raw = await readBody(req, MAX_BODY);
    } catch (err) {
      if (err instanceof StoreError && err.code === 'too_large') {
        return send(res, 413, { error: 'too_large', message: publicError('too_large') });
      }
      return send(res, 400, { error: 'bad_request', message: publicError('bad_request') });
    }
    if (raw.length > MAX_BODY) {
      return send(res, 413, { error: 'too_large', message: publicError('too_large') });
    }

    let body;
    try {
      body = JSON.parse(raw.toString('utf8') || 'null');
    } catch (e) {
      return send(res, 400, { error: 'bad_request', message: 'The body must be JSON.' });
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      return send(res, 400, { error: 'bad_request', message: 'The body must be a JSON object.' });
    }
    const data = body.d;
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return send(res, 400, { error: 'bad_request', message: 'The body needs a "d" object.' });
    }
    if (data.subjects !== undefined && !Array.isArray(data.subjects)) {
      return send(res, 400, { error: 'bad_request', message: '"d.subjects" must be a list.' });
    }
    if (data.sessions !== undefined && !Array.isArray(data.sessions)) {
      return send(res, 400, { error: 'bad_request', message: '"d.sessions" must be a list.' });
    }
    const base = Number(body.base);
    if (!Number.isFinite(base) || base < 0) {
      return send(res, 400, { error: 'bad_request', message: '"base" must be a version number.' });
    }
    const ts = Number(body.ts);
    const stamp = Number.isFinite(ts) && ts > 0 ? Math.min(ts, Date.now() + 60000) : Date.now();

    const out = await withDeadline(withStore((client) => writeRecord(client, dataKey, versionKey, Math.round(base), stamp, data)));
    if (out.ok) return send(res, 200, { v: out.v, t: out.t, d: out.d });
    return send(res, 409, {
      error: 'conflict',
      message: 'Another device saved first.',
      v: out.current.v,
      t: out.current.t,
      d: out.current.d
    });
  } catch (err) {
    const code2 = err instanceof StoreError ? err.code : 'internal';
    // Never log the connection string, the password or the record itself.
    if (code2 === 'internal') console.error('sync: unexpected failure', (err && err.name) || 'Error');
    return send(res, statusFor(code2), { error: code2, message: publicError(code2) });
  }
};

module.exports.__internals = { parseRedisUrl, parseReply, encodeCommand, CAS_LUA };
