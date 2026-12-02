'use strict';
/**
 * Golden Destiny 2D – server
 *  - REST:      POST /api/register, POST /api/login, POST /api/recover,
 *               GET /api/me, GET|PUT /api/save, GET /health
 *  - WebSocket: /ws  (create / join / st / chat / ping / leave)
 *  - Static:    serves ./public (put the game HTML there as index.html)
 *
 * Env: PORT, DATA_DIR, SECRET, ALLOWED_ORIGINS (comma list or *),
 *      MAX_LEVEL (default 9999), MAX_ROOM_PLAYERS (default 8)
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = +process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const PUBLIC_DIR = path.join(__dirname, 'public');
const ORIGINS = (process.env.ALLOWED_ORIGINS || '*').split(',').map(s => s.trim()).filter(Boolean);
const MAX_LEVEL = +process.env.MAX_LEVEL || 9999;
const MAX_ROOM_PLAYERS = +process.env.MAX_ROOM_PLAYERS || 8;
const MAX_SAVE_BYTES = 600 * 1024;
const TOKEN_TTL = 30 * 24 * 3600 * 1000;

/* ---------- storage (JSON file, atomic writes) ---------- */
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_FILE = path.join(DATA_DIR, 'db.json');
let db = { users: {}, saves: {} };
try { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (e) {}
db.users = db.users || {}; db.saves = db.saves || {};
let dirty = false;
const persist = () => { dirty = true; };
function flush() {
  if (!dirty) return;
  dirty = false;
  try {
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DB_FILE);
  } catch (e) { dirty = true; console.error('save failed', e.message); }
}
setInterval(flush, 2000).unref();
for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => { flush(); process.exit(0); });

const SECRET = (() => {
  if (process.env.SECRET) return process.env.SECRET;
  const f = path.join(DATA_DIR, 'secret.key');
  try { return fs.readFileSync(f, 'utf8'); } catch (e) {}
  const s = crypto.randomBytes(32).toString('hex');
  try { fs.writeFileSync(f, s); } catch (e2) {}
  return s;
})();

/* ---------- crypto helpers ---------- */
const hashPw = (pw, salt = crypto.randomBytes(16).toString('hex')) =>
  salt + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
function checkPw(pw, stored) {
  const [salt, h] = String(stored || '').split(':');
  if (!salt || !h) return false;
  const a = Buffer.from(h, 'hex'), b = crypto.scryptSync(pw, salt, 64);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function sign(user) {
  const p = Buffer.from(JSON.stringify({ u: user.name, v: user.tv | 0, exp: Date.now() + TOKEN_TTL })).toString('base64url');
  return p + '.' + crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
}
function verify(tok) {
  if (typeof tok !== 'string') return null;
  const [p, s] = tok.split('.');
  if (!p || !s) return null;
  const good = crypto.createHmac('sha256', SECRET).update(p).digest('base64url');
  if (s.length !== good.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(good))) return null;
  try {
    const d = JSON.parse(Buffer.from(p, 'base64url').toString());
    const u = db.users[d.u];
    if (!u || d.exp < Date.now() || (u.tv | 0) !== (d.v | 0)) return null;
    return u;
  } catch (e) { return null; }
}
const RC_ALPHA = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function recoveryCode() {
  const b = crypto.randomBytes(16);
  let s = '';
  for (let i = 0; i < 16; i++) { s += RC_ALPHA[b[i] % RC_ALPHA.length]; if (i % 4 === 3 && i < 15) s += '-'; }
  return s;
}

/* ---------- http helpers ---------- */
function cors(req, res) {
  const o = req.headers.origin;
  if (ORIGINS.includes('*')) res.setHeader('Access-Control-Allow-Origin', '*');
  else if (o && ORIGINS.includes(o)) { res.setHeader('Access-Control-Allow-Origin', o); res.setHeader('Vary', 'Origin'); }
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
  res.setHeader('Access-Control-Max-Age', '600');
}
const json = (res, code, obj) => {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
};
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let n = 0; const chunks = [];
    req.on('data', c => { n += c.length; if (n > limit) { reject(new Error('too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(JSON.parse(Buffer.concat(chunks).toString() || '{}')); } catch (e) { reject(new Error('bad json')); } });
    req.on('error', reject);
  });
}
const hits = new Map();
function limited(req, max = 20, windowMs = 60000) {
  const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const now = Date.now();
  let h = hits.get(ip);
  if (!h || h.reset < now) { h = { n: 0, reset: now + windowMs }; hits.set(ip, h); }
  return ++h.n > max;
}
setInterval(() => { const n = Date.now(); for (const [k, v] of hits) if (v.reset < n) hits.delete(k); }, 60000).unref();

const authUser = req => {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || '');
  return m ? verify(m[1]) : null;
};

/* ---------- save validation ---------- */
const BAD_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
function badKeys(o, depth) {
  if (depth > 14) return true;
  if (Array.isArray(o)) return o.some(v => v && typeof v === 'object' && badKeys(v, depth + 1));
  if (o && typeof o === 'object') {
    for (const k of Object.keys(o)) {
      if (BAD_KEYS.has(k)) return true;
      if (o[k] && typeof o[k] === 'object' && badKeys(o[k], depth + 1)) return true;
    }
  }
  return false;
}
/** Return an error string, or null if the save is acceptable. Extend with game-specific checks. */
function validateSave(d, prev) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return 'bad data';
  if (badKeys(d, 0)) return 'bad data';
  if (JSON.stringify(d).length > MAX_SAVE_BYTES) return 'save too large';
  if ('lv' in d && !(Number.isFinite(d.lv) && d.lv >= 1 && d.lv <= MAX_LEVEL)) return 'invalid level';
  if ('n' in d && (typeof d.n !== 'string' || d.n.length > 40)) return 'invalid name';
  return null;
}

/* ---------- REST ---------- */
async function api(req, res, url) {
  const route = req.method + ' ' + url.pathname;
  try {
    if (route === 'POST /api/register') {
      if (limited(req, 10)) return json(res, 429, { error: 'ลองใหม่ภายหลัง' });
      const b = await readBody(req, 4096);
      const username = String(b.username || '').trim().toLowerCase();
      const password = String(b.password || '');
      if (!/^[a-z0-9_]{3,16}$/.test(username)) return json(res, 400, { error: 'ชื่อผู้ใช้ต้องเป็น a-z 0-9 _ ยาว 3-16 ตัว' });
      if (password.length < 8 || password.length > 128) return json(res, 400, { error: 'รหัสผ่านต้องมีอย่างน้อย 8 ตัว' });
      if (db.users[username]) return json(res, 409, { error: 'ชื่อนี้ถูกใช้แล้ว' });
      const rc = recoveryCode();
      const user = { name: username, pw: hashPw(password), rc: hashPw(rc.replace(/-/g, '')), tv: 0, created: Date.now() };
      db.users[username] = user; persist();
      return json(res, 200, { token: sign(user), recoveryCode: rc });
    }
    if (route === 'POST /api/login') {
      if (limited(req, 20)) return json(res, 429, { error: 'ลองใหม่ภายหลัง' });
      const b = await readBody(req, 4096);
      const u = db.users[String(b.username || '').trim().toLowerCase()];
      if (!u || !checkPw(String(b.password || ''), u.pw)) return json(res, 401, { error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
      return json(res, 200, { token: sign(u) });
    }
    if (route === 'POST /api/recover') {
      if (limited(req, 8)) return json(res, 429, { error: 'ลองใหม่ภายหลัง' });
      const b = await readBody(req, 4096);
      const u = db.users[String(b.username || '').trim().toLowerCase()];
      const code = String(b.recoveryCode || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
      const np = String(b.newPassword || '');
      if (!u || !checkPw(code, u.rc)) return json(res, 401, { error: 'รหัสกู้คืนไม่ถูกต้อง' });
      if (np.length < 8 || np.length > 128) return json(res, 400, { error: 'รหัสผ่านต้องมีอย่างน้อย 8 ตัว' });
      u.pw = hashPw(np); u.tv = (u.tv | 0) + 1; persist(); // old tokens become invalid
      return json(res, 200, { token: sign(u) });
    }
    if (route === 'GET /api/me') {
      const u = authUser(req);
      return u ? json(res, 200, { username: u.name }) : json(res, 401, { error: 'unauthorized' });
    }
    if (route === 'GET /api/save') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'unauthorized' });
      const s = db.saves[u.name];
      return s ? json(res, 200, { data: s.data, updated: s.updated }) : json(res, 404, { error: 'no save' });
    }
    if (route === 'PUT /api/save') {
      const u = authUser(req);
      if (!u) return json(res, 401, { error: 'unauthorized' });
      if (limited(req, 120)) return json(res, 429, { error: 'too many saves' });
      const b = await readBody(req, MAX_SAVE_BYTES + 1024);
      const prev = db.saves[u.name];
      const err = validateSave(b.data, prev && prev.data);
      if (err) return json(res, 400, { error: err });
      db.saves[u.name] = { data: b.data, updated: Date.now() }; persist();
      return json(res, 200, { ok: true });
    }
    return json(res, 404, { error: 'not found' });
  } catch (e) {
    return json(res, e.message === 'too large' ? 413 : 400, { error: e.message });
  }
}

/* ---------- static files ---------- */
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png',
  '.webp': 'image/webp', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml', '.json': 'application/json', '.mp3': 'audio/mpeg', '.ogg': 'audio/ogg' };
function serveStatic(req, res, url) {
  let p = decodeURIComponent(url.pathname);
  if (p.endsWith('/')) p += 'index.html';
  const file = path.normalize(path.join(PUBLIC_DIR, p));
  if (!file.startsWith(PUBLIC_DIR + path.sep)) { res.writeHead(403); return res.end(); }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Not found'); }
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream' });
    res.end(buf);
  });
}

const server = http.createServer((req, res) => {
  cors(req, res);
  if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
  let url;
  try { url = new URL(req.url, 'http://x'); } catch (e) { res.writeHead(400); return res.end(); }
  if (url.pathname === '/health') return json(res, 200, { ok: true, rooms: rooms.size });
  if (url.pathname.startsWith('/api/')) return api(req, res, url);
  if (req.method === 'GET' || req.method === 'HEAD') return serveStatic(req, res, url);
  res.writeHead(405); res.end();
});

/* ---------- multiplayer rooms ---------- */
const ROOM_RE = /^[A-HJ-NP-Z2-9]{5}$/;
const rooms = new Map();   // code -> { code, players: Map(pid -> client) }
const byRid = new Map();   // rid  -> client (one connection per browser)
const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 4096 });

const send = (c, o) => { if (c.ws.readyState === 1) c.ws.send(JSON.stringify(o)); };
const bcast = (room, o, except) => { const s = JSON.stringify(o); for (const c of room.players.values()) if (c !== except && c.ws.readyState === 1) c.ws.send(s); };
const cleanText = (s, n) => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, n);
const num = (v, lo, hi) => { v = +v; return Number.isFinite(v) ? Math.max(lo, Math.min(hi, v)) : 0; };
const pub = c => ({ pid: c.pid, name: c.name, isl: c.isl, lv: c.lv, look: c.look });

function newCode() {
  for (let i = 0; i < 50; i++) {
    let s = '';
    for (let j = 0; j < 5; j++) s += RC_ALPHA[crypto.randomInt(RC_ALPHA.length)];
    if (!rooms.has(s)) return s;
  }
  return null;
}
function leave(c) {
  const room = c.room;
  c.room = null;
  if (byRid.get(c.rid) === c) byRid.delete(c.rid);
  if (!room) return;
  room.players.delete(c.pid);
  if (!room.players.size) rooms.delete(room.code);
  else bcast(room, { t: 'leave', pid: c.pid, name: c.name });
}
function enter(c, m, create) {
  if (c.room) return;
  const rid = /^[a-f0-9]{16}$/.test(m.rid || '') ? m.rid : null;
  if (!rid) return send(c, { t: 'err', msg: 'Bad client id' });
  let room;
  if (create) {
    const code = newCode();
    if (!code) return send(c, { t: 'err', msg: 'Server busy, try again' });
    room = { code, players: new Map() };
  } else {
    const code = String(m.room || '').toUpperCase();
    if (!ROOM_RE.test(code)) return send(c, { t: 'err', msg: 'Invalid room code' });
    room = rooms.get(code);
    if (!room) return send(c, { t: 'err', msg: 'Room not found' });
    if (room.players.size >= MAX_ROOM_PLAYERS) return send(c, { t: 'err', msg: 'Room is full' });
  }
  const old = byRid.get(rid);
  if (old && old !== c) { // same browser opened elsewhere: drop the old connection
    send(old, { t: 'err', msg: 'You joined from another tab or device' });
    leave(old);
    try { old.ws.close(); } catch (e) {}
  }
  const user = m.token ? verify(m.token) : null;
  c.rid = rid;
  c.user = user ? user.name : null;
  c.name = cleanText(m.name, 20) || c.user || 'Pirate';
  let look = {};
  try { if (m.look && typeof m.look === 'object' && !badKeys(m.look, 0) && JSON.stringify(m.look).length <= 1600) look = m.look; } catch (e) {}
  c.look = look; c.isl = 0; c.lv = 1;
  c.room = room;
  room.players.set(c.pid, c);
  rooms.set(room.code, room);
  byRid.set(rid, c);
  send(c, { t: 'joined', room: room.code, you: c.pid, players: [...room.players.values()].map(pub) });
  bcast(room, { t: 'join', player: pub(c) }, c);
}
function relayState(c, m) {
  const now = Date.now();
  if (!c.room || now - c.lastSt < 40) return;
  c.lastSt = now;
  const out = { t: 'st', pid: c.pid };
  // pass through extra fields added by weapon/fruit modules, bounded in size
  for (const k of Object.keys(m)) {
    if (k === 't' || k === 'pid' || BAD_KEYS.has(k)) continue;
    const v = m[k];
    if (v === null || ['number', 'string', 'boolean'].includes(typeof v) || (typeof v === 'object' && !badKeys(v, 0))) out[k] = v;
  }
  out.x = num(m.x, -1e5, 1e5); out.y = num(m.y, -1e5, 1e5);
  out.d = m.d < 0 ? -1 : 1;
  out.mhp = Math.max(1, num(m.mhp, 1, 1e12)); out.hp = num(m.hp, 0, out.mhp);
  out.pose = cleanText(m.pose, 64);
  out.fly = m.fly ? 1 : 0;
  out.isl = num(m.isl, 0, 999) | 0; out.lv = num(m.lv, 1, MAX_LEVEL) | 0;
  c.isl = out.isl; c.lv = out.lv;
  const s = JSON.stringify(out);
  if (s.length > 2000) return;
  for (const p of c.room.players.values()) if (p !== c && p.ws.readyState === 1) p.ws.send(s);
}

wss.on('connection', ws => {
  const c = { ws, pid: crypto.randomBytes(4).toString('hex'), rid: null, room: null, name: '', user: null,
    look: {}, isl: 0, lv: 1, last: Date.now(), lastSt: 0, lastChat: 0 };
  const joinTimer = setTimeout(() => { if (!c.room) ws.close(); }, 10000);
  ws.on('pong', () => { c.last = Date.now(); });
  ws.on('message', raw => {
    c.last = Date.now();
    let m;
    try { m = JSON.parse(raw.toString()); } catch (e) { return; }
    if (!m || typeof m !== 'object') return;
    switch (m.t) {
      case 'create': enter(c, m, true); break;
      case 'join': enter(c, m, false); break;
      case 'st': relayState(c, m); break;
      case 'chat': {
        const now = Date.now();
        const text = cleanText(m.text, 120);
        if (!c.room || !text || now - c.lastChat < 700) break;
        c.lastChat = now;
        bcast(c.room, { t: 'chat', pid: c.pid, name: c.name, text });
        break;
      }
      case 'ping': send(c, { t: 'pong' }); break;
      case 'leave': leave(c); break;
    }
  });
  const gone = () => { clearTimeout(joinTimer); leave(c); };
  ws.on('close', gone);
  ws.on('error', gone);
});

// keep connections alive through proxies, drop dead ones
setInterval(() => {
  const now = Date.now();
  for (const ws of wss.clients) { try { ws.ping(); } catch (e) {} }
  for (const room of rooms.values())
    for (const c of room.players.values()) if (now - c.last > 60000) c.ws.terminate();
}, 25000).unref();

server.listen(PORT, () => console.log('Golden Destiny server listening on :' + PORT));
