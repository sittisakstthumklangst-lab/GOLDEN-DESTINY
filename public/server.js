'use strict';
/* Golden Destiny 2D - game server (accounts + cloud save + multiplayer rooms)
   Run:  npm install ws && node server.js        (PORT env var, default 8080)
   Put the game file next to this script as index.html - the server serves it and tells it to use this server.
   v113: also relays 'wfx' (weapon effects / M1 swings / boss syncs). v112: also relays 'dgf' (transformed-body sync: Seiryu Stage 1-4, Ox, Turtle, Phoenix). */
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { WebSocketServer } = require('ws');

const PORT = +process.env.PORT || 8080;
const DATA = process.env.DATA_DIR || path.join(__dirname, 'data');
const MAX_PLAYERS = +process.env.MAX_PLAYERS || 8;
const ROOM_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';        // same alphabet as the client's room-code check
const ROOM_RE = /^[A-HJ-NP-Z2-9]{5}$/;
fs.mkdirSync(DATA, { recursive: true });

/* ---------------- accounts + saves (JSON files) ---------------- */
const USERS_F = path.join(DATA, 'users.json');
let users = {}; try { users = JSON.parse(fs.readFileSync(USERS_F, 'utf8')); } catch (e) {}
let saveT = null;
const persist = () => { clearTimeout(saveT); saveT = setTimeout(() => { fs.writeFile(USERS_F + '.tmp', JSON.stringify(users), err => { if (!err) fs.rename(USERS_F + '.tmp', USERS_F, () => {}); }); }, 300); };
const tokens = new Map();                                      // token -> username
for (const u of Object.keys(users)) for (const t of users[u].tokens || []) tokens.set(t, u);
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const newToken = u => { const t = crypto.randomBytes(24).toString('hex'); tokens.set(t, u); (users[u].tokens = users[u].tokens || []).push(t); if (users[u].tokens.length > 5) tokens.delete(users[u].tokens.shift()); persist(); return t; };
const userOf = req => { const m = /^Bearer (\w+)$/.exec(req.headers.authorization || ''); return m && tokens.get(m[1]) || null; };

function cors(res) { res.setHeader('Access-Control-Allow-Origin', '*'); res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization'); res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,OPTIONS'); }
const json = (res, code, o) => { cors(res); res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(o)); };
function body(req, limit) { return new Promise((ok, no) => { let n = 0; const b = []; req.on('data', c => { n += c.length; if (n > limit) { no(new Error('big')); req.destroy(); } else b.push(c); }); req.on('end', () => { try { ok(JSON.parse(Buffer.concat(b).toString() || '{}')); } catch (e) { no(e); } }); req.on('error', no); }); }
const clientIp = req => String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
const attempts = new Map();                                    // ip -> [count, resetAt]  (login brute-force limit)
function limited(ip) { const now = Date.now(), a = attempts.get(ip); if (!a || a[1] < now) { attempts.set(ip, [1, now + 60000]); return false; } return ++a[0] > 20; }

async function api(req, res, url) {
  if (req.method === 'OPTIONS') { cors(res); res.writeHead(204); return res.end(); }
  try {
    if (url === '/api/register' && req.method === 'POST') {
      if (limited(clientIp(req))) return json(res, 429, { error: 'ลองใหม่ภายหลัง' });
      let { username, password } = await body(req, 2048); username = String(username || '').trim().toLowerCase();
      if (typeof username !== 'string' || !/^[a-z0-9_]{3,20}$/.test(username)) return json(res, 400, { error: 'ชื่อผู้ใช้ต้องเป็น a-z 0-9 _ ยาว 3-20 ตัว' });
      if (typeof password !== 'string' || password.length < 8 || password.length > 100) return json(res, 400, { error: 'รหัสผ่านต้องยาวอย่างน้อย 8 ตัว' });
      if (users[username]) return json(res, 409, { error: 'ชื่อผู้ใช้นี้ถูกใช้แล้ว' });
      const salt = crypto.randomBytes(16).toString('hex'), rec = crypto.randomBytes(8).toString('hex').toUpperCase().match(/.{4}/g).join('-');
      users[username] = { salt, hash: hashPw(password, salt), recovery: hashPw(rec, salt), tokens: [], save: null };
      return json(res, 200, { token: newToken(username), recoveryCode: rec });
    }
    if (url === '/api/login' && req.method === 'POST') {
      if (limited(clientIp(req))) return json(res, 429, { error: 'ลองใหม่ภายหลัง' });
      let { username, password } = await body(req, 2048); username = String(username || '').trim().toLowerCase(); const u = users[username];
      if (!u || typeof password !== 'string' || !crypto.timingSafeEqual(Buffer.from(hashPw(password, u.salt)), Buffer.from(u.hash))) return json(res, 401, { error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
      return json(res, 200, { token: newToken(username) });
    }
    const who = userOf(req);
    if (url === '/api/me') return who ? json(res, 200, { username: who }) : json(res, 401, { error: 'unauthorized' });
    if (url === '/api/save') {
      if (!who) return json(res, 401, { error: 'unauthorized' });
      if (req.method === 'GET') return users[who].save ? json(res, 200, { data: users[who].save }) : json(res, 404, { error: 'no save' });
      if (req.method === 'PUT') {
        const { data } = await body(req, 3e6);
        if (!data || typeof data !== 'object' || Array.isArray(data)) return json(res, 400, { error: 'bad save' });
        users[who].save = data; persist(); return json(res, 200, { ok: true });
      }
    }
    json(res, 404, { error: 'not found' });
  } catch (e) { console.error('api error', url, e && e.message); json(res, 400, { error: 'bad request' }); }
}

/* ---------------- static game page ---------------- */
const GAME = path.join(__dirname, 'index.html');
function page(req, res) {
  fs.readFile(GAME, 'utf8', (err, html) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain' }); return res.end('Put the game file next to server.js as index.html'); }
    const first = v => String(v || '').split(',')[0].trim();       // proxies may send "https,http" / "a.com,b.com"
    const proto = /^https?$/.test(first(req.headers['x-forwarded-proto'])) ? first(req.headers['x-forwarded-proto']) : 'http';
    const origin = proto + '://' + (first(req.headers['x-forwarded-host']) || req.headers.host);
    html = html.replace('<head>', '<head><script>window.GD_SERVER=' + JSON.stringify(origin) + '</script>');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }); res.end(html);
  });
}

const server = http.createServer((req, res) => {
  const url = req.url.split('?')[0];
  if (url.startsWith('/api/')) return api(req, res, url);
  if (url === '/health') { res.writeHead(200); return res.end('ok'); }
  if (url === '/' || url === '/index.html') return page(req, res);
  res.writeHead(404); res.end();
});

/* ---------------- multiplayer rooms ---------------- */
const rooms = new Map();                                       // code -> {code, players:Map(pid->p), hp:Map("isl|key"->[hp,mhp]), quickOk}
const byRid = new Map();                                       // identity -> p  (one live connection per account/device)
let pidSeq = 0;
const txt = (v, n) => String(v == null ? '' : v).replace(/[\u0000-\u001f<>]/g, '').trim().slice(0, n);
const send = (p, o) => { if (p.ws.readyState === 1) { try { p.ws.send(JSON.stringify(o)); } catch (e) {} } };
const toAll = (r, o, except, isl) => { for (const p of r.players.values()) if (p !== except && (isl === undefined || p.isl === isl)) send(p, o); };
const pub = p => ({ pid: p.pid, name: p.name, isl: p.isl, lv: p.lv, look: p.look });
function newCode() { for (;;) { let c = ''; for (let i = 0; i < 5; i++) c += ROOM_CHARS[crypto.randomInt(ROOM_CHARS.length)]; if (!rooms.has(c)) return c; } }

/* host of an island = the room creator while he is on that island, otherwise the oldest player there.
   Every player learns host + head-count of the island he is on. */
function hostOf(r, isl) {
  const c = r.players.get(r.creator); if (c && c.isl === isl) return c;
  return [...r.players.values()].filter(q => q.isl === isl).sort((a, b) => a.joined - b.joined)[0];
}
function announceHosts(r, only) {
  const isls = new Set([...r.players.values()].map(p => p.isl));
  for (const isl of isls) {
    if (only !== undefined && only !== isl) continue;
    const list = [...r.players.values()].filter(p => p.isl === isl), h = hostOf(r, isl), m = { t: 'host', isl, pid: h.pid, n: list.length };
    list.forEach(p => send(p, m));
  }
  for (const k of [...r.hp.keys()]) if (!isls.has(parseInt(k, 10))) r.hp.delete(k);   // island emptied -> its enemies reset
}
function leave(p, silent) {
  const r = p.room; if (!r) return; p.room = null; p.dgf = null;
  r.players.delete(p.pid); if (byRid.get(p.id) === p) byRid.delete(p.id);
  if (!silent) toAll(r, { t: 'leave', pid: p.pid, name: p.name });
  if (!r.players.size) { rooms.delete(r.code); return; }
  if (r.creator === p.pid) r.creator = [...r.players.values()].sort((a, b) => a.joined - b.joined)[0].pid;   // host migration
  announceHosts(r);
}
function enter(p, r) {
  p.room = r; p.joined = Date.now() + (++pidSeq) / 1e6; r.players.set(p.pid, p); if (!r.creator || !r.players.has(r.creator)) r.creator = p.pid;
  send(p, { t: 'joined', room: r.code, you: p.pid, players: [...r.players.values()].map(pub) });
  toAll(r, { t: 'join', player: pub(p) }, p); announceHosts(r);
  /* tell the newcomer who is currently transformed (Seiryu Stage 3 / 4), so he sees the dragons without waiting for the next heartbeat */
  for (const q of r.players.values()) if (q !== p && q.dgf && (q.dgf.f || q.dgf.ff)) { const o = { t: 'dgf', pid: q.pid, f: q.dgf.f, tf: q.dgf.tf, dc: q.dgf.dc }; if (q.dgf.ff) o.ff = q.dgf.ff; send(p, o); }
}
const fin = (v, lo, hi, d) => { v = +v; return isFinite(v) ? Math.max(lo, Math.min(hi, v)) : d; };

function onMsg(p, m) {
  const now = Date.now(); if (now - p.win > 1000) { p.win = now; p.cnt = 0; } if (++p.cnt > 120) return;      // flood guard
  const r = p.room;
  switch (m.t) {
    case 'create': case 'join': case 'quick': {
      if (r) return send(p, { t: 'err', msg: 'Already in a room' });
      p.name = txt(m.name, 16) || 'Player'; p.look = m.look && typeof m.look === 'object' ? m.look : {};
      const rid = /^[a-f0-9]{16}$/.test(m.rid || '') ? m.rid : null;
      let id = rid ? 'd:' + rid : 'c:' + p.pid;
      if (m.token) { const u = tokens.get(String(m.token)); if (u) id = 'u:' + u; }
      const old = byRid.get(id);
      if (old && old !== p) { send(old, { t: 'err', msg: 'You joined from another tab or device' }); leave(old, false); try { old.ws.close(); } catch (e) {} }
      p.id = id;
      let room;
      if (m.t === 'create') { room = { code: newCode(), players: new Map(), hp: new Map() }; rooms.set(room.code, room); }
      else if (m.t === 'quick') { room = [...rooms.values()].filter(x => x.players.size < MAX_PLAYERS).sort((a, b) => b.players.size - a.players.size)[0]; if (!room) { room = { code: newCode(), players: new Map(), hp: new Map() }; rooms.set(room.code, room); } }
      else { const c = txt(m.room, 5).toUpperCase(); if (!ROOM_RE.test(c) || !rooms.has(c)) return send(p, { t: 'err', msg: 'Room not found' }); room = rooms.get(c); }
      if (room.players.size >= MAX_PLAYERS) return send(p, { t: 'err', msg: 'Room is full' });
      byRid.set(id, p); enter(p, room); return;
    }
    case 'leave': return leave(p, false);
    case 'ping': return send(p, { t: 'pong' });
  }
  if (!r) return;
  switch (m.t) {
    case 'chat': { const text = txt(m.text, 120); if (text) toAll(r, { t: 'chat', pid: p.pid, name: p.name, text }); return; }
    case 'st': {
      const isl = fin(m.isl, 0, 999, 0) | 0, lv = fin(m.lv, 0, 99999, 0) | 0, moved = isl !== p.isl; p.isl = isl; p.lv = lv;
      toAll(r, { t: 'st', pid: p.pid, x: fin(m.x, -1e6, 1e6, 0), y: fin(m.y, -1e6, 1e6, 0), d: m.d < 0 ? -1 : 1, hp: fin(m.hp, 0, 1e12, 0), mhp: fin(m.mhp, 1, 1e12, 1), pose: txt(m.pose, 240), fly: m.fly ? 1 : 0, isl, lv }, p);
      if (moved) { announceHosts(r); } return;
    }
    /* skill casts: relayed untouched (size-limited) with the sender's id.
       'sk' carries the fruit-form info (src / fm / ex) the other screens need to redraw transformed skills. */
    case 's3': case 's4': case 'sk': { const s = JSON.stringify(m); if (s.length > 1200) return; m.pid = p.pid; toAll(r, m, p, p.isl); return; }
    /* weapon effects: M1 swings, weapon skills (Pumpkin / Ghost / Frankenstein ...), companion puppets and every host-driven boss sync
       (Desert King, Magma Marine, Lava, Tyrant, Ice Admiral ...) travel as 'wfx'. Relayed to the sender's island with the sender's id;
       each receiver re-checks island + name prefix itself. Size-limited. */
    case 'wfx': { const s = JSON.stringify(m); if (s.length > 3000 || typeof m.nm !== 'string' || m.nm.length > 24) return; m.pid = p.pid; toAll(r, m, p, p.isl); return; }
    /* Seiryu Stage 3 (Full Dragon) / Stage 4 (Hybrid) body: rebuilt with fixed fields only, sent to the whole room
       (not just the island) so a player who arrives on the island already knows who is transformed. */
    case 'dgf': {
      const f = Math.max(0, Math.min(4, m.f | 0)), tf = (m.tf | 0) === 3 || (m.tf | 0) === 4 ? (m.tf | 0) : 0, dc = fin(m.dc, 0, 40, 0) | 0;
      const ff = m.ff && typeof m.ff === 'object' && /^(Ox|Turtle|Phoenix)$/.test(String(m.ff.k)) ? { k: String(m.ff.k), s: Math.max(0, Math.min(3, m.ff.s | 0)) } : null;
      p.dgf = { f, tf, dc, ff }; const o = { t: 'dgf', pid: p.pid, f, tf, dc }; if (ff) o.ff = ff; toAll(r, o, p); return;
    }
    /* shared enemies: the server owns enemy HP */
    case 'ed': {
      const isl = fin(m.isl, 0, 999, 0) | 0, key = txt(m.key, 40); if (isl !== p.isl || !key) return;
      const d = fin(m.d, -1e12, 1e12, 0); if (!d) return; const rec = r.hp.get(isl + '|' + key);
      let hp; if (rec) { rec[0] = d > 0 ? Math.max(0, rec[0] - d) : Math.min(rec[1], rec[0] - d); hp = rec[0]; }
      toAll(r, { t: 'eh', isl, key, d, st: txt(m.st, 8), dx: m.dx < 0 ? -1 : 1, hp }, undefined, isl); return;
    }
    case 'es': {
      const isl = fin(m.isl, 0, 999, 0) | 0; if (isl !== p.isl || !Array.isArray(m.rows)) return;
      if (hostOf(r, isl) !== p) return;                                         // only the island host's snapshots count
      const rows = [];
      for (const w of m.rows.slice(0, 120)) {
        if (!Array.isArray(w)) continue; const key = txt(w[0], 40), mhp = fin(w[5], 1, 1e12, 1); if (!key) continue;
        let rec = r.hp.get(isl + '|' + key); if (!rec) { rec = [fin(w[4], 0, mhp, mhp), mhp]; r.hp.set(isl + '|' + key, rec); } rec[1] = mhp;
        const row = [key, fin(w[1], -1e6, 1e6, 0), fin(w[2], -1e6, 1e6, 0), w[3] < 0 ? -1 : 1, rec[0], mhp];
        if (w[6] && typeof w[6] === 'object' && JSON.stringify(w[6]).length < 2500) row.push(w[6]);
        rows.push(row);
      }
      toAll(r, { t: 'es', isl, T: fin(m.T, 0, 1e9, 0), rows }, p, isl); return;
    }
    /* enemy-attack visuals created on the host (telegraphs, rings, slashes) */
    case 'ef': {
      const isl = fin(m.isl, 0, 999, 0) | 0; if (isl !== p.isl || !Array.isArray(m.list) || hostOf(r, isl) !== p) return;
      const s = JSON.stringify(m); if (s.length > 6000) return; toAll(r, { t: 'ef', isl, list: m.list.slice(0, 40) }, p, isl); return;
    }
  }
}

const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 256 * 1024 });
wss.on('connection', ws => {
  const p = { ws, pid: 'p' + (++pidSeq).toString(36), room: null, name: 'Player', look: {}, isl: 0, lv: 0, id: null, alive: true, win: 0, cnt: 0, joined: 0, dgf: null };
  ws.on('pong', () => { p.alive = true; });
  ws.on('message', d => { let m; try { m = JSON.parse(d); } catch (e) { return; } if (m && typeof m === 'object') { try { onMsg(p, m); } catch (e) { console.error(e); } } });
  ws.on('close', () => leave(p, false));
  ws.on('error', () => {});
});
setInterval(() => { for (const ws of wss.clients) { const p = ws; if (p._dead) { ws.terminate(); continue; } p._dead = true; ws.ping(); ws.once('pong', () => { p._dead = false; }); } }, 30000);

server.listen(PORT, () => console.log('Golden Destiny server on :' + PORT));
