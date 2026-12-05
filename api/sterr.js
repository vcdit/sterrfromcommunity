const crypto = require('crypto'), dns = require('dns').promises;
const H = s => crypto.createHash('sha256').update(s).digest('hex');
const SEC = process.env.SECRET || process.env.GITHUB_CLIENT_SECRET || '';
const K = crypto.createHash('sha256').update('sterr' + SEC).digest();
const WEEK = 6048e5, BASE = 150e6, BONUS = 20e6;
const lim = n => BASE + Math.min(n, 5) * BONUS;
const newKey = () => 'sterr-' + crypto.randomBytes(24).toString('hex');

// ---- Storage adapter: otomatis Redis (Upstash/Vercel KV) kalau terpasang, kalau tidak: memori sementara
// Semua storage yang terpasang dipakai berurutan (prefix env apa pun): Redis dulu, lalu Blob.
// Isi store pertama sampai penuh, baru data baru pindah ke store berikutnya. Tidak ada mirror.
const E = process.env, drivers = [], seen = new Set();
let BL;
for (const k of Object.keys(E)) {
  const m = k.match(/^(.*)(KV_REST_API_URL|UPSTASH_REDIS_REST_URL)$/);
  const t = m && E[m[1] + (m[2] === 'KV_REST_API_URL' ? 'KV_REST_API_TOKEN' : 'UPSTASH_REDIS_REST_TOKEN')];
  if (!t || !E[k] || seen.has(E[k])) continue;
  seen.add(E[k]);
  const url = E[k];
  const c = async (...a) => {
    const j = await (await fetch(url, { method: 'POST', headers: { Authorization: 'Bearer ' + t }, body: JSON.stringify(a) })).json();
    if (j.error) throw new Error(j.error);
    return j.result;
  };
  drivers.push({ n: 'redis', get: x => c('GET', x), set: (x, v) => c('SET', x, v), del: x => c('DEL', x), incr: (x, n) => c('INCRBY', x, n), mget: xs => c('MGET', ...xs) });
}
const bp = k => 'sterr/' + k.replace(/[^\w.-]/g, '_') + '.bin';
for (const k of Object.keys(E)) { // Blob: seluruh isi file dienkripsi
  if (!/BLOB_READ_WRITE_TOKEN$/.test(k) || !E[k] || seen.has(E[k])) continue;
  try { BL = BL || require('@vercel/blob'); } catch { continue; }
  seen.add(E[k]);
  const t = E[k];
  drivers.push({
    n: 'blob',
    get: async x => { try { const h = await BL.head(bp(x), { token: t }); const r = await fetch(h.url + '?t=' + Date.now(), { cache: 'no-store' }); return r.ok ? dec(await r.text()) : null; } catch { return null; } },
    set: (x, v) => BL.put(bp(x), enc(String(v)), { token: t, access: 'public', addRandomSuffix: false, allowOverwrite: true, contentType: 'text/plain', cacheControlMaxAge: 60 }),
    del: async x => { const h = await BL.head(bp(x), { token: t }).catch(() => 0); if (h) await BL.del(h.url, { token: t }); }
  });
}
if (!drivers.length) {
  const M = globalThis.__sterr || (globalThis.__sterr = new Map());
  drivers.push({ n: 'memory', get: async x => M.get(x) ?? null, set: async (x, v) => { M.set(x, String(v)); }, del: async x => { M.delete(x); } });
}
const STORE = drivers.map(d => d.n).join('+');
const loc = new Map(); // kunci -> nomor store tempat datanya (cache per instance)
async function find(k) {
  const D = drivers;
  if (loc.has(k)) { const x = await D[loc.get(k)].get(k).catch(() => null); if (x != null) return [loc.get(k), x]; loc.delete(k); }
  for (let i = 0; i < D.length; i++) { const x = await D[i].get(k).catch(() => null); if (x != null) { loc.set(k, i); return [i, x]; } }
  return [-1, null];
}
async function db(...c) {
  const [op, k, v] = c, D = drivers;
  if (op === 'GET') return (await find(k))[1];
  if (op === 'SET') {
    const [i] = await find(k);
    if (i >= 0) { try { await D[i].set(k, v); return 'OK'; } catch {} }
    for (let j = 0; j < D.length; j++) { // store penuh -> coba berikutnya
      try { await D[j].set(k, v); loc.set(k, j); if (i >= 0 && i !== j) D[i].del(k).catch(() => 0); return 'OK'; } catch {}
    }
    throw new Error('Semua storage penuh atau gagal');
  }
  if (op === 'DEL') { const [i] = await find(k); if (i >= 0) await D[i].del(k); loc.delete(k); return 1; }
  if (op === 'INCRBY') {
    const [i, x] = await find(k);
    for (let j = Math.max(i, 0); j < D.length; j++) {
      try {
        if (D[j].incr) { const n = await D[j].incr(k, v); loc.set(k, j); return n; }
        const n = ((j === i ? +x : 0) || 0) + +v; await D[j].set(k, n); loc.set(k, j); return n;
      } catch {}
    }
    throw new Error('Semua storage penuh atau gagal');
  }
  if (op === 'MGET') {
    const ks = c.slice(1);
    if (D.length === 1 && D[0].mget) return D[0].mget(ks);
    return Promise.all(ks.map(x => db('GET', x)));
  }
}
const J = async k => { const v = await db('GET', k); try { return v ? JSON.parse(v) : null; } catch { return null; } };
const S = (k, o) => db('SET', k, JSON.stringify(o));
let PC; // cache daftar donasi 15 detik supaya hemat request storage
async function pool() {
  if (PC && Date.now() - PC.t < 15000) return PC.v;
  const ids = (await J('donors')) || [];
  let out = [];
  if (ids.length) {
    const v = await db('MGET', ...ids.map(i => 'd:' + i));
    out = v.map(x => { try { return JSON.parse(x); } catch { return null; } }).filter(Boolean);
  }
  PC = { t: Date.now(), v: out };
  return out;
}

// ---- Crypto: enkripsi key donor + cookie sesi bertanda tangan
function enc(t) {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', K, iv);
  const b = Buffer.concat([c.update(t, 'utf8'), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), b]).toString('base64');
}
function dec(s) {
  const b = Buffer.from(s, 'base64'), d = crypto.createDecipheriv('aes-256-gcm', K, b.subarray(0, 12));
  d.setAuthTag(b.subarray(12, 28));
  return Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8');
}
const sign = o => { const p = Buffer.from(JSON.stringify(o)).toString('base64url'); return p + '.' + crypto.createHmac('sha256', K).update(p).digest('base64url'); };
function verify(t) {
  const [p, m] = (t || '').split('.'); if (!m) return;
  const e = crypto.createHmac('sha256', K).update(p).digest('base64url');
  if (m.length !== e.length || !crypto.timingSafeEqual(Buffer.from(m), Buffer.from(e))) return;
  try { const o = JSON.parse(Buffer.from(p, 'base64url')); if (o.exp > Date.now()) return o; } catch {}
}
const ck = r => Object.fromEntries((r.headers.cookie || '').split(';').map(s => s.trim().split(/=(.*)/s).slice(0, 2)).filter(a => a[0]));

// ---- Anti-SSRF: hanya https ke alamat publik
async function safe(u) {
  try {
    const x = new URL(u); if (x.protocol !== 'https:') return false;
    const a = await dns.lookup(x.hostname, { all: true });
    return a.length > 0 && a.every(({ address: i }) => !/^(127\.|10\.|0\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|::1|f[cd]|fe80)/i.test(i));
  } catch { return false; }
}
const call = (d, body) => fetch(d.url, {
  method: 'POST', redirect: 'error', signal: AbortSignal.timeout(25000),
  headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + d.key }, body: JSON.stringify(body)
});

module.exports = async (req, res) => {
  const u = new URL(req.url, 'http://x'), r = u.searchParams.get('r') || '', post = req.method === 'POST';
  const send = (c, o) => { res.statusCode = c; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(o)); };
  const flags = 'Path=/; Secure; SameSite=Lax';
  const go = (loc, cookies) => { if (cookies) res.setHeader('Set-Cookie', cookies); res.statusCode = 302; res.setHeader('Location', loc); res.end(); };
  const ses = verify(ck(req).s);
  const me = async () => ses && (await J('u:' + ses.id));
  try {
    if (!SEC && r !== 'stats') return send(500, { error: 'Isi env GITHUB_CLIENT_SECRET dulu' });
    if (post && !req.headers.authorization) {
      const o = req.headers.origin;
      if (o && new URL(o).host !== req.headers.host) return send(403, { error: 'origin ditolak' });
    }

    if (r === 'login') {
      const st = crypto.randomBytes(12).toString('hex');
      return go('https://github.com/login/oauth/authorize?client_id=' + process.env.GITHUB_CLIENT_ID + '&state=' + st, [`st=${st}; HttpOnly; Max-Age=600; ${flags}`]);
    }
    if (r === 'logout') return go('/', [`s=; HttpOnly; Max-Age=0; ${flags}`]);
    if (r === 'callback') {
      const q = u.searchParams;
      if (!q.get('state') || q.get('state') !== ck(req).st) return send(400, { error: 'state salah' });
      const t = await (await fetch('https://github.com/login/oauth/access_token', {
        method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        body: JSON.stringify({ client_id: process.env.GITHUB_CLIENT_ID, client_secret: process.env.GITHUB_CLIENT_SECRET, code: q.get('code') })
      })).json();
      if (!t.access_token) return send(400, { error: 'login gagal' });
      const g = await (await fetch('https://api.github.com/user', { headers: { Authorization: 'Bearer ' + t.access_token, 'User-Agent': 'sterr' } })).json();
      const id = String(g.id);
      const cs = [`s=${sign({ id, login: g.login, exp: Date.now() + 2592e6 })}; HttpOnly; Max-Age=2592000; ${flags}`, `st=; Max-Age=0; ${flags}`];
      let us = await J('u:' + id);
      if (!us) {
        const key = newKey();
        us = { id, login: g.login, kh: H(key), rs: Date.now() };
        await S('u:' + id, us); await db('SET', 'k:' + us.kh, id);
        cs.push(`nk=${key}; Max-Age=120; ${flags}`); // ditampilkan sekali, lalu dihapus frontend
      }
      return go('/', cs);
    }

    if (r === 'stats') {
      const p = await pool(), st = (await J('stats')) || {};
      return send(200, { store: STORE, tot: +(await db('GET', 'tot')) || 0, setup: ['GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET'].filter(n => !process.env[n]), contributors: new Set(p.map(d => d.o)).size, donations: p.length, top: Object.entries(st).sort((a, b) => b[1] - a[1]).slice(0, 10) });
    }
    if (r === 'me') {
      const us = await me(); if (!us) return send(200, { guest: 1 });
      const ds = (await pool()).filter(d => d.o === us.id);
      const used = +(await db('GET', 'q:' + us.id)) || 0, w = us.rs + WEEK - Date.now();
      return send(200, { login: us.login, limit: lim(ds.length), used, canReset: w <= 0, resetIn: Math.max(0, w),
        donations: ds.map(d => ({ id: d.id, model: d.model, ok: !(d.until > Date.now()), tools: d.tools })) });
    }
    if (r === 'regen' && post) {
      const us = await me(); if (!us) return send(401, { error: 'login dulu' });
      await db('DEL', 'k:' + us.kh);
      const key = newKey(); us.kh = H(key);
      await S('u:' + us.id, us); await db('SET', 'k:' + us.kh, us.id);
      return send(200, { key });
    }
    if (r === 'reset' && post) {
      const us = await me(); if (!us) return send(401, { error: 'login dulu' });
      if (Date.now() - us.rs < WEEK) return send(429, { error: 'Belum 7 hari sejak reset terakhir' });
      us.rs = Date.now(); await S('u:' + us.id, us); await db('SET', 'q:' + us.id, 0);
      return send(200, { ok: 1 });
    }
    if (r === 'donate' && post) {
      const us = await me(); if (!us) return send(401, { error: 'Login GitHub dulu' });
      let { url, key, model } = req.body || {};
      if (!url || !key || !model) return send(400, { error: 'Lengkapi semua kolom' });
      url = String(url).trim().replace(/\/+$/, ''); key = String(key).trim(); model = String(model).trim();
      if (!/\/chat\/completions$/.test(url)) url += '/chat/completions';
      if (!(await safe(url))) return send(400, { error: 'API link harus https dan alamat publik' });
      const id = H(url + key).slice(0, 16);
      if (await db('GET', 'd:' + id)) return send(400, { error: 'Key ini sudah terdaftar' });
      const t0 = Date.now();
      const a = await call({ url, key }, { model, messages: [{ role: 'user', content: 'Reply: ok' }], max_tokens: 16 }).catch(() => ({ ok: false, status: 'timeout' }));
      if (!a.ok) return send(400, { error: 'Tes gagal (' + a.status + '). Cek key, model, dan link.' });
      const lat = Date.now() - t0;
      const b = await call({ url, key }, { model, messages: [{ role: 'user', content: 'hi' }], max_tokens: 16,
        tools: [{ type: 'function', function: { name: 'ping', description: 'ping', parameters: { type: 'object', properties: {} } } }] }).catch(() => ({ ok: false }));
      await S('d:' + id, { id, o: us.id, url, model, e: enc(key), lat, tools: !!b.ok, fails: 0, until: 0 });
      const ids = (await J('donors')) || []; ids.push(id); await S('donors', ids); PC = null;
      return send(200, { ok: 1, latency: lat, tools: !!b.ok });
    }
    if (r === 'revoke' && post) {
      const us = await me(); if (!us) return send(401, { error: 'login dulu' });
      const d = await J('d:' + (req.body || {}).id);
      if (!d || d.o !== us.id) return send(404, { error: 'tidak ditemukan' });
      await db('DEL', 'd:' + d.id);
      await S('donors', ((await J('donors')) || []).filter(x => x !== d.id)); PC = null;
      return send(200, { ok: 1 });
    }

    if (r === 'cron') { // otomatis: tes ulang donasi yang istirahat, hapus yang mati permanen (3x ditolak)
      const a = req.headers.authorization || '';
      const okc = process.env.CRON_SECRET ? a === 'Bearer ' + process.env.CRON_SECRET : /^vercel-cron/.test(req.headers['user-agent'] || '');
      if (!okc) return send(403, { error: 'forbidden' });
      let back = 0; const dead = [];
      for (const d of await pool()) {
        if (!d.until) continue;
        const x = await call({ url: d.url, key: dec(d.e) }, { model: d.model, messages: [{ role: 'user', content: 'ok' }], max_tokens: 8 }).catch(() => ({ ok: false, status: 0 }));
        if (x.ok) { d.until = 0; d.fails = 0; d.strike = 0; back++; }
        else if ([401, 403, 404].includes(x.status) && (d.strike = (d.strike || 0) + 1) >= 3) { await db('DEL', 'd:' + d.id); dead.push(d.id); continue; }
        await S('d:' + d.id, d);
      }
      if (dead.length) await S('donors', ((await J('donors')) || []).filter(x => !dead.includes(x)));
      PC = null; return send(200, { recovered: back, removed: dead.length });
    }
    if (r === 'v1/models') return send(200, { object: 'list', data: [{ id: 'community/sterr', object: 'model' }] });
    if (r === 'v1/chat/completions' && post) {
      let us; const b = (req.headers.authorization || '').replace(/^Bearer /, '');
      if (b) { const id = await db('GET', 'k:' + H(b)); us = id && (await J('u:' + id)); } else us = await me();
      if (!us) return send(401, { error: { message: 'API key tidak valid' } });
      const pl = await pool(), mine = pl.filter(d => d.o === us.id).length;
      const used = +(await db('GET', 'q:' + us.id)) || 0;
      if (used >= lim(mine)) return send(429, { error: { message: 'Kuota habis. Reset di dashboard (jeda 7 hari).' } });
      const body = req.body || {}, need = !!(body.tools && body.tools.length), now = Date.now();
      const c = pl.filter(d => !(d.until > now) && (!need || d.tools))
        .map(d => ({ d, s: (d.lat || 3000) * (1 + d.fails) * (0.7 + Math.random() * 0.6) })).sort((x, y) => x.s - y.s).slice(0, 3);
      if (!c.length) return send(503, { error: { message: 'Belum ada model tersedia' } });
      const inChars = JSON.stringify(body.messages || '').length; let sent = false;
      for (const { d } of c) {
        try {
          const up = await call({ url: d.url, key: dec(d.e) }, { ...body, model: d.model });
          if (!up.ok) { d.fails++; d.until = now + ([401, 403, 404].includes(up.status) ? 864e5 : 6e5); await S('d:' + d.id, d); continue; }
          d.fails = 0; await S('d:' + d.id, d);
          let out = 0; sent = true;
          res.statusCode = 200; res.setHeader('Content-Type', up.headers.get('content-type') || 'application/json');
          for await (const ch of up.body) { out += ch.length; res.write(ch); }
          res.end();
          const tk = Math.ceil((inChars + out) / 4); await db('INCRBY', 'q:' + us.id, tk); await db('INCRBY', 'tot', tk);
          const st = (await J('stats')) || {}; st[d.model] = (st[d.model] || 0) + 1; await S('stats', st);
          return;
        } catch { if (sent) return res.end(); d.fails++; d.until = now + 6e5; await S('d:' + d.id, d); }
      }
      return send(502, { error: { message: 'Semua model gagal, coba lagi' } });
    }
    return send(404, { error: 'not found' });
  } catch (e) { if (!res.headersSent) send(500, { error: String(e.message || e) }); else res.end(); }
};
