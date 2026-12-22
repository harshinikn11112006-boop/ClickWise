// CLICKWISE backend: zero-dependency Node server (node:http + node:sqlite + scrypt).
// Serves ./public and a small JSON API for accounts, quiz progress and scan history.
import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const scrypt = promisify(crypto.scrypt);
const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC = path.join(ROOT, 'public');
const PORT = Number(process.env.PORT ?? 8080);
const DB_PATH = process.env.CLICKWISE_DB ?? path.join(ROOT, 'data', 'clickwise.db');
const SESSION_DAYS = 14;
const COOKIE = 'cw_session';

// ---------- database ----------
export function openDb(file = DB_PATH) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      name       TEXT NOT NULL,
      email      TEXT NOT NULL UNIQUE,
      pass_hash  TEXT NOT NULL,
      salt       TEXT NOT NULL,
      lang       TEXT NOT NULL DEFAULT 'en',
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS progress (
      user_id    INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      data       TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS scans (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      kind       TEXT NOT NULL,
      score      INTEGER NOT NULL,
      level      TEXT NOT NULL,
      summary    TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS scans_user ON scans(user_id, created_at DESC);
    -- Every XP gain is logged so the weekly league can sum gains since Monday.
    CREATE TABLE IF NOT EXISTS xp_events (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      delta      INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS xp_events_time ON xp_events(created_at, user_id);
  `);
  return db;
}

// ---------- helpers ----------
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,190}\.[^\s@]{2,}$/;
const LANGS = new Set(['en', 'hi', 'kn']);
const KINDS = new Set(['email', 'sms', 'url', 'app']);
const LEVELS = new Set(['safe', 'low', 'medium', 'high', 'critical']);

class HttpError extends Error {
  constructor(status, code) { super(code); this.status = status; this.code = code; }
}

async function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const buf = await scrypt(password, salt, 64);
  return { hash: buf.toString('hex'), salt };
}

function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function readJson(req, limit = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new HttpError(413, 'too_large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        const v = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        resolve(v && typeof v === 'object' ? v : {});
      } catch { reject(new HttpError(400, 'bad_json')); }
    });
    req.on('error', reject);
  });
}

function str(v, max) { return typeof v === 'string' ? v.trim().slice(0, max) : ''; }

// Simple in-memory brake on password guessing: 8 failures / 15 min per ip+email.
const failures = new Map();
function checkBrake(key) {
  const f = failures.get(key);
  if (f && f.until > Date.now() && f.count >= 8) throw new HttpError(429, 'too_many_attempts');
}
function noteFailure(key) {
  const now = Date.now();
  const f = failures.get(key);
  if (!f || f.until < now) failures.set(key, { count: 1, until: now + 15 * 60_000 });
  else f.count++;
}

// ---------- app ----------
export function createApp(db, { secureCookies = false } = {}) {
  const q = {
    userByEmail: db.prepare('SELECT * FROM users WHERE email = ?'),
    insertUser: db.prepare('INSERT INTO users (name,email,pass_hash,salt,lang,created_at) VALUES (?,?,?,?,?,?)'),
    setLang: db.prepare('UPDATE users SET lang = ? WHERE id = ?'),
    insertSession: db.prepare('INSERT INTO sessions (token_hash,user_id,expires_at) VALUES (?,?,?)'),
    sessionUser: db.prepare(`SELECT u.id, u.name, u.email, u.lang FROM sessions s
                             JOIN users u ON u.id = s.user_id
                             WHERE s.token_hash = ? AND s.expires_at > ?`),
    deleteSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
    purgeSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),
    getProgress: db.prepare('SELECT data FROM progress WHERE user_id = ?'),
    putProgress: db.prepare(`INSERT INTO progress (user_id,data,updated_at) VALUES (?,?,?)
                             ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`),
    insertScan: db.prepare('INSERT INTO scans (user_id,kind,score,level,summary,created_at) VALUES (?,?,?,?,?,?)'),
    recentScans: db.prepare('SELECT kind,score,level,summary,created_at FROM scans WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 8'),
    scanStats: db.prepare('SELECT COUNT(*) AS total, SUM(level IN (\'high\',\'critical\')) AS dangerous FROM scans WHERE user_id = ?'),
    insertXp: db.prepare('INSERT INTO xp_events (user_id,delta,created_at) VALUES (?,?,?)'),
    // All-time: XP lives in the progress JSON.
    topAll: db.prepare(`SELECT u.id, u.name, p.data, json_extract(p.data,'$.xp') AS xp
                        FROM progress p JOIN users u ON u.id = p.user_id
                        WHERE json_extract(p.data,'$.xp') > 0
                        ORDER BY xp DESC, p.updated_at ASC LIMIT 10`),
    myAll: db.prepare(`SELECT json_extract(data,'$.xp') AS xp,
                         (SELECT COUNT(*) FROM progress o WHERE json_extract(o.data,'$.xp') > json_extract(p.data,'$.xp')) + 1 AS rank
                       FROM progress p WHERE user_id = ?`),
    // Weekly: XP gained since the start of the week.
    topWeek: db.prepare(`SELECT u.id, u.name, p.data, SUM(e.delta) AS xp
                         FROM xp_events e JOIN users u ON u.id = e.user_id LEFT JOIN progress p ON p.user_id = u.id
                         WHERE e.created_at >= ? GROUP BY u.id HAVING xp > 0
                         ORDER BY xp DESC, MAX(e.created_at) ASC LIMIT 10`),
    myWeek: db.prepare(`WITH w AS (SELECT user_id, SUM(delta) AS xp FROM xp_events WHERE created_at >= ? GROUP BY user_id)
                        SELECT xp, (SELECT COUNT(*) FROM w o WHERE o.xp > w.xp) + 1 AS rank FROM w WHERE user_id = ?`),
  };

  function startSession(res, userId) {
    const token = crypto.randomBytes(32).toString('base64url');
    const expires = Date.now() + SESSION_DAYS * 86_400_000;
    q.insertSession.run(sha256(token), userId, expires);
    res.setHeader('Set-Cookie', `${COOKIE}=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_DAYS * 86400}${secureCookies ? '; Secure' : ''}`);
  }

  function currentUser(req) {
    const token = parseCookies(req.headers.cookie)[COOKIE];
    return token ? q.sessionUser.get(sha256(token), Date.now()) ?? null : null;
  }

  function requireUser(req) {
    const u = currentUser(req);
    if (!u) throw new HttpError(401, 'not_signed_in');
    return u;
  }

  const routes = {
    'POST /api/register': async (req, res) => {
      const b = await readJson(req);
      const name = str(b.name, 60), email = str(b.email, 254).toLowerCase(), password = typeof b.password === 'string' ? b.password : '';
      const lang = LANGS.has(b.lang) ? b.lang : 'en';
      if (name.length < 2) throw new HttpError(400, 'name_required');
      if (!EMAIL_RE.test(email)) throw new HttpError(400, 'email_invalid');
      if (password.length < 8 || password.length > 200) throw new HttpError(400, 'password_short');
      if (q.userByEmail.get(email)) throw new HttpError(409, 'email_taken');
      const { hash, salt } = await hashPassword(password);
      const r = q.insertUser.run(name, email, hash, salt, lang, Date.now());
      startSession(res, Number(r.lastInsertRowid));
      return { user: { name, email, lang } };
    },

    'POST /api/login': async (req, res) => {
      const b = await readJson(req);
      const email = str(b.email, 254).toLowerCase(), password = typeof b.password === 'string' ? b.password : '';
      const key = `${req.socket.remoteAddress}|${email}`;
      checkBrake(key);
      const u = q.userByEmail.get(email);
      // Registration already reveals whether an email exists (email_taken), so login says so too.
      const { hash } = await hashPassword(password.slice(0, 200), u ? u.salt : 'no-such-user-salt');
      if (!u) { noteFailure(key); throw new HttpError(401, 'no_account'); }
      const ok = crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(u.pass_hash, 'hex'));
      if (!ok) { noteFailure(key); throw new HttpError(401, 'bad_credentials'); }
      failures.delete(key);
      startSession(res, u.id);
      return { user: { name: u.name, email: u.email, lang: u.lang } };
    },

    'POST /api/logout': async (req, res) => {
      const token = parseCookies(req.headers.cookie)[COOKIE];
      if (token) q.deleteSession.run(sha256(token));
      res.setHeader('Set-Cookie', `${COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
      return { ok: true };
    },

    'GET /api/me': async (req) => {
      const u = currentUser(req);
      return { user: u ? { name: u.name, email: u.email, lang: u.lang } : null };
    },

    'POST /api/lang': async (req) => {
      const u = requireUser(req);
      const b = await readJson(req);
      if (!LANGS.has(b.lang)) throw new HttpError(400, 'lang_invalid');
      q.setLang.run(b.lang, u.id);
      return { ok: true };
    },

    'GET /api/progress': async (req) => {
      const u = requireUser(req);
      const row = q.getProgress.get(u.id);
      return { progress: row ? JSON.parse(row.data) : null };
    },

    'PUT /api/progress': async (req) => {
      const u = requireUser(req);
      const b = await readJson(req);
      const row = q.getProgress.get(u.id);
      const p = settleProgress(row ? JSON.parse(row.data) : null, sanitizeProgress(b.progress));
      const gained = p.xp - (row ? JSON.parse(row.data).xp || 0 : 0);
      q.putProgress.run(u.id, JSON.stringify(p), Date.now());
      if (gained > 0) q.insertXp.run(u.id, gained, Date.now());
      return { progress: p };
    },

    'GET /api/leaderboard': async (req) => {
      const url = new URL(req.url, 'http://localhost');
      const period = url.searchParams.get('period') === 'all' ? 'all' : 'week';
      const me = currentUser(req);
      const since = weekStart();
      const rows = period === 'all' ? q.topAll.all() : q.topWeek.all(since);
      const top = rows.map((r, i) => ({ rank: i + 1, ...publicEntry(r), me: !!me && r.id === me.id }));
      let mine = null;
      if (me) {
        const m = period === 'all' ? q.myAll.get(me.id) : q.myWeek.get(since, me.id);
        mine = m && m.xp > 0 ? { rank: m.rank, xp: m.xp } : { rank: null, xp: 0 };
      }
      return { period, resetsAt: period === 'week' ? since + 7 * 86_400_000 : null, top, me: mine };
    },

    'GET /api/scans': async (req) => {
      const u = requireUser(req);
      const s = q.scanStats.get(u.id);
      return { scans: q.recentScans.all(u.id), total: s.total ?? 0, dangerous: s.dangerous ?? 0 };
    },

    'POST /api/scans': async (req) => {
      const u = requireUser(req);
      const b = await readJson(req);
      const kind = KINDS.has(b.kind) ? b.kind : null;
      const level = LEVELS.has(b.level) ? b.level : null;
      const score = Number.isInteger(b.score) && b.score >= 0 && b.score <= 100 ? b.score : null;
      if (!kind || !level || score === null) throw new HttpError(400, 'scan_invalid');
      q.insertScan.run(u.id, kind, score, level, str(b.summary, 120), Date.now());
      return { ok: true };
    },
  };

  async function handle(req, res) {
    const url = new URL(req.url, 'http://localhost');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Frame-Options', 'DENY');

    if (url.pathname.startsWith('/api/')) {
      const route = routes[`${req.method} ${url.pathname}`];
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      try {
        if (!route) throw new HttpError(404, 'not_found');
        // CSRF guard: state-changing calls must come from our own page.
        if (req.method !== 'GET' && req.headers['x-clickwise'] !== '1') throw new HttpError(403, 'forbidden');
        const body = await route(req, res);
        res.writeHead(200).end(JSON.stringify(body));
      } catch (e) {
        const status = e instanceof HttpError ? e.status : 500;
        if (status === 500) console.error(e);
        res.writeHead(status).end(JSON.stringify({ error: e instanceof HttpError ? e.code : 'server_error' }));
      }
      return;
    }
    serveStatic(url.pathname, res);
  }

  return { handle, purge: () => q.purgeSessions.run(Date.now()) };
}

function sanitizeProgress(p) {
  const out = { stars: {}, xp: 0, streak: 0, best: 0, lastDay: null };
  if (!p || typeof p !== 'object') return out;
  if (p.stars && typeof p.stars === 'object') {
    for (const [k, v] of Object.entries(p.stars)) {
      if (/^\d{1,2}$/.test(k) && Number.isInteger(v) && v >= 0 && v <= 3) out.stars[k] = v;
    }
  }
  const int = (v, max) => (Number.isInteger(v) && v >= 0 ? Math.min(v, max) : 0);
  out.xp = int(p.xp, 1e7);
  out.streak = int(p.streak, 1e5);
  out.best = Math.max(int(p.best, 1e5), out.streak);
  if (typeof p.lastDay === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(p.lastDay)) out.lastDay = p.lastDay;
  return out;
}

// Fair play: XP and stars never go down, and one save can add at most MAX_XP_STEP
// (a perfect level earns 75), or MAX_FIRST_SYNC when guest progress is first uploaded.
const MAX_XP_STEP = 100;
const MAX_FIRST_SYNC = 500;
function settleProgress(old, incoming) {
  if (!old) return { ...incoming, xp: Math.min(incoming.xp, MAX_FIRST_SYNC) };
  const stars = { ...old.stars };
  for (const [k, v] of Object.entries(incoming.stars)) stars[k] = Math.max(stars[k] || 0, v);
  const xp = Math.max(old.xp || 0, Math.min(incoming.xp, (old.xp || 0) + MAX_XP_STEP));
  return { ...incoming, stars, xp, best: Math.max(incoming.best, old.best || 0) };
}

// Weekly league resets Monday 00:00 server time.
function weekStart(now = new Date()) {
  const d = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  d.setDate(d.getDate() - ((d.getDay() + 6) % 7));
  return d.getTime();
}

const dayKey = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
/** Leaderboard entry without email: "Asha Kumar" → "Asha K.", plus stars and a live streak. */
function publicEntry(r) {
  const parts = r.name.trim().split(/\s+/);
  const name = parts.length > 1 ? `${parts[0]} ${parts.at(-1)[0].toUpperCase()}.` : parts[0];
  let stars = 0, streak = 0;
  try {
    const p = JSON.parse(r.data || '{}');
    stars = Object.values(p.stars || {}).reduce((a, b) => a + b, 0);
    const y = new Date(); y.setDate(y.getDate() - 1);
    streak = p.lastDay === dayKey(new Date()) || p.lastDay === dayKey(y) ? p.streak || 0 : 0;
  } catch { /* ignore */ }
  return { name, initial: parts[0][0].toUpperCase(), xp: r.xp, stars, streak };
}

const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.jpg': 'image/jpeg', '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8', '.woff2': 'font/woff2',
};

function serveStatic(pathname, res) {
  let rel;
  try { rel = decodeURIComponent(pathname); } catch { res.writeHead(400).end(); return; }
  if (rel === '/' || rel === '') rel = '/index.html';
  const file = path.resolve(PUBLIC, '.' + rel);
  if (!file.startsWith(PUBLIC + path.sep)) { res.writeHead(403).end(); return; }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404, { 'Content-Type': 'text/plain' }).end('Not found'); return; }
    res.setHeader('Content-Security-Policy',
      "default-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " +
      "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'");
    res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] ?? 'application/octet-stream', 'Cache-Control': 'no-cache' }).end(data);
  });
}

// ---------- start ----------
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const app = createApp(openDb(), { secureCookies: process.env.HTTPS === '1' });
  app.purge();
  setInterval(app.purge, 3_600_000).unref();
  http.createServer(app.handle).listen(PORT, () => {
    console.log(`CLICKWISE running at http://localhost:${PORT}`);
  });
}
