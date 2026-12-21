// National Prize Bond — Guess Paper and Winning Paper (deployable).
// Express + Postgres (Supabase) on Vercel. One shared DB: a user posts a
// paper, EVERY visitor sees it. Images are stored in the DB (no disk).
require('dotenv').config();
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');

const { db, pool, init, getAllSettings, getSetting, setSetting, getPublicSettings, waLink } = require('./lib/db');
const PgSessionStore = require('./lib/sessionStore');

const POST_SECTIONS = ['guess', 'win', 'vip', 'record', 'thai-guess', 'thai-win', 'thai-vip', 'thai-record'];
const LOCKED_SECTIONS = ['vip', 'thai-vip'];
const ROLES = ['member', 'coadmin', 'admin'];

// ---------- Latest / Previous draw boards (admin-editable, settings table) ----------
// Seed values given by the owner (2026-12-19). Previous boards start blank
// (no numbers invented) — the admin fills them in the Admin Panel.
const BOARD_KEYS = [];
for (const b of ['latest_prize', 'previous_prize', 'latest_thai', 'previous_thai']) {
  for (const f of ['title', 'name', 'date', 'city', 'first', 'second']) BOARD_KEYS.push(`board_${b}_${f}`);
}
const BOARD_SEED = {
  board_latest_prize_title: 'Latest Prize Bond',
  board_latest_prize_name: 'Rs. 1500 Prize Bond — Draw #108',
  board_latest_prize_date: '16 Nov 2026',
  board_latest_prize_city: 'Hyderabad',
  board_latest_prize_first: '290479',
  board_latest_prize_second: '699105, 780676, 839522',
  board_previous_prize_title: 'Previous Prize Bond',
  board_previous_prize_name: 'Previous Prize Bond Draw',
  board_previous_prize_date: '',
  board_previous_prize_city: '',
  board_previous_prize_first: '',
  board_previous_prize_second: '',
  board_latest_thai_title: 'Latest Thai Lottery',
  board_latest_thai_name: 'Thai Lottery — Draw #643',
  board_latest_thai_date: '1 Dec 2026',
  board_latest_thai_city: 'Bangkok',
  board_latest_thai_first: '272375',
  board_latest_thai_second: '051308, 095319, 254547, 893317, 937302',
  board_previous_thai_title: 'Previous Thai Lottery',
  board_previous_thai_name: 'Previous Thai Lottery Draw',
  board_previous_thai_date: '',
  board_previous_thai_city: '',
  board_previous_thai_first: '',
  board_previous_thai_second: '',
};
// Board defaults are seeded in lib/db.js (settings table).
function getBoards() {
  const out = {};
  for (const b of ['latest_prize', 'previous_prize', 'latest_thai', 'previous_thai']) {
    out[b] = {};
    for (const f of ['title', 'name', 'date', 'city', 'first', 'second']) {
      out[b][f] = (getSetting.get(`board_${b}_${f}`) || {}).value || '';
    }
  }
  return out;
}

const app = express();
const PORT = Number(process.env.PORT) || 3100;
app.set('trust proxy', 1); // Vercel sits behind a proxy

app.use(helmet({ contentSecurityPolicy: false }));
app.use(async (req, res, next) => {
  try { await init(); next(); }
  catch (e) { console.error('[db init]', e.message); res.status(500).json({ ok: false, error: 'Database connection failed. Check DATABASE_URL in Vercel settings.' }); }
});
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));

app.use(session({
  name: 'npb.sid',
  secret: process.env.SESSION_SECRET || process.env.JWT_SECRET || 'npb-dev-secret-change-me',
  store: new PgSessionStore(),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7 * 24 * 3600 * 1000 },
}));

// Uploaded images live in Postgres (Vercel has no permanent disk) and are
// served from /api/images/:id. Old /uploads/... paths simply 404.
app.get('/api/images/:id', async (req, res) => {
  const row = await db.prepare('SELECT mime, data FROM images WHERE id = ?').get(Number(req.params.id) || 0);
  if (!row) return res.status(404).json({ ok: false, error: 'Image not found.' });
  res.set('Content-Type', row.mime);
  res.set('Cache-Control', 'public, max-age=604800, immutable');
  res.send(Buffer.isBuffer(row.data) ? row.data : Buffer.from(row.data));
});

// ---------- helpers ----------
const publicUser = (u) => u ? { id: u.id, name: u.name, email: u.email, role: u.role } : null;
async function me(req) {
  if (!req.session.userId) return null;
  return (await db.prepare('SELECT id, name, email, role FROM users WHERE id = ?').get(req.session.userId)) || null;
}
const needLogin = async (req, res, next) => { const u = await me(req); if (!u) return res.status(401).json({ ok: false, error: 'Please log in first.' }); req.user = u; next(); };
// Full system control is Admin-only: settings, draw boards, banner, VIP
// code, users/roles, AdSense and draws management all sit behind needAdmin,
// so a Co-Admin (or member/guest) gets 403 there. A Co-Admin's only extra
// power over a member is posting/viewing GOLDEN papers (see below).
const needAdmin = async (req, res, next) => { const u = await me(req); if (!u || u.role !== 'admin') return res.status(403).json({ ok: false, error: 'Only the admin can do this. Co-Admins can post papers, but system settings are Admin-only.' }); req.user = u; next(); };
const isAdminUser = (u) => !!(u && u.role === 'admin');
const isCoAdminUser = (u) => !!(u && u.role === 'coadmin');
// Co-Admins upload Golden papers, so like the admin they bypass the VIP
// code lock when viewing them; everyone else needs the VIP code.
const canSeeGolden = (u) => isAdminUser(u) || isCoAdminUser(u);
const canPostGolden = canSeeGolden;

// GOLDEN PAPER code lock (Prize Bond 'vip' + Thai Lottery 'thai-vip'):
// numbers + image are hidden from EVERYONE except the admin, a Co-Admin
// (who uploads Golden papers, so bypasses the code like the admin) and a visitor
// who has unlocked with the VIP username + password code the admin gave
// them (session flag). A normal logged-in account alone does NOT unlock
// Golden papers. The VIP password itself is never sent to the browser.
function vipPasswordSet() {
  const h = (getSetting.get('vip_password_hash') || {}).value || '';
  return !!h;
}
// ---------- VIP code draw limit ----------
// A VIP code given to a buyer works for a fixed number of draws (admin
// chooses, default 2). vip_draws_remaining drops by 1 when a draw
// completes — automatically when the admin updates the Latest Prize Bond
// board with a new draw (name/date change), or via the manual
// "Draw complete" button in the Admin Panel. At 0 the code is expired:
// Golden Paper locks again for code holders (admin/co-admin unaffected)
// until the admin sets a new code, which resets the counter. Sessions
// remember the code version they unlocked with, so setting a new code
// also ends every session unlocked with the old code.
function vipDrawsRemaining() {
  const n = parseInt((getSetting.get('vip_draws_remaining') || {}).value, 10);
  return Number.isNaN(n) ? 2 : Math.max(0, n); // missing setting (old DB) = default 2
}
function vipDrawsTotal() {
  const n = parseInt((getSetting.get('vip_draws_total') || {}).value, 10);
  return Number.isNaN(n) || n < 1 ? 2 : n;
}
function vipCodeVersion() {
  return (getSetting.get('vip_code_version') || {}).value || '1';
}
function vipExpired() { return vipPasswordSet() && vipDrawsRemaining() <= 0; }
function vipUnlocked(req) {
  return !!req.session.vipUnlocked
    && String(req.session.vipCodeVersion || '') === String(vipCodeVersion())
    && vipDrawsRemaining() > 0;
}
function vipState() {
  return {
    password_set: vipPasswordSet(),
    draws_remaining: vipDrawsRemaining(),
    draws_total: vipDrawsTotal(),
    expired: vipExpired(),
  };
}
function decrementVipDraw() {
  const next = Math.max(0, vipDrawsRemaining() - 1); // never below 0
  setSetting.run('vip_draws_remaining', String(next));
  return next;
}
function vipExpiredMessage() {
  const wa = (getSetting.get('whatsapp_number') || {}).value || '03430391598';
  return `Your VIP code has expired — its draws are complete. Please contact Admin on WhatsApp (${wa}) for a new VIP code.`;
}
function fmtDate(v) {
  // Frontend expects SQLite-style 'YYYY-MM-DD HH:MM:SS' (it appends 'Z').
  if (!v) return v;
  const d = v instanceof Date ? v : new Date(v);
  return Number.isNaN(d.getTime()) ? v : d.toISOString().slice(0, 19).replace('T', ' ');
}
function shapePost(row, user, unlocked) {
  const out = { ...row, pinned: !!row.pinned, created_at: fmtDate(row.created_at) };
  if (LOCKED_SECTIONS.includes(row.section) && !canSeeGolden(user) && !unlocked) { out.numbers = ''; out.image_path = null; out.locked = true; }
  return out;
}
// Advertisement banner image uploaded by the admin (path like /uploads/xxx.jpg,
// stored in settings; empty string = no banner, placeholder is shown instead).
function adBannerUrl() {
  return (getSetting.get('advertisement_banner_url') || {}).value || '';
}
// Custom header (top) banner uploaded by the admin; empty = default
// /assets/header-banner.jpg is shown. Stored in the DB like the ad banner.
function headerBannerUrl() {
  return (getSetting.get('header_banner_url') || {}).value || '';
}
function publicSettingsPayload() {
  const s = getPublicSettings();
  const co = s.coadmin_whatsapp_number || '03344040329';
  return { ...s, whatsapp_link: waLink(s.whatsapp_number), coadmin_whatsapp_number: co,
    coadmin_whatsapp_link: waLink(co), vip_password_set: vipPasswordSet(),
    vip_draws_remaining: vipDrawsRemaining(), vip_draws_total: vipDrawsTotal(), vip_expired: vipExpired(),
    advertisement_banner_url: adBannerUrl(), header_banner_url: headerBannerUrl() };
}
function todayStr() { return new Date().toISOString().slice(0, 10); }
async function visitorStats() {
  const total = Number((await db.prepare('SELECT COUNT(*) c FROM visits').get()).c);
  const unique = Number((await db.prepare('SELECT COUNT(DISTINCT visitor_id) c FROM visits').get()).c);
  const today = Number((await db.prepare('SELECT COUNT(*) c FROM visits WHERE day = ?').get(todayStr())).c);
  const online = Number((await db.prepare('SELECT COUNT(*) c FROM visitor_presence WHERE last_seen > ?').get(Date.now() - 90 * 1000)).c);
  const since = new Date(Date.now() - 6 * 24 * 3600 * 1000).toISOString().slice(0, 10);
  const last7 = (await db.prepare('SELECT day, COUNT(*) c FROM visits WHERE day >= ? GROUP BY day ORDER BY day').all(since))
    .map((r) => ({ day: r.day, c: Number(r.c) }));
  return { total_visits: total, unique_visitors: unique, today_visits: today, online_now: online, last_7_days: last7 };
}

// ---------- health / settings ----------
app.get('/api/health', (req, res) => res.json({ ok: true }));
app.get('/api/settings/public', async (req, res) => {
  res.json({ ok: true, settings: publicSettingsPayload(), boards: getBoards() });
});
app.get('/api/boards', (req, res) => res.json({ ok: true, boards: getBoards() }));
// Saving board fields. A NEW draw result on the Latest Prize Bond board —
// its draw name or date changed to a new non-empty value — completes one
// draw, so the VIP code's draws remaining drops by 1 (once per save, even
// if name and date both change). Corrections to numbers/city/title, other
// boards, and re-saving unchanged values never decrement. (Adding the
// draw under "Prize Bond Draws for Check" does not decrement either, so
// entering the same draw in both places counts it only once.)
function applyBoardUpdates(body) {
  const oldName = (getSetting.get('board_latest_prize_name') || {}).value || '';
  const oldDate = (getSetting.get('board_latest_prize_date') || {}).value || '';
  const newName = body.board_latest_prize_name !== undefined ? String(body.board_latest_prize_name).trim() : oldName;
  const newDate = body.board_latest_prize_date !== undefined ? String(body.board_latest_prize_date).trim() : oldDate;
  const newDraw = (newName && newName !== oldName) || (newDate && newDate !== oldDate);
  for (const k of BOARD_KEYS) if (body[k] !== undefined) setSetting.run(k, String(body[k]).trim());
  if (newDraw) decrementVipDraw();
  return !!newDraw;
}
app.post('/api/admin/boards', needAdmin, async (req, res) => {
  const decremented = applyBoardUpdates(req.body || {});
  res.json({ ok: true, boards: getBoards(), vip_draw_decremented: decremented, ...vipState() });
});

// ---------- VIP access (username + password set by the admin) ----------
// The real password is stored only as a bcrypt hash in settings and is NEVER
// sent to the browser; the check happens on the server. A correct unlock sets
// a session flag, so the visitor stays unlocked for that session.
app.get('/api/vip/status', (req, res) => res.json({ ok: true, ...vipState(), unlocked: vipUnlocked(req) }));
app.post('/api/vip/unlock', async (req, res) => {
  if (!vipPasswordSet()) return res.status(400).json({ ok: false, error: 'No VIP password has been set by the admin yet.' });
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  const savedUser = (getSetting.get('vip_username') || {}).value || '';
  const savedHash = (getSetting.get('vip_password_hash') || {}).value || '';
  if (username !== savedUser || !bcrypt.compareSync(password, savedHash)) {
    return res.status(401).json({ ok: false, error: 'Wrong VIP username or password.' });
  }
  if (vipDrawsRemaining() <= 0) {
    // Correct code, but its draws are complete — it no longer unlocks.
    req.session.vipUnlocked = false;
    return res.status(403).json({ ok: false, expired: true, ...vipState(), error: vipExpiredMessage() });
  }
  req.session.vipUnlocked = true;
  req.session.vipCodeVersion = vipCodeVersion();
  res.json({ ok: true, ...vipState(), unlocked: true });
});
app.post('/api/vip/lock', async (req, res) => { req.session.vipUnlocked = false; req.session.vipCodeVersion = ''; res.json({ ok: true }); });
app.post('/api/admin/vip-access', needAdmin, async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!password) {
    // Empty password = remove the VIP lock entirely.
    setSetting.run('vip_username', '');
    setSetting.run('vip_password_hash', '');
    setSetting.run('vip_draws_remaining', '0');
    setSetting.run('vip_code_version', String((parseInt(vipCodeVersion(), 10) || 1) + 1));
    return res.json({ ok: true, ...vipState() });
  }
  if (!username) return res.status(400).json({ ok: false, error: 'Please enter a VIP username.' });
  if (password.length < 4) return res.status(400).json({ ok: false, error: 'The VIP password must be at least 4 characters.' });
  // "Valid for how many draws" — default 2 when the field is not sent.
  const rawDraws = req.body.draws ?? req.body.draws_allowed ?? req.body.valid_draws ?? req.body.vip_draws;
  const draws = rawDraws === undefined || rawDraws === '' ? 2 : Number(rawDraws);
  if (!Number.isInteger(draws) || draws < 1 || draws > 100) {
    return res.status(400).json({ ok: false, error: 'Please enter how many draws this VIP code is valid for (1 to 100, default 2).' });
  }
  // Setting a (new) code resets the counter and ends sessions unlocked
  // with the old code. The password is stored only as a bcrypt hash.
  setSetting.run('vip_username', username);
  setSetting.run('vip_password_hash', bcrypt.hashSync(password, 12));
  setSetting.run('vip_draws_total', String(draws));
  setSetting.run('vip_draws_remaining', String(draws));
  setSetting.run('vip_code_version', String((parseInt(vipCodeVersion(), 10) || 1) + 1));
  res.json({ ok: true, ...vipState() });
});
// Manual draw completion (Admin Panel "Draw complete" button): one draw
// kam, never below 0. Admin-only — a Co-Admin/member gets 403.
app.post('/api/admin/vip-access/draw-complete', needAdmin, async (req, res) => {
  if (!vipPasswordSet()) return res.status(400).json({ ok: false, error: 'No VIP code is set yet — set a VIP code first.' });
  decrementVipDraw();
  res.json({ ok: true, ...vipState() });
});

// ---------- visitor counter ----------
app.post('/api/visits/track', async (req, res) => {
  const vid = String(req.body.visitor_id || '').slice(0, 64) || crypto.randomUUID();
  const now = Date.now();
  await db.prepare('INSERT INTO visitor_presence (visitor_id, last_seen) VALUES (?, ?) ON CONFLICT (visitor_id) DO UPDATE SET last_seen = EXCLUDED.last_seen').run(vid, now);
  if (req.body.count === true) {
    await db.prepare('INSERT INTO visits (visitor_id, day) VALUES (?, ?)').run(vid, todayStr());
  }
  res.json({ ok: true, visitor_id: vid, stats: await visitorStats() });
});
app.get('/api/visits/stats', async (req, res) => res.json({ ok: true, stats: await visitorStats() }));

// ---------- auth ----------
// Owner admin Gmail login: this email is reserved for the admin. The first
// time he logs in with it, he sets his own password (stored bcrypt hash
// only); after that, email + password opens the Admin Panel. Nobody else
// can register with this email, and the password can only be changed from
// inside the Admin Panel (needAdmin).
const ADMIN_EMAIL = 'skartpalo@gmail.com';
const adminEmailUser = async () => await db.prepare('SELECT * FROM users WHERE email = ?').get(ADMIN_EMAIL);
const adminEmailPasswordSet = async () => { const u = await adminEmailUser(); return !!(u && u.role === 'admin' && u.password_hash && u.password_hash !== '__admin_email_unset__'); };
async function upsertAdminEmailUser(password) {
  const hash = bcrypt.hashSync(password, 12);
  const existing = await adminEmailUser();
  if (existing) {
    await db.prepare("UPDATE users SET name = 'Admin', password_hash = ?, role = 'admin' WHERE id = ?").run(hash, existing.id);
    return await db.prepare('SELECT * FROM users WHERE id = ?').get(existing.id);
  }
  const info = await db.prepare("INSERT INTO users (name, email, password_hash, role) VALUES ('Admin', ?, ?, 'admin')").run(ADMIN_EMAIL, hash);
  return await db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
}
// First-time setup only: once the admin password is set this is closed.
app.post('/api/auth/admin-email/setup', async (req, res) => {
  const email = String(req.body.email || ADMIN_EMAIL).trim().toLowerCase();
  const password = String(req.body.password || '');
  if (email !== ADMIN_EMAIL) return res.status(400).json({ ok: false, error: 'This setup is only for the admin Gmail.' });
  if (await adminEmailPasswordSet()) return res.status(403).json({ ok: false, error: 'Admin password is already set. Please login with your password.' });
  if (password.length < 4) return res.status(400).json({ ok: false, error: 'Please set an admin password of at least 4 characters.' });
  const u = await upsertAdminEmailUser(password);
  req.session.userId = u.id;
  res.json({ ok: true, user: publicUser(u), admin_password_set: true });
});
// Change the admin Gmail password — Admin Panel only (member/co-admin: 403).
app.post('/api/admin/admin-email/password', needAdmin, async (req, res) => {
  const password = String(req.body.password || req.body.new_password || '');
  if (password.length < 4) return res.status(400).json({ ok: false, error: 'Please enter a new admin password of at least 4 characters.' });
  await upsertAdminEmailUser(password);
  res.json({ ok: true, admin_email: ADMIN_EMAIL });
});
app.post('/api/auth/register', async (req, res) => {
  // Login row sends User/Mobile as `identifier`: an email is used as-is, a
  // mobile number / username becomes the account name with an internal
  // placeholder email (never shown), so Sign In works with mobile + password.
  const identifier = String(req.body.identifier || req.body.mobile || '').trim();
  let name = String(req.body.name || '').trim();
  let email = String(req.body.email || '').trim().toLowerCase();
  if (!email && identifier) {
    if (identifier.includes('@')) { email = identifier.toLowerCase(); if (!name) name = identifier.split('@')[0]; }
    else {
      if (!name) name = identifier;
      email = identifier.replace(/[^a-z0-9]/gi, '').toLowerCase() + '@nationalprizebond.local';
    }
  }
  const password = String(req.body.password || '');
  if (!name || !email.includes('@') || password.length < 4) return res.status(400).json({ ok: false, error: 'Please provide a name or mobile number and a password of at least 4 characters.' });
  if (email === ADMIN_EMAIL) return res.status(400).json({ ok: false, error: 'This Gmail is reserved for the admin. Please use the Login button.' });
  if (await db.prepare('SELECT 1 FROM users WHERE email = ?').get(email)) return res.status(400).json({ ok: false, error: 'An account with this email already exists. Please log in.' });
  const isFirst = await db.prepare('SELECT COUNT(*) c FROM users').get().c === 0;
  const hash = bcrypt.hashSync(password, 12);
  const info = await db.prepare('INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)').run(name, email, hash, isFirst ? 'admin' : 'member');
  req.session.userId = info.lastInsertRowid;
  res.json({ ok: true, user: publicUser(await db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid)), first_admin: isFirst });
});
app.post('/api/auth/login', async (req, res) => {
  // User/Mobile row: accept email, username, or mobile number as identifier.
  const identifier = String(req.body.identifier || req.body.mobile || req.body.email || '').trim();
  const email = identifier.toLowerCase();
  const mobileEmail = identifier.replace(/[^a-z0-9]/gi, '').toLowerCase() + '@nationalprizebond.local';
  const password = String(req.body.password || '');
  if (email === ADMIN_EMAIL) {
    if (!await adminEmailPasswordSet()) return res.status(409).json({ ok: false, need_admin_password_setup: true, error: 'Set your admin password first.' });
    const admin = await adminEmailUser();
    if (!bcrypt.compareSync(password, admin.password_hash)) return res.status(401).json({ ok: false, error: 'Admin Gmail or password is incorrect.' });
    req.session.userId = admin.id;
    return res.json({ ok: true, user: publicUser(admin) });
  }
  const u = await db.prepare('SELECT * FROM users WHERE email = ? OR email = ? OR lower(name) = ?').get(email, mobileEmail, email);
  if (!u || !bcrypt.compareSync(password, u.password_hash)) return res.status(401).json({ ok: false, error: 'User/Mobile or password is incorrect.' });
  req.session.userId = u.id;
  res.json({ ok: true, user: publicUser(u) });
});
app.post('/api/auth/logout', async (req, res) => { req.session.destroy(() => res.json({ ok: true })); });
app.get('/api/auth/me', async (req, res) => res.json({ ok: true, user: publicUser(await me(req)) }));

// ---------- posts ----------
app.get('/api/posts', async (req, res) => {
  await deleteOldPosts();
  const user = await me(req);
  const section = String(req.query.section || '');
  const rows = section
    ? await db.prepare('SELECT * FROM posts WHERE section = ? ORDER BY pinned DESC, created_at DESC, id DESC').all(section)
    : await db.prepare('SELECT * FROM posts ORDER BY pinned DESC, created_at DESC, id DESC').all();
  res.json({ ok: true, posts: rows.map((r) => shapePost(r, user, vipUnlocked(req))) });
});
app.get('/api/posts/:id', async (req, res) => {
  await deleteOldPosts();
  const row = await db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  res.json({ ok: true, post: shapePost(row, await me(req), vipUnlocked(req)) });
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ok = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'].includes(file.mimetype);
    cb(ok ? null : new Error('Only JPG, PNG, WebP or GIF images (up to 8MB) are allowed.'), ok);
  },
});
async function saveImage(req) {
  if (!req.file) return null;
  const info = await db.prepare('INSERT INTO images (mime, data) VALUES (?, ?)').run(req.file.mimetype, req.file.buffer);
  return '/api/images/' + info.lastInsertRowid;
}
async function deleteImage(p) {
  const m = String(p || '').match(/^\/api\/images\/(\d+)$/);
  if (m) { try { await db.prepare('DELETE FROM images WHERE id = ?').run(Number(m[1])); } catch (_) {} }
}
function discardUpload(req) { /* memory storage: nothing on disk to discard */ }

// ---------- auto-delete for old papers ----------
// Every paper is SAVED in the server database (including image/GIF).
// Old papers are deleted automatically, image file included.
// Cleanup runs on server start, every 24 hours, and when the papers list is
// fetched, so old papers are never shown. The admin can also delete any paper
// at any time (DELETE /api/posts/:id, admin or author).
async function deleteOldPosts() {
  const cutoff = new Date(Date.now() - 30 * 24 * 3600 * 1000).toISOString();
  const rows = await db.prepare('SELECT id, image_path FROM posts WHERE created_at < ?').all(cutoff);
  for (const r of rows) { await deleteImage(r.image_path); await db.prepare('DELETE FROM posts WHERE id = ?').run(r.id); }
  if (rows.length) console.log(`[cleanup] Deleted ${rows.length} old papers.`);
  return rows.length;
}
// Serverless: no background timer — cleanup runs when the papers list is
// fetched and from the Admin Panel cleanup button.

app.post('/api/posts', needLogin, upload.single('image'), async (req, res) => {
  const user = await me(req);
  const section = String(req.body.section || '');
  const title = String(req.body.title || '').trim();
  const numbers = String(req.body.numbers || '').trim();
  const detail = String(req.body.detail || '').trim();
  if (!POST_SECTIONS.includes(section)) { discardUpload(req); return res.status(400).json({ ok: false, error: 'Invalid section.' }); }
  // GOLDEN (vip / thai-vip): Admin + Co-Admin only. Guess, Winning and
  // Record (Prize Bond + Thai) stay open to every logged-in user, so a
  // Co-Admin posts in all eight sections; a member is 403 on Golden only.
  if (LOCKED_SECTIONS.includes(section) && !canPostGolden(user)) { discardUpload(req); return res.status(403).json({ ok: false, error: 'The GOLDEN PAPER section is locked — VIP 6 DRAW PAPER FEES 3000, Final Short Fees 3000. Only the Admin and Co-Admin can post there.' }); }
  if (!title) { discardUpload(req); return res.status(400).json({ ok: false, error: 'A title is required.' }); }
  const image_path = await saveImage(req);
  const info = await db.prepare('INSERT INTO posts (section, title, numbers, detail, image_path, author_id, author_name) VALUES (?,?,?,?,?,?,?)')
    .run(section, title, numbers, detail, image_path, user.id, user.name);
  res.json({ ok: true, post: shapePost(await db.prepare('SELECT * FROM posts WHERE id = ?').get(info.lastInsertRowid), user, vipUnlocked(req)) });
});

app.put('/api/posts/:id', needLogin, upload.single('image'), async (req, res) => {
  const user = await me(req);
  const row = await db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  if (user.role !== 'admin' && row.author_id !== user.id) return res.status(403).json({ ok: false, error: 'You cannot edit this post.' });
  if (LOCKED_SECTIONS.includes(row.section) && !canPostGolden(user)) { discardUpload(req); return res.status(403).json({ ok: false, error: 'Only the Admin and Co-Admin can edit GOLDEN PAPER posts.' }); }
  let image_path = row.image_path;
  if (req.body.clearImage === '1' || req.body.clearImage === 'true') { await deleteImage(image_path); image_path = null; }
  const ni = await saveImage(req);
  if (ni) { await deleteImage(image_path); image_path = ni; }
  await db.prepare('UPDATE posts SET title=?, numbers=?, detail=?, image_path=? WHERE id=?').run(
    String(req.body.title || row.title).trim(), String(req.body.numbers ?? row.numbers).trim(),
    String(req.body.detail ?? row.detail).trim(), image_path, row.id);
  res.json({ ok: true, post: shapePost(await db.prepare('SELECT * FROM posts WHERE id = ?').get(row.id), user, vipUnlocked(req)) });
});
// Delete only the image from a post; the post itself stays.
// Admin can do this for any post; a Co-Admin/member only for their own post.
app.delete('/api/posts/:id/image', needLogin, async (req, res) => {
  const user = await me(req);
  const row = await db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  if (user.role !== 'admin' && row.author_id !== user.id) return res.status(403).json({ ok: false, error: 'You cannot delete the image from this post.' });
  await deleteImage(row.image_path);
  await db.prepare('UPDATE posts SET image_path = NULL WHERE id = ?').run(row.id);
  res.json({ ok: true, post: shapePost(await db.prepare('SELECT * FROM posts WHERE id = ?').get(row.id), user, vipUnlocked(req)) });
});
app.delete('/api/posts/:id', needLogin, async (req, res) => {
  const user = await me(req);
  const row = await db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  if (user.role !== 'admin' && row.author_id !== user.id) return res.status(403).json({ ok: false, error: 'You cannot delete this post.' });
  await deleteImage(row.image_path);
  await db.prepare('DELETE FROM posts WHERE id = ?').run(row.id);
  res.json({ ok: true });
});
app.post('/api/posts/:id/pin', needAdmin, async (req, res) => {
  const row = await db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  await db.prepare('UPDATE posts SET pinned = ? WHERE id = ?').run(row.pinned ? 0 : 1, row.id);
  res.json({ ok: true, pinned: !row.pinned });
});

// ---------- admin ----------
app.get('/api/admin/users', needAdmin, async (req, res) => {
  res.json({ ok: true, users: (await db.prepare('SELECT id, name, email, role, created_at FROM users ORDER BY created_at').all()).map((u) => ({ ...u, created_at: fmtDate(u.created_at) })) });
});
// Admin-only: promote/demote any user between member / coadmin / admin.
// A Co-Admin cannot reach this (needAdmin -> 403), so Co-Admins cannot
// promote themselves or anyone else. The admin cannot change their own
// role here, so the site can never be left without its admin by accident.
app.post('/api/admin/users/:id/role', needAdmin, async (req, res) => {
  const role = String(req.body.role || '');
  if (!ROLES.includes(role)) return res.status(400).json({ ok: false, error: 'Invalid role. Use member, coadmin or admin.' });
  const target = await db.prepare('SELECT id, name, email, role FROM users WHERE id = ?').get(req.params.id);
  if (!target) return res.status(404).json({ ok: false, error: 'User not found.' });
  if (target.id === req.user.id) return res.status(400).json({ ok: false, error: 'You cannot change your own role.' });
  if (target.email === ADMIN_EMAIL) return res.status(400).json({ ok: false, error: 'The admin Gmail account always stays ADMIN.' });
  await db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, target.id);
  res.json({ ok: true, user: await db.prepare('SELECT id, name, email, role FROM users WHERE id = ?').get(target.id) });
});
app.post('/api/admin/settings', needAdmin, async (req, res) => {
  const allowed = ['mobile_number', 'whatsapp_number', 'coadmin_whatsapp_number', 'announcement', 'vip_note',
    'announcement_ticker', 'upcoming_draw_name', 'upcoming_draw_at',
    'ads_enabled', 'adsense_publisher_id', 'ad_slot_header', 'ad_slot_infeed', 'ad_slot_footer', ...BOARD_KEYS];
  // Admin/Co-Admin numbers drive every SEND MESSAGE / WhatsApp link on the
  // site, so reject anything that is not a plausible phone number.
  for (const k of ['whatsapp_number', 'coadmin_whatsapp_number', 'mobile_number']) {
    if (req.body[k] !== undefined && String(req.body[k]).trim() !== '') {
      const digits = String(req.body[k]).replace(/\D/g, '');
      if (digits.length < 10 || digits.length > 15) {
        return res.status(400).json({ ok: false, error: 'Please enter a valid mobile/WhatsApp number (10-15 digits), e.g. 03430391598.' });
      }
    }
  }
  if ((req.body.whatsapp_number !== undefined && !String(req.body.whatsapp_number).trim())
      || (req.body.coadmin_whatsapp_number !== undefined && !String(req.body.coadmin_whatsapp_number).trim())) {
    return res.status(400).json({ ok: false, error: 'Admin and Co-Admin WhatsApp numbers cannot be empty.' });
  }
  // Upcoming-draw countdown: empty date = hidden on Home; a set date must parse.
  if (req.body.upcoming_draw_at !== undefined && String(req.body.upcoming_draw_at).trim()
      && Number.isNaN(Date.parse(String(req.body.upcoming_draw_at).trim()))) {
    return res.status(400).json({ ok: false, error: 'Please pick a valid upcoming draw date and time, or leave it empty to hide the countdown.' });
  }
  const caps = { announcement_ticker: 500, upcoming_draw_name: 120 };
  for (const k of allowed) if (req.body[k] !== undefined && !BOARD_KEYS.includes(k)) {
    let v = String(req.body[k]).trim();
    if (caps[k]) v = v.slice(0, caps[k]);
    setSetting.run(k, v);
  }
  // Board fields can also arrive here — route them through the same
  // new-draw detection so a Latest Prize Bond name/date change counts
  // one completed VIP draw exactly like the board form does.
  const decremented = applyBoardUpdates(req.body || {});
  res.json({ ok: true, settings: publicSettingsPayload(), vip_draw_decremented: decremented, ...vipState() });
});
app.get('/api/admin/stats', needAdmin, async (req, res) => {
  const all = getAllSettings();
  delete all.vip_password_hash; // the hash is never sent to the browser, not even to the admin
  res.json({ ok: true, stats: await visitorStats(), settings: { ...all, vip_password_set: vipPasswordSet(),
    vip_draws_remaining: vipDrawsRemaining(), vip_draws_total: vipDrawsTotal(), vip_expired: vipExpired() } });
});
// The admin can also run the cleanup manually (in addition to deleting papers).
app.post('/api/admin/cleanup', needAdmin, async (req, res) => res.json({ ok: true, deleted: await deleteOldPosts() }));

// ---------- advertisement banner (admin only) ----------
// The admin uploads one banner image; it is stored in the DB (served at
// /api/images/...) and its path is saved in settings as advertisement_banner_url,
// which /api/settings/public exposes so every visitor sees it in the
// Advertisement sections. Removing it clears the setting and deletes the file,
// so the "Advertisement" placeholder shows again. needAdmin runs BEFORE the
// upload middleware, so members/guests are rejected before any file is saved.
function uploadBannerImage(req, res, next) {
  upload.any()(req, res, (err) => {
    if (err) return res.status(400).json({ ok: false, error: err.message || 'Image upload failed.' });
    req.file = (req.files && req.files[0]) || null;
    next();
  });
}
app.post('/api/admin/advertisement-banner', needAdmin, uploadBannerImage, async (req, res) => {
  if (!req.file) return res.status(400).json({ ok: false, error: 'Please choose a banner image first.' });
  const old = adBannerUrl();
  const bannerPath = await saveImage(req);
  if (old && old !== bannerPath && old.startsWith('/api/images/')) await deleteImage(old);
  setSetting.run('advertisement_banner_url', bannerPath);
  res.json({ ok: true, advertisement_banner_url: bannerPath });
});
async function removeAdBanner(req, res) {
  const old = adBannerUrl();
  if (old && old.startsWith('/api/images/')) await deleteImage(old);
  setSetting.run('advertisement_banner_url', '');
  res.json({ ok: true, advertisement_banner_url: '' });
}
app.delete('/api/admin/advertisement-banner', needAdmin, removeAdBanner);
app.post('/api/admin/advertisement-banner/remove', needAdmin, removeAdBanner);

// ---------- header (top) banner (admin only) ----------
// Same pattern as the advertisement banner: needAdmin runs BEFORE the upload
// middleware, so a Co-Admin/member/guest gets 403 before any file is saved.
// The uploaded image replaces /assets/header-banner.jpg in the page header;
// removing it resets to that default. The default file is never deleted
// (only /api/images/ paths are deleted). Note: numbers baked into a banner
// IMAGE do not change when the WhatsApp number settings change.
app.post('/api/admin/header-banner', needAdmin, uploadBannerImage, async (req, res) => {
  if (!req.file) return res.status(400).json({ ok: false, error: 'Please choose a header banner image first.' });
  const old = headerBannerUrl();
  const bannerPath = await saveImage(req);
  if (old && old !== bannerPath && old.startsWith('/api/images/')) await deleteImage(old);
  setSetting.run('header_banner_url', bannerPath);
  res.json({ ok: true, header_banner_url: bannerPath });
});
async function removeHeaderBanner(req, res) {
  const old = headerBannerUrl();
  if (old && old.startsWith('/api/images/')) await deleteImage(old);
  setSetting.run('header_banner_url', '');
  res.json({ ok: true, header_banner_url: '' });
}
app.delete('/api/admin/header-banner', needAdmin, removeHeaderBanner);
app.post('/api/admin/header-banner/remove', needAdmin, removeHeaderBanner);

// ---------- prize bond draws & check ----------
// NO live SBP / National Savings lookup: there is no public live API, and the
// official CDNS number-search tool is offline. The admin enters winning numbers
// per draw (from the official draw list); visitors check against that list.
const DENOMS = [100, 200, 750, 1500, 7500, 15000, 25000, 40000];
const isSixDigit = (s) => /^\d{6}$/.test(String(s || '').trim());
function parseNumList(v) {
  return String(v || '').split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
    .filter((x, i, a) => a.indexOf(x) === i);
}
async function drawSummary(row) {
  const counts = await db.prepare("SELECT prize, COUNT(*) c FROM draw_numbers WHERE draw_id = ? GROUP BY prize").all(row.id);
  const byPrize = Object.fromEntries(counts.map((c) => [c.prize, c.c]));
  return {
    id: row.id, denomination: row.denomination, draw_number: row.draw_number,
    draw_date: row.draw_date, city: row.city,
    first_amount: row.first_amount, second_amount: row.second_amount, third_amount: row.third_amount,
    first_count: byPrize.first || 0, second_count: byPrize.second || 0, third_count: byPrize.third || 0,
  };
}
async function drawFull(row) {
  const nums = await db.prepare('SELECT prize, number, amount FROM draw_numbers WHERE draw_id = ? ORDER BY prize, number').all(row.id);
  return { ...await drawSummary(row),
    first_numbers: nums.filter((n) => n.prize === 'first').map((n) => n.number),
    second_numbers: nums.filter((n) => n.prize === 'second').map((n) => n.number),
    third_numbers: nums.filter((n) => n.prize === 'third').map((n) => n.number),
  };
}
app.get('/api/draws', async (req, res) => {
  const denom = Number(req.query.denomination || 0);
  const rows = denom && DENOMS.includes(denom)
    ? await db.prepare('SELECT * FROM draws WHERE denomination = ? ORDER BY draw_number DESC').all(denom)
    : await db.prepare('SELECT * FROM draws ORDER BY denomination, draw_number DESC').all();
  res.json({ ok: true, draws: await Promise.all(rows.map((r) => drawSummary(r))) });
});
app.get('/api/draws/:id', async (req, res) => {
  const row = await db.prepare('SELECT * FROM draws WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Draw not found.' });
  // Public view: first/second numbers visible, 3rd-prize list count only (list is huge).
  const out = await drawFull(row); delete out.third_numbers;
  res.json({ ok: true, draw: out });
});
app.post('/api/draws/check', async (req, res) => {
  const denom = Number(req.body.denomination || 0);
  const drawId = Number(req.body.draw_id || 0);
  const number = String(req.body.number || '').trim();
  if (!DENOMS.includes(denom)) return res.status(400).json({ ok: false, error: 'Please select a denomination.' });
  if (!drawId) return res.status(400).json({ ok: false, error: 'Please select a draw.' });
  if (!isSixDigit(number)) return res.status(400).json({ ok: false, error: 'The bond number must be 6 digits — include leading zeros, e.g. 004521.' });
  const draw = await db.prepare('SELECT * FROM draws WHERE id = ? AND denomination = ?').get(drawId, denom);
  if (!draw) return res.status(404).json({ ok: false, error: 'Draw not found.' });
  const hit = await db.prepare('SELECT prize, amount FROM draw_numbers WHERE draw_id = ? AND number = ?').get(draw.id, number);
  const prizeName = hit ? (hit.prize === 'first' ? '1st Prize' : hit.prize === 'second' ? '2nd Prize' : '3rd Prize') : null;
  res.json({ ok: true, won: !!hit, prize: prizeName, amount: hit ? hit.amount : 0, number,
    draw: await drawSummary(draw) });
});
function validateDrawBody(req, res) {
  const denom = Number(req.body.denomination || 0);
  const draw_number = Number(req.body.draw_number || 0);
  const draw_date = String(req.body.draw_date || '').trim();
  const city = String(req.body.city || '').trim();
  const first_numbers = parseNumList(req.body.first_numbers || req.body.first_number || '');
  const second_numbers = parseNumList(req.body.second_numbers || '');
  const third_numbers = parseNumList(req.body.third_numbers || '');
  const first_amount = Number(req.body.first_amount || 0);
  const second_amount = Number(req.body.second_amount || 0);
  const third_amount = Number(req.body.third_amount || 0);
  if (!DENOMS.includes(denom)) return { error: 'Invalid denomination.' };
  if (!draw_number || draw_number < 1) return { error: 'Please enter a draw number.' };
  if (!draw_date) return { error: 'Please enter a draw date.' };
  if (!city) return { error: 'Please enter a city.' };
  if (first_numbers.length !== 1 || !isSixDigit(first_numbers[0])) return { error: 'The 1st prize number (6 digits) is required.' };
  if (second_numbers.length > 3 || second_numbers.some((n) => !isSixDigit(n))) return { error: '2nd prize: maximum 3 numbers, each 6 digits.' };
  if (third_numbers.some((n) => !isSixDigit(n))) return { error: 'Every number in the 3rd prize list must be 6 digits.' };
  return { denom, draw_number, draw_date, city, first_numbers, second_numbers, third_numbers, first_amount, second_amount, third_amount };
}
async function saveDrawNumbers(drawId, v) {
  const ins = await db.prepare('INSERT INTO draw_numbers (draw_id, prize, number, amount) VALUES (?, ?, ?, ?)');
  ins.run(drawId, 'first', v.first_numbers[0], v.first_amount);
  for (const n of v.second_numbers) ins.run(drawId, 'second', n, v.second_amount);
  for (const n of v.third_numbers) ins.run(drawId, 'third', n, v.third_amount);
}
app.get('/api/admin/draws', needAdmin, async (req, res) => {
  const rows = await db.prepare('SELECT * FROM draws ORDER BY denomination, draw_number DESC').all();
  res.json({ ok: true, draws: await Promise.all(rows.map((r) => drawFull(r))) });
});
app.post('/api/admin/draws', needAdmin, async (req, res) => {
  const v = validateDrawBody(req, res);
  if (v.error) return res.status(400).json({ ok: false, error: v.error });
  try {
    const info = await db.prepare('INSERT INTO draws (denomination, draw_number, draw_date, city, first_amount, second_amount, third_amount) VALUES (?,?,?,?,?,?,?)')
      .run(v.denom, v.draw_number, v.draw_date, v.city, v.first_amount, v.second_amount, v.third_amount);
    await saveDrawNumbers(info.lastInsertRowid, v);
    res.json({ ok: true, draw: drawFull(await db.prepare('SELECT * FROM draws WHERE id = ?').get(info.lastInsertRowid)) });
  } catch (e) {
    return res.status(400).json({ ok: false, error: 'This draw number already exists for this denomination — please edit it.' });
  }
});
app.put('/api/admin/draws/:id', needAdmin, async (req, res) => {
  const row = await db.prepare('SELECT * FROM draws WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Draw not found.' });
  const v = validateDrawBody(req, res);
  if (v.error) return res.status(400).json({ ok: false, error: v.error });
  try {
    await db.prepare('UPDATE draws SET denomination=?, draw_number=?, draw_date=?, city=?, first_amount=?, second_amount=?, third_amount=? WHERE id=?')
      .run(v.denom, v.draw_number, v.draw_date, v.city, v.first_amount, v.second_amount, v.third_amount, row.id);
    await db.prepare('DELETE FROM draw_numbers WHERE draw_id = ?').run(row.id);
    await saveDrawNumbers(row.id, v);
    res.json({ ok: true, draw: drawFull(await db.prepare('SELECT * FROM draws WHERE id = ?').get(row.id)) });
  } catch (e) {
    return res.status(400).json({ ok: false, error: 'This draw number already exists for this denomination.' });
  }
});
app.delete('/api/admin/draws/:id', needAdmin, async (req, res) => {
  const row = await db.prepare('SELECT * FROM draws WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Draw not found.' });
  await db.prepare('DELETE FROM draws WHERE id = ?').run(row.id);
  res.json({ ok: true });
});

// ---------- ads.txt (Google AdSense) ----------
// The Publisher ID comes from the Admin Panel; before that, a placeholder is served.
app.get('/ads.txt', async (req, res) => {
  const s = getAllSettings();
  const pub = String(s.adsense_publisher_id || '').trim();
  res.type('text/plain');
  if (pub) return res.send(`google.com, ${pub}, DIRECT, f08c47fec0942fa0\n`);
  res.send('# ads.txt — after Google AdSense approval, enter the Publisher ID in the Admin Panel,\n# then the line below is generated automatically: google.com, pub-XXXXXXXXXXXXXXXX, DIRECT, f08c47fec0942fa0\n');
});

// ---------- sitemap.xml (SEO) ----------
app.get('/sitemap.xml', async (req, res) => {
  const base = (process.env.SITE_URL || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
  const pages = ['', 'results', 'about', 'contact', 'privacy'];
  const urls = pages.map((p) => `  <url><loc>${base}/${p}</loc><changefreq>daily</changefreq><priority>${p === '' ? '1.0' : '0.8'}</priority></url>`).join('\n');
  res.type('application/xml');
  res.send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`);
});

// ---------- frontend ----------
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/') || req.path.startsWith('/api/images/')) return next();
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});
app.use((req, res) => res.status(404).json({ ok: false, error: 'Not found.' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('[server]', err.message);
  res.status(500).json({ ok: false, error: err.message || 'Something went wrong.' });
});

if (require.main === module) {
  app.listen(PORT, () => console.log(`[national-prize-bond] listening on http://localhost:${PORT}`));
}
module.exports = app;
