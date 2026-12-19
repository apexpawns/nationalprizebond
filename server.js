// National Prize Bond — Guess Paper and Winning Paper (deployable).
// Express + SQLite. One shared DB: a user posts a paper, EVERY visitor sees it.
require('dotenv').config();
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const multer = require('multer');

const { db, getAllSettings, getSetting, setSetting, getPublicSettings, waLink } = require('./lib/db');
require('./lib/db');
const SqliteSessionStore = require('./lib/sessionStore');

const app = express();
const PORT = Number(process.env.PORT) || 3100;
if (process.env.TRUST_PROXY) app.set('trust proxy', Number(process.env.TRUST_PROXY) || 1);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));

app.use(session({
  name: 'npb.sid',
  secret: process.env.SESSION_SECRET || 'dev-secret-change-me',
  store: new SqliteSessionStore(),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', maxAge: 7 * 24 * 3600 * 1000, secure: process.env.COOKIE_SECURE === '1' },
}));

const UPLOADS_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });
fs.writeFileSync(path.join(UPLOADS_DIR, '.gitkeep'), '');
app.use('/uploads', express.static(UPLOADS_DIR, { maxAge: '7d' }));

// ---------- helpers ----------
const publicUser = (u) => u ? { id: u.id, name: u.name, email: u.email, role: u.role } : null;
function me(req) {
  if (!req.session.userId) return null;
  return db.prepare('SELECT id, name, email, role FROM users WHERE id = ?').get(req.session.userId) || null;
}
const needLogin = (req, res, next) => { if (!me(req)) return res.status(401).json({ ok: false, error: 'Please log in first.' }); next(); };
const needAdmin = (req, res, next) => { const u = me(req); if (!u || u.role !== 'admin') return res.status(403).json({ ok: false, error: 'Only the admin can do this.' }); req.user = u; next(); };

// VIP hiding: VIP numbers + image are hidden unless the visitor is logged in
// OR has unlocked the VIP section with the admin-set VIP username + password
// (session flag). The VIP password itself is never sent to the browser.
function vipUnlocked(req) { return !!req.session.vipUnlocked; }
function shapePost(row, user, unlocked) {
  const out = { ...row, pinned: !!row.pinned };
  if (row.section === 'vip' && !user && !unlocked) { out.numbers = ''; out.image_path = null; out.locked = true; }
  return out;
}
function vipPasswordSet() {
  const h = (getSetting.get('vip_password_hash') || {}).value || '';
  return !!h;
}
// Advertisement banner image uploaded by the admin (path like /uploads/xxx.jpg,
// stored in settings; empty string = no banner, placeholder is shown instead).
function adBannerUrl() {
  return (getSetting.get('advertisement_banner_url') || {}).value || '';
}
function todayStr() { return new Date().toISOString().slice(0, 10); }
function visitorStats() {
  const total = db.prepare('SELECT COUNT(*) c FROM visits').get().c;
  const unique = db.prepare('SELECT COUNT(DISTINCT visitor_id) c FROM visits').get().c;
  const today = db.prepare('SELECT COUNT(*) c FROM visits WHERE day = ?').get(todayStr()).c;
  const online = db.prepare('SELECT COUNT(*) c FROM visitor_presence WHERE last_seen > ?').get(Date.now() - 90 * 1000).c;
  const last7 = db.prepare("SELECT day, COUNT(*) c FROM visits WHERE day >= date('now','-6 days') GROUP BY day ORDER BY day").all();
  return { total_visits: total, unique_visitors: unique, today_visits: today, online_now: online, last_7_days: last7 };
}

// ---------- health / settings ----------
app.get('/api/health', (req, res) => res.json({ ok: true }));
app.get('/api/settings/public', (req, res) => {
  const s = getPublicSettings();
  const co = (getSetting.get('coadmin_whatsapp_number') || {}).value || '03344040329';
  res.json({ ok: true, settings: { ...s, whatsapp_link: waLink(s.whatsapp_number), coadmin_whatsapp_number: co, coadmin_whatsapp_link: waLink(co), vip_password_set: vipPasswordSet(), advertisement_banner_url: adBannerUrl() } });
});

// ---------- VIP access (username + password set by the admin) ----------
// The real password is stored only as a bcrypt hash in settings and is NEVER
// sent to the browser; the check happens on the server. A correct unlock sets
// a session flag, so the visitor stays unlocked for that session.
app.get('/api/vip/status', (req, res) => res.json({ ok: true, password_set: vipPasswordSet(), unlocked: vipUnlocked(req) }));
app.post('/api/vip/unlock', (req, res) => {
  if (!vipPasswordSet()) return res.status(400).json({ ok: false, error: 'No VIP password has been set by the admin yet.' });
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  const savedUser = (getSetting.get('vip_username') || {}).value || '';
  const savedHash = (getSetting.get('vip_password_hash') || {}).value || '';
  if (username !== savedUser || !bcrypt.compareSync(password, savedHash)) {
    return res.status(401).json({ ok: false, error: 'Wrong VIP username or password.' });
  }
  req.session.vipUnlocked = true;
  res.json({ ok: true });
});
app.post('/api/vip/lock', (req, res) => { req.session.vipUnlocked = false; res.json({ ok: true }); });
app.post('/api/admin/vip-access', needAdmin, (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!password) {
    // Empty password = remove the VIP lock entirely.
    setSetting.run('vip_username', '');
    setSetting.run('vip_password_hash', '');
    return res.json({ ok: true, password_set: false });
  }
  if (!username) return res.status(400).json({ ok: false, error: 'Please enter a VIP username.' });
  if (password.length < 4) return res.status(400).json({ ok: false, error: 'The VIP password must be at least 4 characters.' });
  setSetting.run('vip_username', username);
  setSetting.run('vip_password_hash', bcrypt.hashSync(password, 12));
  res.json({ ok: true, password_set: true });
});

// ---------- visitor counter ----------
app.post('/api/visits/track', (req, res) => {
  const vid = String(req.body.visitor_id || '').slice(0, 64) || crypto.randomUUID();
  const now = Date.now();
  db.prepare('INSERT OR REPLACE INTO visitor_presence (visitor_id, last_seen) VALUES (?, ?)').run(vid, now);
  if (req.body.count === true) {
    db.prepare('INSERT INTO visits (visitor_id, day) VALUES (?, ?)').run(vid, todayStr());
  }
  res.json({ ok: true, visitor_id: vid, stats: visitorStats() });
});
app.get('/api/visits/stats', (req, res) => res.json({ ok: true, stats: visitorStats() }));

// ---------- auth ----------
app.post('/api/auth/register', (req, res) => {
  const name = String(req.body.name || '').trim();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  if (!name || !email.includes('@') || password.length < 4) return res.status(400).json({ ok: false, error: 'Please provide a name, a valid email and a password of at least 4 characters.' });
  if (db.prepare('SELECT 1 FROM users WHERE email = ?').get(email)) return res.status(400).json({ ok: false, error: 'An account with this email already exists. Please log in.' });
  const isFirst = db.prepare('SELECT COUNT(*) c FROM users').get().c === 0;
  const hash = bcrypt.hashSync(password, 12);
  const info = db.prepare('INSERT INTO users (name, email, password_hash, role) VALUES (?, ?, ?, ?)').run(name, email, hash, isFirst ? 'admin' : 'member');
  req.session.userId = info.lastInsertRowid;
  res.json({ ok: true, user: publicUser(db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid)), first_admin: isFirst });
});
app.post('/api/auth/login', (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');
  const u = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!u || !bcrypt.compareSync(password, u.password_hash)) return res.status(401).json({ ok: false, error: 'Email or password is incorrect.' });
  req.session.userId = u.id;
  res.json({ ok: true, user: publicUser(u) });
});
app.post('/api/auth/logout', (req, res) => { req.session.destroy(() => res.json({ ok: true })); });
app.get('/api/auth/me', (req, res) => res.json({ ok: true, user: publicUser(me(req)) }));

// ---------- posts ----------
app.get('/api/posts', (req, res) => {
  deleteOldPosts();
  const user = me(req);
  const section = String(req.query.section || '');
  const rows = section
    ? db.prepare('SELECT * FROM posts WHERE section = ? ORDER BY pinned DESC, created_at DESC, id DESC').all(section)
    : db.prepare('SELECT * FROM posts ORDER BY pinned DESC, created_at DESC, id DESC').all();
  res.json({ ok: true, posts: rows.map((r) => shapePost(r, user, vipUnlocked(req))) });
});
app.get('/api/posts/:id', (req, res) => {
  deleteOldPosts();
  const row = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  res.json({ ok: true, post: shapePost(row, me(req), vipUnlocked(req)) });
});

const upload = multer({
  dest: UPLOADS_DIR,
  limits: { fileSize: 8 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const ok = ['image/jpeg', 'image/png', 'image/webp', 'image/gif'].includes(file.mimetype);
    cb(ok ? null : new Error('Only JPG, PNG, WebP or GIF images (up to 8MB) are allowed.'), ok);
  },
});
function saveImage(req) {
  if (!req.file) return null;
  const ext = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp', 'image/gif': '.gif' }[req.file.mimetype] || '.jpg';
  const name = req.file.filename + ext;
  fs.renameSync(req.file.path, path.join(UPLOADS_DIR, name));
  return '/uploads/' + name;
}
function deleteImage(p) { if (p) { try { fs.unlinkSync(path.join(__dirname, p.replace(/^\//, ''))); } catch (_) {} } }

// ---------- auto-delete for old papers ----------
// Every paper is SAVED in the server database (including image/GIF).
// Old papers are deleted automatically, image file included.
// Cleanup runs on server start, every 24 hours, and when the papers list is
// fetched, so old papers are never shown. The admin can also delete any paper
// at any time (DELETE /api/posts/:id, admin or author).
function deleteOldPosts() {
  const rows = db.prepare("SELECT id, image_path FROM posts WHERE created_at < datetime('now','-30 days')").all();
  for (const r of rows) { deleteImage(r.image_path); db.prepare('DELETE FROM posts WHERE id = ?').run(r.id); }
  if (rows.length) console.log(`[cleanup] Deleted ${rows.length} old papers.`);
  return rows.length;
}
deleteOldPosts();
setInterval(deleteOldPosts, 24 * 3600 * 1000).unref();

app.post('/api/posts', needLogin, upload.single('image'), (req, res) => {
  const user = me(req);
  const section = String(req.body.section || '');
  const title = String(req.body.title || '').trim();
  const numbers = String(req.body.numbers || '').trim();
  const detail = String(req.body.detail || '').trim();
  if (!['guess', 'win', 'vip'].includes(section)) return res.status(400).json({ ok: false, error: 'Invalid section.' });
  if (section === 'vip' && user.role !== 'admin') return res.status(403).json({ ok: false, error: 'The VIP 6 DRAW PAPER FEES 3000 section is locked — only the admin can post there. Final Short Paper fees 3000.' });
  if (!title) return res.status(400).json({ ok: false, error: 'A title is required.' });
  const image_path = saveImage(req);
  const info = db.prepare('INSERT INTO posts (section, title, numbers, detail, image_path, author_id, author_name) VALUES (?,?,?,?,?,?,?)')
    .run(section, title, numbers, detail, image_path, user.id, user.name);
  res.json({ ok: true, post: shapePost(db.prepare('SELECT * FROM posts WHERE id = ?').get(info.lastInsertRowid), user, vipUnlocked(req)) });
});

app.put('/api/posts/:id', needLogin, upload.single('image'), (req, res) => {
  const user = me(req);
  const row = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  if (user.role !== 'admin' && row.author_id !== user.id) return res.status(403).json({ ok: false, error: 'You cannot edit this post.' });
  let image_path = row.image_path;
  if (req.body.clearImage === '1' || req.body.clearImage === 'true') { deleteImage(image_path); image_path = null; }
  const ni = saveImage(req);
  if (ni) { deleteImage(image_path); image_path = ni; }
  db.prepare('UPDATE posts SET title=?, numbers=?, detail=?, image_path=? WHERE id=?').run(
    String(req.body.title || row.title).trim(), String(req.body.numbers ?? row.numbers).trim(),
    String(req.body.detail ?? row.detail).trim(), image_path, row.id);
  res.json({ ok: true, post: shapePost(db.prepare('SELECT * FROM posts WHERE id = ?').get(row.id), user, vipUnlocked(req)) });
});
// Delete only the image from a post; the post itself stays.
// Admin can do this for any post, a member only for their own post.
app.delete('/api/posts/:id/image', needLogin, (req, res) => {
  const user = me(req);
  const row = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  if (user.role !== 'admin' && row.author_id !== user.id) return res.status(403).json({ ok: false, error: 'You cannot delete the image from this post.' });
  deleteImage(row.image_path);
  db.prepare('UPDATE posts SET image_path = NULL WHERE id = ?').run(row.id);
  res.json({ ok: true, post: shapePost(db.prepare('SELECT * FROM posts WHERE id = ?').get(row.id), user, vipUnlocked(req)) });
});
app.delete('/api/posts/:id', needLogin, (req, res) => {
  const user = me(req);
  const row = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  if (user.role !== 'admin' && row.author_id !== user.id) return res.status(403).json({ ok: false, error: 'You cannot delete this post.' });
  deleteImage(row.image_path);
  db.prepare('DELETE FROM posts WHERE id = ?').run(row.id);
  res.json({ ok: true });
});
app.post('/api/posts/:id/pin', needAdmin, (req, res) => {
  const row = db.prepare('SELECT * FROM posts WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Paper not found.' });
  db.prepare('UPDATE posts SET pinned = ? WHERE id = ?').run(row.pinned ? 0 : 1, row.id);
  res.json({ ok: true, pinned: !row.pinned });
});

// ---------- admin ----------
app.get('/api/admin/users', needAdmin, (req, res) => {
  res.json({ ok: true, users: db.prepare('SELECT id, name, email, role, created_at FROM users ORDER BY created_at').all() });
});
app.post('/api/admin/users/:id/role', needAdmin, (req, res) => {
  const role = String(req.body.role || '');
  if (!['member', 'admin'].includes(role)) return res.status(400).json({ ok: false, error: 'Invalid role.' });
  db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, req.params.id);
  res.json({ ok: true });
});
app.post('/api/admin/settings', needAdmin, (req, res) => {
  const allowed = ['mobile_number', 'whatsapp_number', 'coadmin_whatsapp_number', 'announcement', 'vip_note',
    'ads_enabled', 'adsense_publisher_id', 'ad_slot_header', 'ad_slot_infeed', 'ad_slot_footer'];
  for (const k of allowed) if (req.body[k] !== undefined) setSetting.run(k, String(req.body[k]).trim());
  const s = getPublicSettings();
  const co = (getSetting.get('coadmin_whatsapp_number') || {}).value || '03344040329';
  res.json({ ok: true, settings: { ...s, whatsapp_link: waLink(s.whatsapp_number), coadmin_whatsapp_number: co, coadmin_whatsapp_link: waLink(co), advertisement_banner_url: adBannerUrl() } });
});
app.get('/api/admin/stats', needAdmin, (req, res) => {
  const all = getAllSettings();
  delete all.vip_password_hash; // the hash is never sent to the browser, not even to the admin
  res.json({ ok: true, stats: visitorStats(), settings: { ...all, vip_password_set: vipPasswordSet() } });
});
// The admin can also run the cleanup manually (in addition to deleting papers).
app.post('/api/admin/cleanup', needAdmin, (req, res) => res.json({ ok: true, deleted: deleteOldPosts() }));

// ---------- advertisement banner (admin only) ----------
// The admin uploads one banner image; it is stored under uploads/ (served at
// /uploads/...) and its path is saved in settings as advertisement_banner_url,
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
app.post('/api/admin/advertisement-banner', needAdmin, uploadBannerImage, (req, res) => {
  if (!req.file) return res.status(400).json({ ok: false, error: 'Please choose a banner image first.' });
  const old = adBannerUrl();
  const bannerPath = saveImage(req);
  if (old && old !== bannerPath && old.startsWith('/uploads/')) deleteImage(old);
  setSetting.run('advertisement_banner_url', bannerPath);
  res.json({ ok: true, advertisement_banner_url: bannerPath });
});
function removeAdBanner(req, res) {
  const old = adBannerUrl();
  if (old && old.startsWith('/uploads/')) deleteImage(old);
  setSetting.run('advertisement_banner_url', '');
  res.json({ ok: true, advertisement_banner_url: '' });
}
app.delete('/api/admin/advertisement-banner', needAdmin, removeAdBanner);
app.post('/api/admin/advertisement-banner/remove', needAdmin, removeAdBanner);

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
function drawSummary(row) {
  const counts = db.prepare("SELECT prize, COUNT(*) c FROM draw_numbers WHERE draw_id = ? GROUP BY prize").all(row.id);
  const byPrize = Object.fromEntries(counts.map((c) => [c.prize, c.c]));
  return {
    id: row.id, denomination: row.denomination, draw_number: row.draw_number,
    draw_date: row.draw_date, city: row.city,
    first_amount: row.first_amount, second_amount: row.second_amount, third_amount: row.third_amount,
    first_count: byPrize.first || 0, second_count: byPrize.second || 0, third_count: byPrize.third || 0,
  };
}
function drawFull(row) {
  const nums = db.prepare('SELECT prize, number, amount FROM draw_numbers WHERE draw_id = ? ORDER BY prize, number').all(row.id);
  return { ...drawSummary(row),
    first_numbers: nums.filter((n) => n.prize === 'first').map((n) => n.number),
    second_numbers: nums.filter((n) => n.prize === 'second').map((n) => n.number),
    third_numbers: nums.filter((n) => n.prize === 'third').map((n) => n.number),
  };
}
app.get('/api/draws', (req, res) => {
  const denom = Number(req.query.denomination || 0);
  const rows = denom && DENOMS.includes(denom)
    ? db.prepare('SELECT * FROM draws WHERE denomination = ? ORDER BY draw_number DESC').all(denom)
    : db.prepare('SELECT * FROM draws ORDER BY denomination, draw_number DESC').all();
  res.json({ ok: true, draws: rows.map(drawSummary) });
});
app.get('/api/draws/:id', (req, res) => {
  const row = db.prepare('SELECT * FROM draws WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Draw not found.' });
  // Public view: first/second numbers visible, 3rd-prize list count only (list is huge).
  const out = drawFull(row); delete out.third_numbers;
  res.json({ ok: true, draw: out });
});
app.post('/api/draws/check', (req, res) => {
  const denom = Number(req.body.denomination || 0);
  const drawId = Number(req.body.draw_id || 0);
  const number = String(req.body.number || '').trim();
  if (!DENOMS.includes(denom)) return res.status(400).json({ ok: false, error: 'Please select a denomination.' });
  if (!drawId) return res.status(400).json({ ok: false, error: 'Please select a draw.' });
  if (!isSixDigit(number)) return res.status(400).json({ ok: false, error: 'The bond number must be 6 digits — include leading zeros, e.g. 004521.' });
  const draw = db.prepare('SELECT * FROM draws WHERE id = ? AND denomination = ?').get(drawId, denom);
  if (!draw) return res.status(404).json({ ok: false, error: 'Draw not found.' });
  const hit = db.prepare('SELECT prize, amount FROM draw_numbers WHERE draw_id = ? AND number = ?').get(draw.id, number);
  const prizeName = hit ? (hit.prize === 'first' ? '1st Prize' : hit.prize === 'second' ? '2nd Prize' : '3rd Prize') : null;
  res.json({ ok: true, won: !!hit, prize: prizeName, amount: hit ? hit.amount : 0, number,
    draw: drawSummary(draw) });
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
function saveDrawNumbers(drawId, v) {
  const ins = db.prepare('INSERT INTO draw_numbers (draw_id, prize, number, amount) VALUES (?, ?, ?, ?)');
  ins.run(drawId, 'first', v.first_numbers[0], v.first_amount);
  for (const n of v.second_numbers) ins.run(drawId, 'second', n, v.second_amount);
  for (const n of v.third_numbers) ins.run(drawId, 'third', n, v.third_amount);
}
app.get('/api/admin/draws', needAdmin, (req, res) => {
  const rows = db.prepare('SELECT * FROM draws ORDER BY denomination, draw_number DESC').all();
  res.json({ ok: true, draws: rows.map(drawFull) });
});
app.post('/api/admin/draws', needAdmin, (req, res) => {
  const v = validateDrawBody(req, res);
  if (v.error) return res.status(400).json({ ok: false, error: v.error });
  try {
    const info = db.prepare('INSERT INTO draws (denomination, draw_number, draw_date, city, first_amount, second_amount, third_amount) VALUES (?,?,?,?,?,?,?)')
      .run(v.denom, v.draw_number, v.draw_date, v.city, v.first_amount, v.second_amount, v.third_amount);
    saveDrawNumbers(info.lastInsertRowid, v);
    res.json({ ok: true, draw: drawFull(db.prepare('SELECT * FROM draws WHERE id = ?').get(info.lastInsertRowid)) });
  } catch (e) {
    return res.status(400).json({ ok: false, error: 'This draw number already exists for this denomination — please edit it.' });
  }
});
app.put('/api/admin/draws/:id', needAdmin, (req, res) => {
  const row = db.prepare('SELECT * FROM draws WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Draw not found.' });
  const v = validateDrawBody(req, res);
  if (v.error) return res.status(400).json({ ok: false, error: v.error });
  try {
    db.prepare('UPDATE draws SET denomination=?, draw_number=?, draw_date=?, city=?, first_amount=?, second_amount=?, third_amount=? WHERE id=?')
      .run(v.denom, v.draw_number, v.draw_date, v.city, v.first_amount, v.second_amount, v.third_amount, row.id);
    db.prepare('DELETE FROM draw_numbers WHERE draw_id = ?').run(row.id);
    saveDrawNumbers(row.id, v);
    res.json({ ok: true, draw: drawFull(db.prepare('SELECT * FROM draws WHERE id = ?').get(row.id)) });
  } catch (e) {
    return res.status(400).json({ ok: false, error: 'This draw number already exists for this denomination.' });
  }
});
app.delete('/api/admin/draws/:id', needAdmin, (req, res) => {
  const row = db.prepare('SELECT * FROM draws WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ ok: false, error: 'Draw not found.' });
  db.prepare('DELETE FROM draws WHERE id = ?').run(row.id);
  res.json({ ok: true });
});

// ---------- ads.txt (Google AdSense) ----------
// The Publisher ID comes from the Admin Panel; before that, a placeholder is served.
app.get('/ads.txt', (req, res) => {
  const s = getAllSettings();
  const pub = String(s.adsense_publisher_id || '').trim();
  res.type('text/plain');
  if (pub) return res.send(`google.com, ${pub}, DIRECT, f08c47fec0942fa0\n`);
  res.send('# ads.txt — after Google AdSense approval, enter the Publisher ID in the Admin Panel,\n# then the line below is generated automatically: google.com, pub-XXXXXXXXXXXXXXXX, DIRECT, f08c47fec0942fa0\n');
});

// ---------- sitemap.xml (SEO) ----------
app.get('/sitemap.xml', (req, res) => {
  const base = (process.env.SITE_URL || `${req.protocol}://${req.get('host')}`).replace(/\/$/, '');
  const pages = ['', 'results', 'about', 'contact', 'privacy'];
  const urls = pages.map((p) => `  <url><loc>${base}/${p}</loc><changefreq>daily</changefreq><priority>${p === '' ? '1.0' : '0.8'}</priority></url>`).join('\n');
  res.type('application/xml');
  res.send(`<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls}\n</urlset>\n`);
});

// ---------- frontend ----------
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h' }));
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/') || req.path.startsWith('/uploads/')) return next();
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});
app.use((req, res) => res.status(404).json({ ok: false, error: 'Not found.' }));
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  console.error('[server]', err.message);
  res.status(500).json({ ok: false, error: err.message || 'Something went wrong.' });
});

app.listen(PORT, () => console.log(`[national-prize-bond] listening on http://localhost:${PORT}`));
