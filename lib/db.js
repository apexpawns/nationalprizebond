// SQLite database: schema + default settings. Single shared DB file:
// every visitor reads the SAME posts, users and settings.
const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_PATH = process.env.DB_PATH || path.join(DATA_DIR, 'prizebond.db');
fs.mkdirSync(DATA_DIR, { recursive: true });

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member','admin')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sessions (
  sid TEXT PRIMARY KEY,
  sess TEXT NOT NULL,
  expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires);
CREATE TABLE IF NOT EXISTS posts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  section TEXT NOT NULL CHECK (section IN ('guess','win','vip')),
  title TEXT NOT NULL,
  numbers TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  image_path TEXT,
  author_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  author_name TEXT NOT NULL DEFAULT '',
  pinned INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_posts_section ON posts(section, pinned DESC, created_at DESC);
CREATE TABLE IF NOT EXISTS visits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  visitor_id TEXT NOT NULL,
  day TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS visitor_presence (
  visitor_id TEXT PRIMARY KEY,
  last_seen INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS draws (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  denomination INTEGER NOT NULL CHECK (denomination IN (100,200,750,1500,7500,15000,25000,40000)),
  draw_number INTEGER NOT NULL,
  draw_date TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL DEFAULT '',
  first_amount INTEGER NOT NULL DEFAULT 0,
  second_amount INTEGER NOT NULL DEFAULT 0,
  third_amount INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (denomination, draw_number)
);
CREATE TABLE IF NOT EXISTS draw_numbers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  draw_id INTEGER NOT NULL REFERENCES draws(id) ON DELETE CASCADE,
  prize TEXT NOT NULL CHECK (prize IN ('first','second','third')),
  number TEXT NOT NULL,
  amount INTEGER NOT NULL DEFAULT 0,
  UNIQUE (draw_id, prize, number)
);
CREATE INDEX IF NOT EXISTS idx_draw_numbers_lookup ON draw_numbers(draw_id, number);
`);

// Seed: ONE real, verified example draw — Rs 1500, Draw #108, Hyderabad, 16 Nov 2026.
// 1st prize 290479 (Rs 3,000,000); 2nd prize 699105, 839522, 780676 (Rs 1,000,000 each).
// Source: SBP BSC / National Savings official draw notice (16 Nov 2026).
// No 3rd-prize list is invented — it stays empty; the full list is in the official PDF.
const seedDraw = db.prepare('SELECT id FROM draws WHERE denomination = 1500 AND draw_number = 108').get();
if (!seedDraw) {
  const info = db.prepare(
    'INSERT INTO draws (denomination, draw_number, draw_date, city, first_amount, second_amount, third_amount) VALUES (1500, 108, ?, ?, 3000000, 1000000, 18500)'
  ).run('2026-11-16', 'Hyderabad');
  const ins = db.prepare('INSERT INTO draw_numbers (draw_id, prize, number, amount) VALUES (?, ?, ?, ?)');
  ins.run(info.lastInsertRowid, 'first', '290479', 3000000);
  for (const n of ['699105', '839522', '780676']) ins.run(info.lastInsertRowid, 'second', n, 1000000);
}

const DEFAULTS = {
  site_name: 'National Prize Bond',
  announcement: 'Stay Updated | Check Results | Get Win Papers',
  vip_note: 'VIP 6 DRAW PAPER FEES 3000',
  vip_username: 'Ab Waheed',
  vip_password_hash: '$2a$12$BJPDpDxoloEZ1FfknTrgxepyVG7JE/BhxDdUbQ7n3NXcRhAEwONFS',
  // VIP code draw limit: a code given to a buyer works for this many draws
  // (default 2), then expires and the admin gives a new code. INSERT OR
  // IGNORE below adds these to existing databases, so the already-seeded
  // VIP code keeps working with 2 draws remaining. vip_code_version is
  // bumped whenever the admin sets/removes a code, so sessions unlocked
  // with an old code stop working as soon as a new code is set.
  vip_draws_total: '2',
  vip_draws_remaining: '2',
  vip_code_version: '1',
  whatsapp_number: '03430391598',
  mobile_number: '03430391598',
  coadmin_whatsapp_number: '03344040329',
  // Admin Panel controls (empty = feature hidden / default header banner).
  // INSERT OR IGNORE below adds these to existing databases safely.
  header_banner_url: '',
  advertisement_banner_url: '',
  announcement_ticker: '',
  upcoming_draw_name: '',
  upcoming_draw_at: '',
  // Google AdSense (khali = ads band; approval ke baad Admin Panel se bharein)
  ads_enabled: '0',
  adsense_publisher_id: '',
  ad_slot_header: '',
  ad_slot_infeed: '',
  ad_slot_footer: '',
};
const insertDefault = db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
for (const [k, v] of Object.entries(DEFAULTS)) insertDefault.run(k, v);

const getSetting = db.prepare('SELECT value FROM settings WHERE key = ?');
const setSetting = db.prepare(
  'INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'
);

// One-time VIP Golden code seed (owner-chosen username; bcrypt hash only).
// Fresh databases get it from DEFAULTS above. Existing databases that had no
// VIP code get it once here; a code the admin already set is never overwritten,
// and after this marker exists the admin can change/remove the code freely.
if (!getSetting.get('vip_code_seeded_v2')) {
  const currentHash = (getSetting.get('vip_password_hash') || {}).value || '';
  if (!currentHash) {
    setSetting.run('vip_username', DEFAULTS.vip_username);
    setSetting.run('vip_password_hash', DEFAULTS.vip_password_hash);
  }
  setSetting.run('vip_code_seeded_v2', '1');
}
function getAllSettings() {
  return Object.fromEntries(db.prepare('SELECT key, value FROM settings').all().map((r) => [r.key, r.value]));
}
const PUBLIC_KEYS = ['site_name', 'announcement', 'vip_note', 'whatsapp_number', 'mobile_number',
  'coadmin_whatsapp_number', 'header_banner_url', 'advertisement_banner_url',
  'announcement_ticker', 'upcoming_draw_name', 'upcoming_draw_at',
  'ads_enabled', 'adsense_publisher_id', 'ad_slot_header', 'ad_slot_infeed', 'ad_slot_footer'];
function getPublicSettings() {
  const all = getAllSettings();
  const out = {};
  for (const k of PUBLIC_KEYS) out[k] = all[k] ?? '';
  return out;
}
function waLink(number) {
  const digits = String(number || '').replace(/\D/g, '');
  const intl = digits.startsWith('92') ? digits : digits.startsWith('0') ? '92' + digits.slice(1) : digits;
  return intl ? 'https://wa.me/' + intl : '';
}

module.exports = { db, getSetting, setSetting, getAllSettings, getPublicSettings, waLink };
