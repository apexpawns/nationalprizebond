// Postgres database (Supabase) for Vercel serverless deployment.
// One shared DB: every visitor reads the SAME posts, users and settings.
// Connection comes from DATABASE_URL (Supabase transaction pooler, port 6543).
const { Pool } = require('pg');

if (!process.env.DATABASE_URL) {
  console.error('[db] DATABASE_URL is not set. Add it in Vercel > Settings > Environment Variables (Supabase transaction pooler URI).');
}

const dbUrl = process.env.DATABASE_URL || '';
const isLocalDb = /@(localhost|127\.0\.0\.1)(:|\/|$)/.test(dbUrl);
const needsSsl = !isLocalDb && (
  /neon\.tech|supabase|pooler|sslmode=require/.test(dbUrl) ||
  process.env.DATABASE_SSL === '1' ||
  // Any other remote host also gets SSL; only localhost stays plain.
  (dbUrl !== '' && !isLocalDb)
);

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  // Remote Postgres (Neon, Supabase pooler, etc.) requires SSL;
  // local/test Postgres usually does not.
  ssl: needsSsl ? { rejectUnauthorized: false } : false,
  max: 5,
});

// Convert SQLite-style "?" placeholders to Postgres $1, $2, ...
function toPg(sql) {
  let i = 0;
  return sql.replace(/\?/g, () => '$' + (++i));
}

// Async statement API mirroring better-sqlite3's prepare().get/all/run,
// so server.js routes only needed `await` added.
const db = {
  prepare(sql) {
    const pgSql = toPg(sql);
    const isInsert = /^\s*INSERT/i.test(sql) && !/ON CONFLICT/i.test(sql) && !/RETURNING/i.test(sql);
    return {
      async get(...params) {
        const r = await pool.query(pgSql, params);
        return r.rows[0];
      },
      async all(...params) {
        const r = await pool.query(pgSql, params);
        return r.rows;
      },
      async run(...params) {
        const q = isInsert && /\b(users|posts|draws|draw_numbers|visits|images)\b/.test(sql)
          ? pgSql + ' RETURNING id'
          : pgSql;
        const r = await pool.query(q, params);
        return { lastInsertRowid: r.rows[0] ? r.rows[0].id : null, changes: r.rowCount };
      },
    };
  },
  async query(sql, params) { return pool.query(toPg(sql), params); },
};

const DEFAULTS = {
  site_name: 'National Prize Bond',
  announcement: 'Stay Updated | Check Results | Get Win Papers',
  vip_note: 'VIP 6 DRAW PAPER FEES 3000',
  vip_username: 'Ab Waheed',
  vip_password_hash: '$2a$12$BJPDpDxoloEZ1FfknTrgxepyVG7JE/BhxDdUbQ7n3NXcRhAEwONFS',
  vip_draws_total: '2',
  vip_draws_remaining: '2',
  vip_code_version: '1',
  vip_code_seeded_v2: '1',
  whatsapp_number: '03430391598',
  mobile_number: '03430391598',
  coadmin_whatsapp_number: '03344040329',
  header_banner_url: '',
  advertisement_banner_url: '',
  announcement_ticker: '',
  upcoming_draw_name: '',
  upcoming_draw_at: '',
  ads_enabled: '0',
  adsense_publisher_id: '',
  ad_slot_header: '',
  ad_slot_infeed: '',
  ad_slot_footer: '',
  // Latest / Previous draw boards (seed values given by the owner).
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

// Settings cache: loaded at startup, refreshed every 30s and on every write,
// so getSetting can stay synchronous exactly like the SQLite version.
const settingsCache = { ...DEFAULTS };
let cacheLoadedAt = 0;

async function refreshSettings() {
  const r = await pool.query('SELECT key, value FROM settings');
  for (const row of r.rows) settingsCache[row.key] = row.value;
  cacheLoadedAt = Date.now();
}

const getSetting = {
  get(key) {
    if (Date.now() - cacheLoadedAt > 30000) refreshSettings().catch(() => {});
    return key in settingsCache ? { value: settingsCache[key] } : undefined;
  },
};
const setSetting = {
  // Fire-and-forget write (cache updated immediately); returns a promise
  // callers may await when ordering matters.
  run(key, value) {
    settingsCache[key] = String(value);
    return pool.query(
      'INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value',
      [key, String(value)]
    ).catch((e) => console.error('[db] setSetting failed', key, e.message));
  },
};
function getAllSettings() { return { ...settingsCache }; }
const PUBLIC_KEYS = ['site_name', 'announcement', 'vip_note', 'whatsapp_number', 'mobile_number',
  'coadmin_whatsapp_number', 'header_banner_url', 'advertisement_banner_url',
  'announcement_ticker', 'upcoming_draw_name', 'upcoming_draw_at',
  'ads_enabled', 'adsense_publisher_id', 'ad_slot_header', 'ad_slot_infeed', 'ad_slot_footer'];
function getPublicSettings() {
  const out = {};
  for (const k of PUBLIC_KEYS) out[k] = settingsCache[k] ?? '';
  return out;
}
function waLink(number) {
  const digits = String(number || '').replace(/\D/g, '');
  const intl = digits.startsWith('92') ? digits : digits.startsWith('0') ? '92' + digits.slice(1) : digits;
  return intl ? 'https://wa.me/' + intl : '';
}

let readyPromise = null;
function init() {
  if (readyPromise) return readyPromise;
  readyPromise = (async () => {
    await pool.query(`
CREATE TABLE IF NOT EXISTS users (
  id SERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'member' CHECK (role IN ('member','coadmin','admin')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sessions (
  sid TEXT PRIMARY KEY,
  sess TEXT NOT NULL,
  expires BIGINT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires);
CREATE TABLE IF NOT EXISTS images (
  id SERIAL PRIMARY KEY,
  mime TEXT NOT NULL,
  data BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS posts (
  id SERIAL PRIMARY KEY,
  section TEXT NOT NULL CHECK (section IN ('guess','win','vip','record','thai-guess','thai-win','thai-vip','thai-record')),
  title TEXT NOT NULL,
  numbers TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT '',
  image_path TEXT,
  author_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  author_name TEXT NOT NULL DEFAULT '',
  pinned INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_posts_section ON posts(section, pinned DESC, created_at DESC);
CREATE TABLE IF NOT EXISTS visits (
  id SERIAL PRIMARY KEY,
  visitor_id TEXT NOT NULL,
  day TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS visitor_presence (
  visitor_id TEXT PRIMARY KEY,
  last_seen BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS draws (
  id SERIAL PRIMARY KEY,
  denomination INTEGER NOT NULL CHECK (denomination IN (100,200,750,1500,7500,15000,25000,40000)),
  draw_number INTEGER NOT NULL,
  draw_date TEXT NOT NULL DEFAULT '',
  city TEXT NOT NULL DEFAULT '',
  first_amount INTEGER NOT NULL DEFAULT 0,
  second_amount INTEGER NOT NULL DEFAULT 0,
  third_amount INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (denomination, draw_number)
);
CREATE TABLE IF NOT EXISTS draw_numbers (
  id SERIAL PRIMARY KEY,
  draw_id INTEGER NOT NULL REFERENCES draws(id) ON DELETE CASCADE,
  prize TEXT NOT NULL CHECK (prize IN ('first','second','third')),
  number TEXT NOT NULL,
  amount INTEGER NOT NULL DEFAULT 0,
  UNIQUE (draw_id, prize, number)
);
CREATE INDEX IF NOT EXISTS idx_draw_numbers_lookup ON draw_numbers(draw_id, number);
`);
    // Seed defaults (never overwrite admin changes).
    for (const [k, v] of Object.entries(DEFAULTS)) {
      await pool.query(
        'INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING', [k, v]);
    }
    // Seed: ONE real, verified example draw — Rs 1500, Draw #108, Hyderabad,
    // 16 Nov 2026. 1st 290479; 2nd 699105, 839522, 780676. No invented 3rd list.
    const seed = await pool.query(
      'SELECT id FROM draws WHERE denomination = 1500 AND draw_number = 108');
    if (!seed.rows[0]) {
      const ins = await pool.query(
        `INSERT INTO draws (denomination, draw_number, draw_date, city, first_amount, second_amount, third_amount)
         VALUES (1500, 108, '2026-11-16', 'Hyderabad', 3000000, 1000000, 18500) RETURNING id`);
      const drawId = ins.rows[0].id;
      await pool.query('INSERT INTO draw_numbers (draw_id, prize, number, amount) VALUES ($1,$2,$3,$4)',
        [drawId, 'first', '290479', 3000000]);
      for (const n of ['699105', '839522', '780676']) {
        await pool.query('INSERT INTO draw_numbers (draw_id, prize, number, amount) VALUES ($1,$2,$3,$4)',
          [drawId, 'second', n, 1000000]);
      }
    }
    await refreshSettings();
  })();
  return readyPromise;
}

module.exports = { db, pool, init, getSetting, setSetting, getAllSettings, getPublicSettings, waLink };
