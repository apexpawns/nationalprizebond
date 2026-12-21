// Postgres-backed session store (Supabase), same pattern as the SQLite one.
const { Store } = require('express-session');
const { pool, init } = require('./db');

class PgSessionStore extends Store {
  _expires(session) {
    return session.cookie && session.cookie.expires
      ? new Date(session.cookie.expires).getTime()
      : Date.now() + 7 * 24 * 3600 * 1000;
  }
  get(sid, cb) {
    init()
      .then(() => pool.query('SELECT sess, expires FROM sessions WHERE sid = $1', [sid]))
      .then((r) => {
        const row = r.rows[0];
        if (!row || Number(row.expires) <= Date.now()) return cb(null, null);
        cb(null, JSON.parse(row.sess));
      })
      .catch(cb);
  }
  set(sid, session, cb) {
    init()
      .then(() => pool.query(
        `INSERT INTO sessions (sid, sess, expires) VALUES ($1, $2, $3)
         ON CONFLICT (sid) DO UPDATE SET sess = EXCLUDED.sess, expires = EXCLUDED.expires`,
        [sid, JSON.stringify(session), this._expires(session)]))
      .then(() => pool.query('DELETE FROM sessions WHERE expires <= $1', [Date.now()]).catch(() => {}))
      .then(() => cb(null))
      .catch(cb);
  }
  destroy(sid, cb) {
    pool.query('DELETE FROM sessions WHERE sid = $1', [sid])
      .then(() => cb(null)).catch(cb);
  }
  touch(sid, session, cb) {
    pool.query('UPDATE sessions SET expires = $1 WHERE sid = $2', [this._expires(session), sid])
      .then(() => cb(null)).catch(cb);
  }
}
module.exports = PgSessionStore;
