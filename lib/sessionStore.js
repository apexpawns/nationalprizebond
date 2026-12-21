// Minimal SQLite-backed session store (same pattern as Pak Model Studio).
const { Store } = require('express-session');
const { db } = require('./db');

class SqliteSessionStore extends Store {
  constructor() {
    super();
    this.getStmt = db.prepare('SELECT sess, expires FROM sessions WHERE sid = ?');
    this.setStmt = db.prepare(
      'INSERT INTO sessions (sid, sess, expires) VALUES (?, ?, ?) ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expires = excluded.expires'
    );
    this.destroyStmt = db.prepare('DELETE FROM sessions WHERE sid = ?');
    this.touchStmt = db.prepare('UPDATE sessions SET expires = ? WHERE sid = ?');
    this.gcStmt = db.prepare('DELETE FROM sessions WHERE expires <= ?');
  }
  _gc() { try { this.gcStmt.run(Date.now()); } catch (_) {} }
  get(sid, cb) {
    try {
      const row = this.getStmt.get(sid);
      if (!row || row.expires <= Date.now()) return cb(null, null);
      cb(null, JSON.parse(row.sess));
    } catch (err) { cb(err); }
  }
  set(sid, session, cb) {
    try {
      const expires = session.cookie && session.cookie.expires
        ? new Date(session.cookie.expires).getTime() : Date.now() + 7 * 24 * 3600 * 1000;
      this.setStmt.run(sid, JSON.stringify(session), expires);
      this._gc(); cb(null);
    } catch (err) { cb(err); }
  }
  destroy(sid, cb) { try { this.destroyStmt.run(sid); cb(null); } catch (err) { cb(err); } }
  touch(sid, session, cb) {
    try {
      const expires = session.cookie && session.cookie.expires
        ? new Date(session.cookie.expires).getTime() : Date.now() + 7 * 24 * 3600 * 1000;
      this.touchStmt.run(expires, sid); cb(null);
    } catch (err) { cb(err); }
  }
}
module.exports = SqliteSessionStore;
