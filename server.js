const express = require('express');
const session = require('express-session');
const SQLiteStore = require('better-sqlite3'); // database; session store below is custom SQLite-backed
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.SESSION_SECRET;
if (!SECRET || SECRET.length < 32) {
  console.error('Set SESSION_SECRET to a random secret of at least 32 characters.');
  process.exit(1);
}
const dataDir = path.join(__dirname, 'data');
fs.mkdirSync(dataDir, { recursive: true });
const db = new SQLiteStore(path.join(dataDir, 'planner.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS students (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS student_progress (
  student_id INTEGER PRIMARY KEY REFERENCES students(id) ON DELETE CASCADE,
  progress_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sessions (
  sid TEXT PRIMARY KEY,
  sess TEXT NOT NULL,
  expire INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expire_idx ON sessions(expire);
`);
const sessionStore = {
  get(sid, cb) {
    try {
      const row = db.prepare('SELECT sess, expire FROM sessions WHERE sid=?').get(sid);
      if (!row || row.expire < Date.now()) {
        db.prepare('DELETE FROM sessions WHERE sid=?').run(sid);
        return cb(null, null);
      }
      cb(null, JSON.parse(row.sess));
    } catch (e) { cb(e); }
  },
  set(sid, sess, cb) {
    try {
      const expire = sess.cookie && sess.cookie.expires ? new Date(sess.cookie.expires).getTime() : Date.now() + 86400000;
      db.prepare('INSERT INTO sessions(sid,sess,expire) VALUES(?,?,?) ON CONFLICT(sid) DO UPDATE SET sess=excluded.sess,expire=excluded.expire')
        .run(sid, JSON.stringify(sess), expire);
      cb && cb(null);
    } catch (e) { cb && cb(e); }
  },
  destroy(sid, cb) {
    try { db.prepare('DELETE FROM sessions WHERE sid=?').run(sid); cb && cb(null); }
    catch (e) { cb && cb(e); }
  },
  touch(sid, sess, cb) { this.set(sid, sess, cb); }
};
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: {
  directives: {
    defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'"],
    imgSrc: ["'self'", "data:"], connectSrc: ["'self'"], objectSrc: ["'none'"],
    upgradeInsecureRequests: null
  }
}}));
app.use(express.json({ limit: '100kb' }));
app.use(session({
  name: 'neet.sid',
  secret: SECRET,
  store: sessionStore,
  resave: false,
  saveUninitialized: false,
  rolling: true,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });

function requireAuth(req, res, next) {
  if (!req.session.studentId) return res.status(401).json({ error: 'Please log in.' });
  next();
}
function validUsername(u) { return typeof u === 'string' && /^[a-zA-Z0-9_.-]{3,24}$/.test(u); }
function validPassword(p) { return typeof p === 'string' && p.length >= 8 && p.length <= 72; }

app.post('/api/register', authLimiter, async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = req.body.password;
  if (!validUsername(username) === false) return res.status(400).json({ error: 'Username must be 3–24 characters: letters, numbers, dot, underscore or hyphen.' });
  if (!validPassword(password)) return res.status(400).json({ error: 'Password must be 8–72 characters.' });
  try {
    const hash = await bcrypt.hash(password, 12);
    const info = db.prepare('INSERT INTO students(username,password_hash) VALUES(?,?)').run(username, hash);
    db.prepare('INSERT INTO student_progress(student_id,progress_json) VALUES(?,?)').run(info.lastInsertRowid, '{}');
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Could not start session.' });
      req.session.studentId = Number(info.lastInsertRowid);
      req.session.username = username;
      res.json({ username });
    });
  } catch (e) {
    if (String(e.code).includes('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'That username is already taken.' });
    res.status(500).json({ error: 'Registration failed.' });
  }
});
app.post('/api/login', authLimiter, async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = req.body.password;
  const user = db.prepare('SELECT id, username, password_hash FROM students WHERE username=? COLLATE NOCASE').get(username);
  if (!user || typeof password !== 'string' || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: 'Incorrect username or password.' });
  }
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Could not start session.' });
    req.session.studentId = user.id;
    req.session.username = user.username;
    res.json({ username: user.username });
  });
});
app.post('/api/logout', requireAuth, (req, res) => req.session.destroy(err => {
  res.clearCookie('neet.sid', { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production' });
  if (err) return res.status(500).json({ error: 'Logout failed.' });
  res.json({ ok: true });
}));
app.get('/api/me', (req, res) => res.json({ username: req.session.username || null }));
app.get('/api/progress', requireAuth, (req, res) => {
  const row = db.prepare('SELECT progress_json, updated_at FROM student_progress WHERE student_id=?').get(req.session.studentId);
  res.json({ progress: JSON.parse(row?.progress_json || '{}'), updatedAt: row?.updated_at || null });
});
app.put('/api/progress', requireAuth, (req, res) => {
  const progress = req.body && req.body.progress;
  if (!progress || typeof progress !== 'object' || Array.isArray(progress)) return res.status(400).json({ error: 'Progress must be an object.' });
  const json = JSON.stringify(progress);
  if (json.length > 80000) return res.status(413).json({ error: 'Progress is too large.' });
  db.prepare(`INSERT INTO student_progress(student_id,progress_json,updated_at) VALUES(?,?,CURRENT_TIMESTAMP)
    ON CONFLICT(student_id) DO UPDATE SET progress_json=excluded.progress_json,updated_at=CURRENT_TIMESTAMP`)
    .run(req.session.studentId, json);
  res.json({ ok: true });
});
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, () => console.log(`NEET Planner running at http://localhost:${PORT}`));
