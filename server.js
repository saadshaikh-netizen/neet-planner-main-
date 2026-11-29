const express = require('express');
const session = require('express-session');
const { createClient } = require('@supabase/supabase-js');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.SESSION_SECRET;

if (!SECRET || SECRET.length < 32) {
  console.error('Set SESSION_SECRET to a random secret of at least 32 characters.');
  process.exit(1);
}

// Supabase Setup (Environment variables use karein ya apni keys yahan dalein)
const SUPABASE_URL = process.env.SUPABASE_URL || 'https://tepshrcjbxhbaduqbgnt.supabase.co';
const SUPABASE_KEY = process.env.SUPABASE_KEY || 'YOUR_SUPABASE_PUBLISHABLE_OR_SERVICE_KEY';

const supabase = createClient(SUPABASE_URL, SUPABASE_KEY);

// Custom Supabase Session Store
class SupabaseStore extends session.Store {
  async get(sid, cb) {
    try {
      const { data, error } = await supabase
        .from('sessions')
        .select('sess, expire')
        .eq('sid', sid)
        .maybeSingle();

      if (error) return cb(error);
      if (!data || Number(data.expire) < Date.now()) {
        if (data) await supabase.from('sessions').delete().eq('sid', sid);
        return cb(null, null);
      }
      cb(null, JSON.parse(data.sess));
    } catch (e) {
      cb(e);
    }
  }

  async set(sid, sess, cb) {
    try {
      const expire = sess.cookie && sess.cookie.expires
        ? new Date(sess.cookie.expires).getTime()
        : Date.now() + 86400000;

      const { error } = await supabase
        .from('sessions')
        .upsert({ sid, sess: JSON.stringify(sess), expire }, { onConflict: 'sid' });

      cb && cb(error || null);
    } catch (e) {
      cb && cb(e);
    }
  }

  async destroy(sid, cb) {
    try {
      const { error } = await supabase.from('sessions').delete().eq('sid', sid);
      cb && cb(error || null);
    } catch (e) {
      cb && cb(e);
    }
  }

  touch(sid, sess, cb) {
    this.set(sid, sess, cb);
  }
}

app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: null
    }
  }
}));

app.use(express.json({ limit: '100kb' }));
app.use(session({
  name: 'neet.sid',
  secret: SECRET,
  store: new SupabaseStore(),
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

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
});

function requireAuth(req, res, next) {
  if (!req.session.studentId) return res.status(401).json({ error: 'Please log in.' });
  next();
}

function validUsername(u) {
  return typeof u === 'string' && /^[a-zA-Z0-9_.-]{3,24}$/.test(u);
}

function validPassword(p) {
  return typeof p === 'string' && p.length >= 8 && p.length <= 72;
}

app.post('/api/register', authLimiter, async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = req.body.password;

  if (!validUsername(username)) {
    return res.status(400).json({ error: 'Username must be 3–24 characters: letters, numbers, dot, underscore or hyphen.' });
  }
  if (!validPassword(password)) {
    return res.status(400).json({ error: 'Password must be 8–72 characters.' });
  }

  try {
    // Check if username already exists (case-insensitive)
    const { data: existing } = await supabase
      .from('students')
      .select('id')
      .ilike('username', username)
      .maybeSingle();

    if (existing) {
      return res.status(409).json({ error: 'That username is already taken.' });
    }

    const hash = await bcrypt.hash(password, 12);
    const { data: newUser, error: insertError } = await supabase
      .from('students')
      .insert({ username, password_hash: hash })
      .select('id, username')
      .single();

    if (insertError) throw insertError;

    await supabase
      .from('student_progress')
      .insert({ student_id: newUser.id, progress_json: {} });

    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Could not start session.' });
      req.session.studentId = newUser.id;
      req.session.username = newUser.username;
      res.json({ username: newUser.username });
    });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'That username is already taken.' });
    res.status(500).json({ error: 'Registration failed.' });
  }
});

app.post('/api/login', authLimiter, async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = req.body.password;

  try {
    const { data: user, error } = await supabase
      .from('students')
      .select('id, username, password_hash')
      .ilike('username', username)
      .maybeSingle();

    if (error || !user || typeof password !== 'string' || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: 'Incorrect username or password.' });
    }

    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Could not start session.' });
      req.session.studentId = user.id;
      req.session.username = user.username;
      res.json({ username: user.username });
    });
  } catch (e) {
    res.status(500).json({ error: 'Login failed.' });
  }
});

app.post('/api/logout', requireAuth, (req, res) => {
  req.session.destroy(err => {
    res.clearCookie('neet.sid', {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production'
    });
    if (err) return res.status(500).json({ error: 'Logout failed.' });
    res.json({ ok: true });
  });
});

app.get('/api/me', (req, res) => res.json({ username: req.session.username || null }));

app.get('/api/progress', requireAuth, async (req, res) => {
  try {
    const { data: row, error } = await supabase
      .from('student_progress')
      .select('progress_json, updated_at')
      .eq('student_id', req.session.studentId)
      .maybeSingle();

    if (error) throw error;
    res.json({ progress: row?.progress_json || {}, updatedAt: row?.updated_at || null });
  } catch (e) {
    res.status(500).json({ error: 'Could not load progress.' });
  }
});

app.put('/api/progress', requireAuth, async (req, res) => {
  const progress = req.body && req.body.progress;
  if (!progress || typeof progress !== 'object' || Array.isArray(progress)) {
    return res.status(400).json({ error: 'Progress must be an object.' });
  }

  const json = JSON.stringify(progress);
  if (json.length > 80000) return res.status(413).json({ error: 'Progress is too large.' });

  try {
    const { error } = await supabase
      .from('student_progress')
      .upsert(
        {
          student_id: req.session.studentId,
          progress_json: progress,
          updated_at: new Date().toISOString()
        },
        { onConflict: 'student_id' }
      );

    if (error) throw error;
    res.json({ ok: true });
  } catch (e) {
    res.status(500).json({ error: 'Could not save progress.' });
  }
});

app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

app.listen(PORT, () => console.log(`NEET Planner running at http://localhost:${PORT}`));
