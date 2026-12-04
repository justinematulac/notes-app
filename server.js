const express = require('express');
const Database = require('better-sqlite3');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');

const scrypt = promisify(crypto.scrypt);

const PORT = process.env.PORT || 3000;
const ALLOW_SIGNUP = process.env.ALLOW_SIGNUP !== '0';
const COOKIE_SECURE = process.env.COOKIE_SECURE === '1';

const db = new Database(process.env.DB_PATH || path.join(__dirname, 'notes.db'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    title      TEXT    NOT NULL DEFAULT '',
    content    TEXT    NOT NULL DEFAULT '',
    pinned     INTEGER NOT NULL DEFAULT 0,
    tags       TEXT    NOT NULL DEFAULT '',
    deleted    INTEGER NOT NULL DEFAULT 0,
    created_at TEXT    NOT NULL,
    updated_at TEXT    NOT NULL
  )
`);

// Upgrade older databases (keeps your existing notes)
const cols = db.prepare('PRAGMA table_info(notes)').all().map((c) => c.name);
if (!cols.includes('tags')) {
  db.exec("ALTER TABLE notes ADD COLUMN tags TEXT NOT NULL DEFAULT ''");
}
if (!cols.includes('deleted')) {
  db.exec('ALTER TABLE notes ADD COLUMN deleted INTEGER NOT NULL DEFAULT 0');
}
if (!cols.includes('tasks')) {
  db.exec("ALTER TABLE notes ADD COLUMN tasks TEXT NOT NULL DEFAULT '[]'");
}
if (!cols.includes('position')) {
  db.exec('ALTER TABLE notes ADD COLUMN position INTEGER NOT NULL DEFAULT 0');
}
if (!cols.includes('deleted_at')) {
  db.exec('ALTER TABLE notes ADD COLUMN deleted_at TEXT');
}
// user_id 0 = note from before accounts existed; first account created claims them
if (!cols.includes('user_id')) {
  db.exec('ALTER TABLE notes ADD COLUMN user_id INTEGER NOT NULL DEFAULT 0');
}

db.exec(`
  CREATE TABLE IF NOT EXISTS attachments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    note_id    INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
    kind       TEXT    NOT NULL,
    mime       TEXT    NOT NULL,
    name       TEXT    NOT NULL DEFAULT '',
    size       INTEGER NOT NULL,
    data       BLOB    NOT NULL,
    created_at TEXT    NOT NULL
  )
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    pass_hash     TEXT    NOT NULL,
    recovery_hash TEXT    NOT NULL,
    created_at    TEXT    NOT NULL
  )
`);

db.exec(`
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT    PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )
`);

db.exec('CREATE INDEX IF NOT EXISTS idx_notes_user ON notes(user_id, deleted)');
db.exec('CREATE INDEX IF NOT EXISTS idx_att_note ON attachments(note_id)');
db.exec('CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)');

const stmts = {
  get: db.prepare('SELECT * FROM notes WHERE id = ? AND user_id = ?'),
  insert: db.prepare(`
    INSERT INTO notes (user_id, title, content, pinned, tags, deleted, created_at, updated_at)
    VALUES (@uid, @title, @content, 0, @tags, 0, @now, @now)`),
  update: db.prepare(`
    UPDATE notes
    SET title = @title, content = @content, pinned = @pinned,
        tags = @tags, deleted = @deleted, deleted_at = @deleted_at, tasks = @tasks, updated_at = @now
    WHERE id = @id AND user_id = @uid`),
  remove: db.prepare('DELETE FROM notes WHERE id = ? AND user_id = ?'),
  setDeleted: db.prepare('UPDATE notes SET deleted = ?, deleted_at = ?, updated_at = ? WHERE id = ? AND user_id = ?'),
  emptyTrash: db.prepare('DELETE FROM notes WHERE user_id = ? AND deleted = 1'),
  tagRows: db.prepare("SELECT tags FROM notes WHERE user_id = ? AND deleted = 0 AND tags != ''"),

  countUsers: db.prepare('SELECT COUNT(*) AS c FROM users'),
  insertUser: db.prepare('INSERT INTO users (username, pass_hash, recovery_hash, created_at) VALUES (?, ?, ?, ?)'),
  userByName: db.prepare('SELECT * FROM users WHERE username = ?'),
  userById: db.prepare('SELECT * FROM users WHERE id = ?'),
  claimNotes: db.prepare('UPDATE notes SET user_id = ? WHERE user_id = 0'),
  setPass: db.prepare('UPDATE users SET pass_hash = ? WHERE id = ?'),
  setRecovery: db.prepare('UPDATE users SET recovery_hash = ? WHERE id = ?'),

  addSession: db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)'),
  findSession: db.prepare(`
    SELECT s.user_id AS user_id, u.username AS username
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > ?`),
  delSession: db.prepare('DELETE FROM sessions WHERE token_hash = ?'),
  delUserSessions: db.prepare('DELETE FROM sessions WHERE user_id = ?'),
  delOtherSessions: db.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash != ?'),
  purgeSessions: db.prepare('DELETE FROM sessions WHERE expires_at <= ?'),
};

// ===== Password hashing =====
function hashSync(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${crypto.scryptSync(secret, salt, 64).toString('hex')}`;
}

async function hashSecret(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = (await scrypt(secret, salt, 64)).toString('hex');
  return `${salt}:${derived}`;
}

async function verifySecret(secret, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hex] = stored.split(':');
  const expected = Buffer.from(hex, 'hex');
  const actual = await scrypt(secret, salt, 64);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

// Used when the username does not exist, so response time does not reveal it
const DUMMY_HASH = hashSync('dummy-secret-for-timing');

// ===== Validation helpers =====
const USERNAME_RE = /^[a-z0-9._-]{3,30}$/;

function normUser(v) {
  return typeof v === 'string' ? v.trim().toLowerCase().slice(0, 40) : '';
}

function checkNewPassword(username, password) {
  if (typeof password !== 'string' || password.length < 8 || password.length > 100) {
    return 'Password must be 8–100 characters';
  }
  if (password.toLowerCase() === username) return 'Password must differ from username';
  return '';
}

function checkRecoveryPin(pin, password) {
  if (typeof pin !== 'string' || pin.length < 12 || pin.length > 100) {
    return 'Recovery PIN must be 12–100 characters';
  }
  if (pin === password) return 'Recovery PIN must differ from password';
  return '';
}

// ===== Admin command: node server.js --reset-user <username> <new password> =====
const resetIdx = process.argv.indexOf('--reset-user');
if (resetIdx !== -1) {
  const uname = normUser(process.argv[resetIdx + 1]);
  const pw = String(process.argv[resetIdx + 2] || '');
  const user = uname ? stmts.userByName.get(uname) : null;
  if (!user) {
    console.log('User not found.');
  } else if (checkNewPassword(uname, pw)) {
    console.log(checkNewPassword(uname, pw));
  } else {
    stmts.setPass.run(hashSync(pw), user.id);
    stmts.delUserSessions.run(user.id);
    console.log(`Password reset for "${uname}". All sessions logged out.`);
  }
  db.close();
  process.exit(0);
}

// ===== Sessions & cookies =====
const COOKIE_NAME = 'notes_session';
const SESSION_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function parseCookies(req) {
  const out = {};
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx < 0) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    try { out[k] = decodeURIComponent(v); } catch (_) { out[k] = v; }
  }
  return out;
}

function cookieFlags(req) {
  return '; Path=/; HttpOnly; SameSite=Lax' + (COOKIE_SECURE || req.secure ? '; Secure' : '');
}

function setAuthCookie(req, res, token) {
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=${token}${cookieFlags(req)}; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
  );
}

function clearAuthCookie(req, res) {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=${cookieFlags(req)}; Max-Age=0`);
}

function createSession(req, res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  stmts.addSession.run(sha256(token), userId, now + SESSION_TTL_MS, now);
  setAuthCookie(req, res, token);
}

function loadUser(req, res, next) {
  req.user = null;
  req.sessionHash = '';
  const token = parseCookies(req)[COOKIE_NAME];
  if (typeof token === 'string' && /^[a-f0-9]{64}$/.test(token)) {
    const hash = sha256(token);
    const row = stmts.findSession.get(hash, Date.now());
    if (row) {
      req.user = { id: row.user_id, username: row.username };
      req.sessionHash = hash;
    }
  }
  next();
}

function requireAuth(req, res, next) {
  if (req.user) return next();
  res.status(401).json({ error: 'Not logged in' });
}

// Block cross-site writes (extra protection on top of SameSite cookies)
function sameOrigin(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.headers.origin;
  if (origin) {
    let host = '';
    try { host = new URL(origin).host; } catch (_) {}
    if (host !== req.headers.host) return res.status(403).json({ error: 'Bad origin' });
  }
  next();
}

// ===== Rate limiting =====
const attempts = new Map();
const LOCK_MS = 60 * 1000;
const WINDOW_MS = 15 * 60 * 1000;

function limited(key) {
  const r = attempts.get(key);
  if (r && r.until > Date.now()) return Math.ceil((r.until - Date.now()) / 1000);
  return 0;
}

function fail(key, max, lockMs = LOCK_MS) {
  const now = Date.now();
  const r = attempts.get(key) || { count: 0, until: 0, last: 0 };
  if (now - r.last > WINDOW_MS) r.count = 0;
  r.count += 1;
  r.last = now;
  if (r.count >= max) {
     r.until = now + lockMs;
    r.count = 0;
  }
  attempts.set(key, r);
}

function clearFails(key) {
  attempts.delete(key);
}

setInterval(() => {
  const now = Date.now();
  for (const [k, r] of attempts) {
    if (r.until < now && now - r.last > WINDOW_MS) attempts.delete(k);
  }
  stmts.purgeSessions.run(now);
}, 10 * 60 * 1000).unref();

// ===== Misc helpers =====
const ah = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

const clean = (v, max, fallback = '') =>
  typeof v === 'string' ? v.slice(0, max) : fallback;

const escLike = (s) => s.replace(/[\\%_]/g, '\\$&');

function normTags(v, fallback = '') {
  if (typeof v !== 'string') return fallback;
  const seen = new Set();
  for (const raw of v.split(',')) {
    const t = raw.trim().toLowerCase().replace(/\s+/g, '-').slice(0, 30);
    if (t) seen.add(t);
    if (seen.size >= 10) break;
  }
  return [...seen].join(',');
}

function normTasks(v, fallback = '[]') {
  if (!Array.isArray(v)) return fallback;
  const out = [];
  for (const t of v.slice(0, 200)) {
    if (!t || typeof t.text !== 'string') continue;
    const text = t.text.trim().slice(0, 300);
    if (text) out.push({ text, done: t.done === true });
  }
  return JSON.stringify(out);
}

const app = express();
app.disable('x-powered-by');
if (process.env.TRUST_PROXY === '1') app.set('trust proxy', 1);

app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
  });
  next();
});
app.use((req, res, next) => {
  if (req.path === '/api/restore') return next();
  express.json({ limit: '1mb' })(req, res, next);
});
app.use(express.static(path.join(__dirname, 'public')));

app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});
app.use('/api', sameOrigin);
app.use('/api', loadUser);

// ===== Public auth endpoints =====
app.get('/api/auth/status', (req, res) => {
  res.json({
    loggedIn: Boolean(req.user),
    username: req.user ? req.user.username : '',
    allowSignup: ALLOW_SIGNUP,
  });
});

app.post('/api/auth/signup', ah(async (req, res) => {
  if (!ALLOW_SIGNUP) return res.status(403).json({ error: 'Sign up is disabled' });

  const ip = req.ip || 'local';
  const ipKey = `signup:${ip}`;
  const wait = limited(ipKey);
  if (wait) return res.status(429).json({ error: `Too many attempts. Try again in ${wait}s.` });
  fail(ipKey, 10);

  const body = req.body || {};
  const username = normUser(body.username);
  const password = typeof body.password === 'string' ? body.password : '';
  const recoveryPin = typeof body.recoveryPin === 'string' ? body.recoveryPin : '';

  if (!USERNAME_RE.test(username)) {
    return res.status(400).json({ error: 'Username must be 3–30 characters: letters, numbers, . _ -' });
  }
  const pwErr = checkNewPassword(username, password);
  if (pwErr) return res.status(400).json({ error: pwErr });
  const recErr = checkRecoveryPin(recoveryPin, password);
  if (recErr) return res.status(400).json({ error: recErr });

  const passHash = await hashSecret(password);
  const recHash = await hashSecret(recoveryPin);

  let userId = 0;
  try {
    db.transaction(() => {
      const isFirst = stmts.countUsers.get().c === 0;
      const info = stmts.insertUser.run(username, passHash, recHash, new Date().toISOString());
      userId = Number(info.lastInsertRowid);
      if (isFirst) stmts.claimNotes.run(userId);
    })();
  } catch (e) {
    if (e && String(e.code).startsWith('SQLITE_CONSTRAINT')) {
      return res.status(409).json({ error: 'Username already taken' });
    }
    throw e;
  }

  createSession(req, res, userId);
  res.status(201).json({ ok: true, username });
}));

app.post('/api/auth/login', ah(async (req, res) => {
  const body = req.body || {};
  const username = normUser(body.username);
  const password = typeof body.password === 'string' && body.password.length <= 100 ? body.password : '';
  const ip = req.ip || 'local';
  const userKey = `login:${ip}:${username}`;
  const ipKey = `loginip:${ip}`;

  const wait = Math.max(limited(userKey), limited(ipKey));
  if (wait) return res.status(429).json({ error: `Too many attempts. Try again in ${wait}s.` });

  const user = username ? stmts.userByName.get(username) : null;
  const ok = await verifySecret(password, user ? user.pass_hash : DUMMY_HASH);
  if (!user || !ok) {
    fail(userKey, 5);
    fail(ipKey, 20);
    return res.status(401).json({ error: 'Wrong username or password' });
  }

  clearFails(userKey);
  createSession(req, res, user.id);
  res.json({ ok: true, username: user.username });
}));

// Forgot password: username + the recovery PIN the user chose + a new password
app.post('/api/auth/recover', ah(async (req, res) => {
  const body = req.body || {};
  const username = normUser(body.username);
  const recoveryPin = typeof body.recoveryPin === 'string' && body.recoveryPin.length <= 100 ? body.recoveryPin : '';
  const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';
  const ip = req.ip || 'local';
  const userKey = `recover:${ip}:${username}`;
  const ipKey = `recoverip:${ip}`;
  const nameKey = `recoveruser:${username}`;

  const wait = Math.max(limited(userKey), limited(ipKey), limited(nameKey));
  if (wait) return res.status(429).json({ error: `Too many attempts. Try again in ${wait}s.` });

  const pwErr = checkNewPassword(username, newPassword);
  if (pwErr) return res.status(400).json({ error: pwErr });
  if (newPassword === recoveryPin) {
    return res.status(400).json({ error: 'New password must differ from recovery PIN' });
  }

  const user = username ? stmts.userByName.get(username) : null;
  const ok = await verifySecret(recoveryPin, user ? user.recovery_hash : DUMMY_HASH);
  if (!user || !ok) {
    fail(userKey, 5);
    fail(ipKey, 20);
        fail(nameKey, 10, 15 * 60 * 1000);
    return res.status(401).json({ error: 'Wrong username or recovery PIN' });
  }

  clearFails(userKey);
  stmts.setPass.run(await hashSecret(newPassword), user.id);
  stmts.delUserSessions.run(user.id);
  createSession(req, res, user.id);
  res.json({ ok: true, username: user.username });
}));

app.post('/api/auth/logout', (req, res) => {
  if (req.sessionHash) stmts.delSession.run(req.sessionHash);
  clearAuthCookie(req, res);
  res.json({ ok: true });
});

// ===== Everything below needs a logged-in user =====
app.use('/api', requireAuth);

app.post('/api/auth/password', ah(async (req, res) => {
  const uid = req.user.id;
  const key = `pw:${uid}`;
  const wait = limited(key);
  if (wait) return res.status(429).json({ error: `Too many attempts. Try again in ${wait}s.` });

  const body = req.body || {};
  const currentPassword = typeof body.currentPassword === 'string' && body.currentPassword.length <= 100 ? body.currentPassword : '';
  const newPassword = typeof body.newPassword === 'string' ? body.newPassword : '';

  const user = stmts.userById.get(uid);
  if (!user || !(await verifySecret(currentPassword, user.pass_hash))) {
    fail(key, 5);
    return res.status(401).json({ error: 'Current password is incorrect' });
  }
  clearFails(key);

  const pwErr = checkNewPassword(user.username, newPassword);
  if (pwErr) return res.status(400).json({ error: pwErr });

  stmts.setPass.run(await hashSecret(newPassword), uid);
  stmts.delOtherSessions.run(uid, req.sessionHash);
  res.json({ ok: true });
}));

app.post('/api/auth/recovery', ah(async (req, res) => {
  const uid = req.user.id;
  const key = `rec:${uid}`;
  const wait = limited(key);
  if (wait) return res.status(429).json({ error: `Too many attempts. Try again in ${wait}s.` });

  const body = req.body || {};
  const currentPassword = typeof body.currentPassword === 'string' && body.currentPassword.length <= 100 ? body.currentPassword : '';
  const recoveryPin = typeof body.recoveryPin === 'string' ? body.recoveryPin : '';

  const user = stmts.userById.get(uid);
  if (!user || !(await verifySecret(currentPassword, user.pass_hash))) {
    fail(key, 5);
    return res.status(401).json({ error: 'Current password is incorrect' });
  }
  clearFails(key);

  const recErr = checkRecoveryPin(recoveryPin, currentPassword);
  if (recErr) return res.status(400).json({ error: recErr });

  stmts.setRecovery.run(await hashSecret(recoveryPin), uid);
  res.json({ ok: true });
}));

const parseId = (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) {
    res.status(400).json({ error: 'Invalid id' });
    return null;
  }
  return id;
};

// List notes (search title, content, tags, tasks; tag filter; trash view)
app.get('/api/notes', (req, res) => {
  const uid = req.user.id;
  const q = clean(req.query.q, 200).trim();
  const tag = clean(req.query.tag, 50).trim().toLowerCase().replace(/\s+/g, '-');
  const trash = req.query.view === 'trash' ? 1 : 0;

  if (trash) purgeOldTrash();

  const where = ['user_id = @uid', 'deleted = @trash'];
  const params = { uid, trash };

  if (tag) {
    where.push("(',' || tags || ',') LIKE @tag ESCAPE '\\'");
    params.tag = `%,${escLike(tag)},%`;
  }

  const sql = `SELECT * FROM notes WHERE ${where.join(' AND ')}
               ORDER BY pinned DESC, updated_at DESC`;
  let rows = db.prepare(sql).all(params);

  if (q) {
    const ql = q.toLowerCase();
    rows = rows.filter((n) => {
      if (n.title.toLowerCase().includes(ql)) return true;
      if (n.content.replace(/<[^>]*>/g, ' ').toLowerCase().includes(ql)) return true;
      if (n.tags.toLowerCase().includes(ql)) return true;
      try {
        const list = JSON.parse(n.tasks || '[]');
        if (Array.isArray(list) && list.some((t) => t && typeof t.text === 'string' && t.text.toLowerCase().includes(ql))) {
          return true;
        }
      } catch (_) {}
      return false;
    });
  }

  res.json(rows);
});

// All tags with counts
app.get('/api/tags', (req, res) => {
  const counts = {};
  for (const r of stmts.tagRows.all(req.user.id)) {
    for (const t of r.tags.split(',')) {
      if (t) counts[t] = (counts[t] || 0) + 1;
    }
  }
  res.json(
    Object.entries(counts)
      .map(([tag, count]) => ({ tag, count }))
      .sort((a, b) => a.tag.localeCompare(b.tag))
  );
});

// Create
app.post('/api/notes', (req, res) => {
  const uid = req.user.id;
  const body = req.body || {};
  const info = stmts.insert.run({
    uid,
    title: clean(body.title, 200),
    content: clean(body.content, 100000),
    tags: normTags(body.tags),
    now: new Date().toISOString(),
  });
  res.status(201).json(stmts.get.get(info.lastInsertRowid, uid));
});

// Bulk action: trash, restore or purge many notes at once
app.post('/api/notes/bulk', (req, res) => {
  const uid = req.user.id;
  const body = req.body || {};
  const ids = Array.isArray(body.ids)
    ? [...new Set(body.ids.filter((n) => Number.isInteger(n) && n > 0))].slice(0, 1000)
    : [];
  const action = body.action;

  if (!ids.length) return res.status(400).json({ error: 'No notes selected' });
  if (!['trash', 'restore', 'purge'].includes(action)) {
    return res.status(400).json({ error: 'Invalid action' });
  }

  const now = new Date().toISOString();
  db.transaction(() => {
    for (const id of ids) {
      if (action === 'purge') stmts.remove.run(id, uid);
      else stmts.setDeleted.run(action === 'trash' ? 1 : 0, action === 'trash' ? now : null, now, id, uid);
    }
  })();

  res.json({ ok: true, count: ids.length });
});

// Save a manual order (positions follow the order of the ids)
app.post('/api/notes/reorder', (req, res) => {
  const uid = req.user.id;
  const body = req.body || {};
  const ids = Array.isArray(body.ids)
    ? [...new Set(body.ids.filter((n) => Number.isInteger(n) && n > 0))].slice(0, 2000)
    : [];
  if (!ids.length) return res.status(400).json({ error: 'No notes to order' });

  const setPos = db.prepare('UPDATE notes SET position = ? WHERE id = ? AND user_id = ?');
  db.transaction(() => {
    ids.forEach((id, i) => setPos.run(i + 1, id, uid));
  })();
  res.json({ ok: true });
});

// Update (any of: title, content, pinned, tags, deleted, tasks)
app.put('/api/notes/:id', (req, res) => {
  const uid = req.user.id;
  const id = parseId(req, res);
  if (id === null) return;
  const existing = stmts.get.get(id, uid);
  if (!existing) return res.status(404).json({ error: 'Note not found' });

  const body = req.body || {};
  const now = new Date().toISOString();
  const nextDeleted = typeof body.deleted === 'boolean' ? (body.deleted ? 1 : 0) : existing.deleted;
  let deletedAt = existing.deleted_at || null;
  if (nextDeleted === 1 && existing.deleted === 0) deletedAt = now;
  else if (nextDeleted === 0) deletedAt = null;

  stmts.update.run({
    id,
    uid,
    title: clean(body.title, 200, existing.title),
    content: clean(body.content, 100000, existing.content),
    pinned: typeof body.pinned === 'boolean' ? (body.pinned ? 1 : 0) : existing.pinned,
    tags: normTags(body.tags, existing.tags),
    deleted: nextDeleted,
    deleted_at: deletedAt,
    tasks: normTasks(body.tasks, existing.tasks),
    now,
  });
  res.json(stmts.get.get(id, uid));
});

// ===== Attachments (images, audio, video, PDF, DOCX) =====
const ALLOWED_MIME = {
  'image/png': 'image', 'image/jpeg': 'image', 'image/gif': 'image', 'image/webp': 'image',
  'audio/mpeg': 'audio', 'audio/mp3': 'audio', 'audio/wav': 'audio', 'audio/x-wav': 'audio',
  'audio/ogg': 'audio', 'audio/webm': 'audio', 'audio/mp4': 'audio', 'audio/x-m4a': 'audio',
  'audio/aac': 'audio', 'audio/flac': 'audio', 'audio/x-flac': 'audio',
  'video/mp4': 'video', 'video/webm': 'video', 'video/quicktime': 'video',
  'video/ogg': 'video', 'video/x-matroska': 'video',
  'application/pdf': 'doc',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'doc',
};
const EXT_MIME = {
  '.png': 'image/png', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg', '.gif': 'image/gif', '.webp': 'image/webp',
  '.mp3': 'audio/mpeg', '.wav': 'audio/wav', '.ogg': 'audio/ogg', '.m4a': 'audio/mp4', '.aac': 'audio/aac', '.flac': 'audio/flac',
  '.mp4': 'video/mp4', '.webm': 'video/webm', '.mov': 'video/quicktime', '.ogv': 'video/ogg', '.mkv': 'video/x-matroska',
  '.pdf': 'application/pdf',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
};
const MAX_FILES_PER_NOTE = 20;

const attStmts = {
  list: db.prepare('SELECT id, kind, mime, name, size, created_at FROM attachments WHERE note_id = ? ORDER BY id'),
  count: db.prepare('SELECT COUNT(*) AS c FROM attachments WHERE note_id = ?'),
  insert: db.prepare(`
    INSERT INTO attachments (note_id, kind, mime, name, size, data, created_at)
    VALUES (@note_id, @kind, @mime, @name, @size, @data, @now)`),
  get: db.prepare(`
    SELECT a.* FROM attachments a
    JOIN notes n ON n.id = a.note_id
    WHERE a.id = ? AND n.user_id = ?`),
  remove: db.prepare(`
    DELETE FROM attachments
    WHERE id = ? AND note_id IN (SELECT id FROM notes WHERE user_id = ?)`),
};

app.get('/api/notes/:id/attachments', (req, res) => {
  const id = parseId(req, res);
  if (id === null) return;
  if (!stmts.get.get(id, req.user.id)) return res.status(404).json({ error: 'Note not found' });
  res.json(attStmts.list.all(id));
});

app.post('/api/notes/:id/attachments', express.raw({ type: () => true, limit: '50mb' }), (req, res) => {
  const id = parseId(req, res);
  if (id === null) return;
  if (!stmts.get.get(id, req.user.id)) return res.status(404).json({ error: 'Note not found' });

  let name = '';
  try { name = decodeURIComponent(String(req.headers['x-filename'] || '')); } catch (_) {}
  name = name.replace(/[\\/:*?"<>|\u0000-\u001f]+/g, '').slice(0, 120);

  let mime = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (!ALLOWED_MIME[mime] && (mime === '' || mime === 'application/octet-stream')) {
    mime = EXT_MIME[path.extname(name).toLowerCase()] || mime;
  }
  const kind = ALLOWED_MIME[mime];
  if (!kind) {
    return res.status(415).json({ error: 'Only images, audio, video, PDF, and DOCX files are allowed' });
  }
  if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
    return res.status(400).json({ error: 'Empty file' });
  }
  if (attStmts.count.get(id).c >= MAX_FILES_PER_NOTE) {
    return res.status(400).json({ error: 'Limit of ' + MAX_FILES_PER_NOTE + ' files per note' });
  }
    const used = db.prepare(`SELECT COALESCE(SUM(a.size), 0) AS s FROM attachments a
    JOIN notes n ON n.id = a.note_id WHERE n.user_id = ?`).get(req.user.id).s;
  if (used + req.body.length > 200 * 1024 * 1024) {
    return res.status(413).json({ error: 'Storage limit reached (200 MB per account)' });
  }

  const info = attStmts.insert.run({
    note_id: id, kind, mime, name,
    size: req.body.length, data: req.body,
    now: new Date().toISOString(),
  });
  res.status(201).json({ id: Number(info.lastInsertRowid), kind, mime, name, size: req.body.length });
});

app.get('/api/attachments/:id', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).end();
  const a = attStmts.get.get(id, req.user.id);
  if (!a) return res.status(404).end();

  const data = a.data;
  const total = data.length;
  const disp = a.kind === 'doc' && a.mime !== 'application/pdf' ? 'attachment' : 'inline';
  const rawName = a.name || 'file';
  const asciiName = rawName.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
  const utfName = encodeURIComponent(rawName).replace(/['()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());

  res.set({
    'Content-Type': a.mime,
    'Content-Disposition': `${disp}; filename="${asciiName}"; filename*=UTF-8''${utfName}`,
    'Accept-Ranges': 'bytes',
    'X-Content-Type-Options': 'nosniff',
    'Cache-Control': 'private, max-age=3600',
  });

  // Range support (needed so audio/video can play and seek, especially on iPhone)
  const m = /^bytes=(\d*)-(\d*)$/.exec(req.headers.range || '');
  if (m && (m[1] || m[2])) {
    let start, end;
    if (m[1] === '') {
      start = Math.max(total - Number(m[2]), 0);
      end = total - 1;
    } else {
      start = Number(m[1]);
      end = m[2] ? Math.min(Number(m[2]), total - 1) : total - 1;
    }
    if (start > end || start >= total) {
      res.set('Content-Range', 'bytes */' + total);
      return res.status(416).end();
    }
    res.status(206).set({
      'Content-Range': 'bytes ' + start + '-' + end + '/' + total,
      'Content-Length': end - start + 1,
    });
    return res.end(data.subarray(start, end + 1));
  }

  res.set('Content-Length', total);
  res.end(data);
});

app.delete('/api/attachments/:id', (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: 'Invalid id' });
  const info = attStmts.remove.run(id, req.user.id);
  if (info.changes === 0) return res.status(404).json({ error: 'File not found' });
  res.status(204).end();
});

// ===== Auto-delete old trash (30 days, all users) =====
const TRASH_RETENTION_DAYS = 30;
function purgeOldTrash() {
  const cutoff = new Date(Date.now() - TRASH_RETENTION_DAYS * 86400000).toISOString();
  db.prepare(
    "DELETE FROM notes WHERE deleted = 1 AND COALESCE(NULLIF(deleted_at, ''), updated_at) < ?"
  ).run(cutoff);
}
purgeOldTrash();
setInterval(purgeOldTrash, 6 * 60 * 60 * 1000).unref();

// ===== Backup & restore (own notes only) =====
app.get('/api/backup', (req, res) => {
  const uid = req.user.id;
  const notes = db.prepare('SELECT * FROM notes WHERE user_id = ? ORDER BY id').all(uid);
  const attachments = db.prepare(`
    SELECT a.* FROM attachments a
    JOIN notes n ON n.id = a.note_id
    WHERE n.user_id = ? ORDER BY a.id`).all(uid).map((a) => ({
    id: a.id,
    note_id: a.note_id,
    kind: a.kind,
    mime: a.mime,
    name: a.name,
    size: a.size,
    created_at: a.created_at,
    data: a.data.toString('base64'),
  }));
  const day = new Date().toISOString().slice(0, 10);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="notes-backup-${day}.json"`);
  res.send(JSON.stringify({ version: 1, exported_at: new Date().toISOString(), notes, attachments }));
});

app.post('/api/restore', express.json({ limit: '200mb' }), (req, res) => {
  const uid = req.user.id;
  const body = req.body || {};
  if (!Array.isArray(body.notes)) {
    return res.status(400).json({ error: 'Invalid backup file' });
  }
  const insertNote = db.prepare(`
    INSERT INTO notes (user_id, title, content, pinned, tags, deleted, deleted_at, tasks, position, created_at, updated_at)
    VALUES (@uid, @title, @content, @pinned, @tags, @deleted, @deleted_at, @tasks, @position, @created_at, @updated_at)
  `);
  const now = new Date().toISOString();
  let importedNotes = 0;
  let importedFiles = 0;

  db.transaction(() => {
    const idMap = new Map();
    for (const n of body.notes) {
      if (!n || typeof n !== 'object') continue;
      let parsedTasks = [];
      if (Array.isArray(n.tasks)) parsedTasks = n.tasks;
      else if (typeof n.tasks === 'string') {
        try { parsedTasks = JSON.parse(n.tasks); } catch (_) {}
      }
      const info = insertNote.run({
        uid,
        title: clean(n.title, 200),
        content: clean(n.content, 100000),
        pinned: n.pinned ? 1 : 0,
        tags: normTags(n.tags),
        deleted: n.deleted ? 1 : 0,
        deleted_at: n.deleted ? (typeof n.deleted_at === 'string' && n.deleted_at ? n.deleted_at : now) : null,
        tasks: normTasks(parsedTasks),
        position: Number.isInteger(n.position) ? n.position : 0,
        created_at: typeof n.created_at === 'string' && n.created_at ? n.created_at : now,
        updated_at: typeof n.updated_at === 'string' && n.updated_at ? n.updated_at : now,
      });
      if (n.id !== undefined) idMap.set(n.id, Number(info.lastInsertRowid));
      importedNotes++;
    }

    if (Array.isArray(body.attachments)) {
      for (const a of body.attachments) {
        if (!a || typeof a.data !== 'string') continue;
        const newNoteId = idMap.get(a.note_id);
        if (!newNoteId) continue;
        const mime = String(a.mime || '').split(';')[0].trim().toLowerCase();
        const kind = ALLOWED_MIME[mime];
        if (!kind) continue;
        const buf = Buffer.from(a.data, 'base64');
                if (!buf.length || buf.length > 50 * 1024 * 1024) continue;
        const safeName = String(a.name || '').replace(/[\\/:*?"<>|\u0000-\u001f]+/g, '').slice(0, 120);
        attStmts.insert.run({
          note_id: newNoteId,
          kind,
          mime,
          name: safeName,
          size: buf.length,
          data: buf,
          now: typeof a.created_at === 'string' && a.created_at ? a.created_at : now,
        });
        importedFiles++;
      }
    }
  })();

  res.json({ ok: true, notes: importedNotes, attachments: importedFiles });
});

// Empty the trash
app.delete('/api/trash', (req, res) => {
  stmts.emptyTrash.run(req.user.id);
  res.status(204).end();
});

// Delete one note forever
app.delete('/api/notes/:id', (req, res) => {
  const id = parseId(req, res);
  if (id === null) return;
  const info = stmts.remove.run(id, req.user.id);
  if (info.changes === 0) return res.status(404).json({ error: 'Note not found' });
  res.status(204).end();
});

app.use((err, req, res, next) => {
  console.error(err.message);
  res.status(err.status || 500).json({ error: err.status ? err.message : 'Server error' });
});

app.listen(PORT, () => console.log(`Notes app running at http://localhost:${PORT}`));

process.on('SIGINT', () => { db.close(); process.exit(0); });