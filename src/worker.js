// Personova backend — Cloudflare Worker
// - Static app is served from ./public (index.html)
// - Accounts: email + password, stored in D1 (passwords hashed with PBKDF2)
// - Sessions: random token in an HttpOnly cookie, stored in D1
// - /api/signup, /api/login, /api/logout, /api/me
// - /api/state   : GET / PUT the user's tasks + ideas (D1)
// - /api/img/:id : GET / PUT / DELETE the user's photos (KV)

const SESSION_DAYS = 90;
const COOKIE = 'pv_session';
const PBKDF2_ITER = 100000;

const json = (obj, status = 200, headers = {}) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers },
  });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);

    try {
      await ensureTables(env);
      const p = url.pathname;

      if (p === '/api/signup' && req.method === 'POST') return await signup(req, env);
      if (p === '/api/login' && req.method === 'POST') return await login(req, env);
      if (p === '/api/logout' && req.method === 'POST') return await logout(req, env);

      const user = await currentUser(req, env);
      if (!user) return json({ error: 'unauthorized' }, 401);

      if (p === '/api/me') return json({ email: user });
      if (p === '/api/state') return await state(req, env, user);
      const m = p.match(/^\/api\/img\/([A-Za-z0-9_-]{4,64})$/);
      if (m) return await image(req, env, user, m[1]);
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: 'server error', detail: String((e && e.message) || e) }, 500);
    }
  },
};

/* ---------- tables ---------- */
let ready = false;
async function ensureTables(env) {
  if (ready) return;
  await env.DB.batch([
    env.DB.prepare('CREATE TABLE IF NOT EXISTS state (user TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS users (email TEXT PRIMARY KEY, salt TEXT NOT NULL, hash TEXT NOT NULL, created INTEGER NOT NULL, fails INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0)'),
    env.DB.prepare('CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, email TEXT NOT NULL, expires INTEGER NOT NULL)'),
  ]);
  ready = true;
}

/* ---------- auth ---------- */
const normEmail = e => String(e || '').trim().toLowerCase();
const validEmail = e => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 200;

function signupAllowed(env, email) {
  // SIGNUPS: "*" = anyone can create an account, "off" = nobody, or a comma list of emails
  const v = String(env.SIGNUPS || '*').toLowerCase().split(',').map(x => x.trim()).filter(Boolean);
  if (v.includes('off')) return false;
  return v.includes('*') || v.includes(email);
}

async function readCreds(req) {
  let b;
  try { b = await req.json(); } catch (e) { return null; }
  const email = normEmail(b && b.email), password = String((b && b.password) || '');
  return { email, password };
}

async function signup(req, env) {
  const c = await readCreds(req);
  if (!c || !validEmail(c.email)) return json({ error: 'Enter a valid email.' }, 400);
  if (c.password.length < 8) return json({ error: 'Password must be at least 8 characters.' }, 400);
  if (c.password.length > 200) return json({ error: 'Password is too long.' }, 400);
  if (!signupAllowed(env, c.email)) return json({ error: 'Sign-ups are invite only. Ask for access.' }, 403);

  const exists = await env.DB.prepare('SELECT 1 FROM users WHERE email = ?').bind(c.email).first();
  if (exists) return json({ error: 'An account with this email already exists. Log in instead.' }, 409);

  const salt = randHex(16);
  const hash = await hashPw(c.password, salt);
  await env.DB.prepare('INSERT INTO users (email, salt, hash, created) VALUES (?, ?, ?, ?)')
    .bind(c.email, salt, hash, Date.now()).run();
  return await startSession(env, c.email);
}

async function login(req, env) {
  const c = await readCreds(req);
  const bad = () => json({ error: 'Wrong email or password.' }, 401);
  if (!c || !c.email || !c.password) return bad();

  const u = await env.DB.prepare('SELECT salt, hash, fails, locked_until FROM users WHERE email = ?').bind(c.email).first();
  if (!u) { await hashPw(c.password, 'x'); return bad(); } // same timing as a real check
  if (u.locked_until > Date.now()) return json({ error: 'Too many attempts. Try again in a few minutes.' }, 429);

  const h = await hashPw(c.password, u.salt);
  if (!timingSafeEq(h, u.hash)) {
    const fails = u.fails + 1;
    const lock = fails >= 5 ? Date.now() + 10 * 60 * 1000 : 0;
    await env.DB.prepare('UPDATE users SET fails = ?, locked_until = ? WHERE email = ?')
      .bind(lock ? 0 : fails, lock, c.email).run();
    return lock ? json({ error: 'Too many attempts. Try again in 10 minutes.' }, 429) : bad();
  }
  if (u.fails) await env.DB.prepare('UPDATE users SET fails = 0, locked_until = 0 WHERE email = ?').bind(c.email).run();
  return await startSession(env, c.email);
}

async function startSession(env, email) {
  const token = randHex(32);
  const expires = Date.now() + SESSION_DAYS * 86400e3;
  await env.DB.prepare('INSERT INTO sessions (token, email, expires) VALUES (?, ?, ?)').bind(token, email, expires).run();
  // tidy old sessions now and then
  if (Math.random() < 0.1) await env.DB.prepare('DELETE FROM sessions WHERE expires < ?').bind(Date.now()).run();
  return json({ email }, 200, {
    'set-cookie': `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}`,
  });
}

async function logout(req, env) {
  const token = cookie(req, COOKIE);
  if (token) await env.DB.prepare('DELETE FROM sessions WHERE token = ?').bind(token).run();
  return json({ ok: true }, 200, { 'set-cookie': `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0` });
}

async function currentUser(req, env) {
  const token = cookie(req, COOKIE);
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  const s = await env.DB.prepare('SELECT email, expires FROM sessions WHERE token = ?').bind(token).first();
  if (!s || s.expires < Date.now()) return null;
  return s.email;
}

async function hashPw(password, saltHex) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(saltHex), iterations: PBKDF2_ITER }, key, 256);
  return toHex(new Uint8Array(bits));
}
function timingSafeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
function randHex(n) { return toHex(crypto.getRandomValues(new Uint8Array(n))); }
function toHex(u8) { return [...u8].map(b => b.toString(16).padStart(2, '0')).join(''); }
function cookie(req, name) {
  const c = req.headers.get('cookie') || '';
  const m = c.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
}

/* ---------- state (D1) ---------- */
async function state(req, env, user) {
  const row = await env.DB.prepare('SELECT data, updated FROM state WHERE user = ?').bind(user).first();

  if (req.method === 'GET') {
    return json(row ? { updated: row.updated, data: JSON.parse(row.data) } : { updated: 0, data: null });
  }
  if (req.method === 'PUT') {
    const body = await req.json();
    const updated = Number(body.updated) || Date.now();
    if (!body.data || typeof body.data !== 'object') return json({ error: 'bad body' }, 400);
    if (row && row.updated > updated) {
      return json({ updated: row.updated, data: JSON.parse(row.data) }, 409);
    }
    await env.DB.prepare(
      'INSERT INTO state (user, data, updated) VALUES (?1, ?2, ?3) ON CONFLICT(user) DO UPDATE SET data = ?2, updated = ?3'
    ).bind(user, JSON.stringify(body.data), updated).run();
    return json({ ok: true, updated });
  }
  return json({ error: 'method' }, 405);
}

/* ---------- images (KV) ---------- */
async function image(req, env, user, id) {
  const key = user + ':' + id;
  if (req.method === 'GET') {
    const { value, metadata } = await env.IMGS.getWithMetadata(key, { type: 'arrayBuffer' });
    if (!value) return json({ error: 'not found' }, 404);
    return new Response(value, {
      headers: { 'content-type': (metadata && metadata.type) || 'image/jpeg', 'cache-control': 'private, max-age=31536000, immutable' },
    });
  }
  if (req.method === 'PUT') {
    const buf = await req.arrayBuffer();
    if (buf.byteLength > 20 * 1024 * 1024) return json({ error: 'too large' }, 413);
    await env.IMGS.put(key, buf, { metadata: { type: req.headers.get('content-type') || 'image/jpeg' } });
    return json({ ok: true });
  }
  if (req.method === 'DELETE') {
    await env.IMGS.delete(key);
    return json({ ok: true });
  }
  return json({ error: 'method' }, 405);
}
