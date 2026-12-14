// Personova backend — Cloudflare Worker
// - Static app is served from ./public (index.html)
// - /api/state  : GET / PUT the whole app state (tasks + ideas) in D1
// - /api/img/:id: GET / PUT / DELETE photos in KV
// - Every /api request must carry a valid Cloudflare Access login (JWT),
//   so only you can read or change your data.

const json = (obj, status = 200) =>
  new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
  });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);

    const user = await checkAccess(req, env);
    if (!user) return json({ error: 'unauthorized' }, 401);

    try {
      if (url.pathname === '/api/me') return json({ email: user });
      if (url.pathname === '/api/state') return await state(req, env, user);
      const m = url.pathname.match(/^\/api\/img\/([A-Za-z0-9_-]{4,64})$/);
      if (m) return await image(req, env, user, m[1]);
      return json({ error: 'not found' }, 404);
    } catch (e) {
      return json({ error: 'server error', detail: String(e && e.message || e) }, 500);
    }
  },
};

/* ---------- state (D1) ---------- */
let tableReady = false;
async function ensureTable(env) {
  if (tableReady) return;
  await env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS state (user TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER NOT NULL)'
  ).run();
  tableReady = true;
}

async function state(req, env, user) {
  await ensureTable(env);
  const row = await env.DB.prepare('SELECT data, updated FROM state WHERE user = ?').bind(user).first();

  if (req.method === 'GET') {
    return json(row ? { updated: row.updated, data: JSON.parse(row.data) } : { updated: 0, data: null });
  }

  if (req.method === 'PUT') {
    const body = await req.json();
    const updated = Number(body.updated) || Date.now();
    if (!body.data || typeof body.data !== 'object') return json({ error: 'bad body' }, 400);
    // Newer copy already saved from another device → send it back instead of overwriting.
    if (row && row.updated > updated) {
      return json({ updated: row.updated, data: JSON.parse(row.data) }, 409);
    }
    await env.DB.prepare(
      'INSERT INTO state (user, data, updated) VALUES (?1, ?2, ?3) ' +
        'ON CONFLICT(user) DO UPDATE SET data = ?2, updated = ?3'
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

/* ---------- Cloudflare Access JWT check ---------- */
let certCache = { at: 0, keys: null };

async function checkAccess(req, env) {
  const team = (env.TEAM_DOMAIN || '').replace(/^https?:\/\//, '').replace(/\/$/, '');
  const aud = env.POLICY_AUD || '';
  if (!team || !aud) return null; // not configured yet → API stays locked

  const token = req.headers.get('cf-access-jwt-assertion') || cookie(req, 'CF_Authorization');
  if (!token) return null;

  const parts = token.split('.');
  if (parts.length !== 3) return null;
  let header, payload;
  try {
    header = JSON.parse(b64text(parts[0]));
    payload = JSON.parse(b64text(parts[1]));
  } catch (e) { return null; }

  const now = Math.floor(Date.now() / 1000);
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!auds.includes(aud)) return null;
  if (payload.iss !== 'https://' + team) return null;
  if (!payload.exp || payload.exp < now) return null;

  const key = await accessKey(team, header.kid);
  if (!key) return null;
  const ok = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5', key, b64bytes(parts[2]), new TextEncoder().encode(parts[0] + '.' + parts[1])
  );
  if (!ok) return null;

  const email = (payload.email || '').toLowerCase();
  if (!email) return null;
  // ALLOWED_EMAILS: "*" = anyone who passes the Access policy, or a comma list of emails
  const allow = (env.ALLOWED_EMAILS || env.ALLOWED_EMAIL || '').toLowerCase().split(',').map(x => x.trim()).filter(Boolean);
  if (!allow.length) return null;
  if (!allow.includes('*') && !allow.includes(email)) return null;
  return email;
}

async function accessKey(team, kid) {
  if (!certCache.keys || Date.now() - certCache.at > 3600e3 || !certCache.keys[kid]) {
    const r = await fetch('https://' + team + '/cdn-cgi/access/certs');
    if (!r.ok) return null;
    const { keys } = await r.json();
    const out = {};
    for (const k of keys || []) {
      out[k.kid] = await crypto.subtle.importKey('jwk', k, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    }
    certCache = { at: Date.now(), keys: out };
  }
  return certCache.keys[kid] || null;
}

function cookie(req, name) {
  const c = req.headers.get('cookie') || '';
  const m = c.match(new RegExp('(?:^|;\\s*)' + name + '=([^;]+)'));
  return m ? m[1] : null;
}
function b64bytes(s) {
  s = s.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64text(s) { return new TextDecoder().decode(b64bytes(s)); }
