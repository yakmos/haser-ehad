// haser-ehad-push: sends web push notifications for haser1.co.il
// Needs one KV binding named KV. No secrets to configure: the signing key is created on first use.
const PROJECT = 'haser-ehad';
const ORIGIN = 'https://haser1.co.il', ORIGINS = [ORIGIN, 'https://yakmos.github.io'];
const SITE = ORIGIN + '/';
const DOCS = `https://firestore.googleapis.com/v1/projects/${PROJECT}/databases/(default)/documents/`;
const JWKS = 'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const PUSH_HOSTS = [/^fcm\.googleapis\.com$/, /\.push\.services\.mozilla\.com$/, /\.push\.apple\.com$/, /\.notify\.windows\.com$/];

const te = new TextEncoder(), td = new TextDecoder();
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const cat = (...a) => { const r = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { r.set(x, i); i += x.length; } return r; };
class Bad extends Error { constructor(status, msg) { super(msg); this.status = status; } }

// ---- who is calling: verify the Firebase ID token ----
let jwks = { at: 0, keys: [] };
async function caller(req) {
  const token = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
  const [h, p, s] = token.split('.');
  if (!s) throw new Bad(401, 'no token');
  let head, body;
  try { head = JSON.parse(td.decode(unb64(h))); body = JSON.parse(td.decode(unb64(p))); } catch { throw new Bad(401, 'bad token'); }
  if (Date.now() - jwks.at > 36e5 || !jwks.keys.some(k => k.kid === head.kid)) jwks = { at: Date.now(), keys: (await (await fetch(JWKS)).json()).keys };
  const jwk = jwks.keys.find(k => k.kid === head.kid), now = Date.now() / 1000;
  if (!jwk || head.alg !== 'RS256' || body.aud !== PROJECT || body.iss !== 'https://securetoken.google.com/' + PROJECT || !(body.exp > now) || !(body.iat < now + 60) || !body.sub) throw new Bad(401, 'bad token');
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, unb64(s), te.encode(h + '.' + p))) throw new Bad(401, 'bad signature');
  return { uid: body.sub, token };
}

// Reads with the caller's own token, so the site's security rules apply here too
async function read(path, token) {
  const r = await fetch(DOCS + path, { headers: { authorization: 'Bearer ' + token } });
  if (!r.ok) throw new Bad(403, 'not allowed');
  const f = (await r.json()).fields || {}, o = {};
  for (const k in f) o[k] = f[k].stringValue ?? f[k].timestampValue ?? (f[k].arrayValue?.values || []).map(v => v.stringValue);
  return o;
}

// ---- web push: VAPID (RFC 8292) and message encryption (RFC 8291) ----
async function vapid(env) {
  let k = await env.KV.get('vapid', 'json');
  if (!k) {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
    k = { pub: b64(await crypto.subtle.exportKey('raw', pair.publicKey)), jwk: await crypto.subtle.exportKey('jwk', pair.privateKey) };
    await env.KV.put('vapid', JSON.stringify(k));
  }
  return k;
}
async function hkdf(salt, ikm, info, len) {
  const k = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, len * 8));
}
async function encrypt(sub, text) {
  const ua = unb64(sub.p256dh), auth = unb64(sub.auth), salt = crypto.getRandomValues(new Uint8Array(16));
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const as = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const peer = await crypto.subtle.importKey('raw', ua, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, pair.privateKey, 256));
  const ikm = await hkdf(auth, secret, cat(te.encode('WebPush: info\0'), ua, as), 32);
  const cek = await hkdf(salt, ikm, te.encode('Content-Encoding: aes128gcm\0'), 16);
  const nonce = await hkdf(salt, ikm, te.encode('Content-Encoding: nonce\0'), 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const data = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(te.encode(text), new Uint8Array([2]))));
  return cat(salt, new Uint8Array([0, 0, 16, 0, 65]), as, data);
}
async function push(env, sub, payload) {
  const k = await vapid(env), aud = new URL(sub.endpoint).origin;
  const head = b64(te.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' }))), claim = b64(te.encode(JSON.stringify({ aud, exp: Math.floor(Date.now() / 1000) + 43200, sub: SITE })));
  const key = await crypto.subtle.importKey('jwk', k.jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = b64(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, te.encode(head + '.' + claim)));
  const r = await fetch(sub.endpoint, { method: 'POST', body: await encrypt(sub, JSON.stringify({ ...payload, snd: sub.snd, vib: sub.vib })),
    headers: { authorization: `vapid t=${head}.${claim}.${sig}, k=${k.pub}`, 'content-encoding': 'aes128gcm', 'content-type': 'application/octet-stream', ttl: '86400', urgency: 'high' } });
  return r.status;
}

// ---- routes ----
const subs = async (env, uid) => (await env.KV.get('s:' + uid, 'json')) || [];
const store = (env, uid, list) => list.length ? env.KV.put('s:' + uid, JSON.stringify(list)) : env.KV.delete('s:' + uid);
const okEndpoint = e => { try { const u = new URL(e); return u.protocol === 'https:' && !u.port && e.length < 1000 && PUSH_HOSTS.some(h => h.test(u.hostname)); } catch { return false; } };
const recent = (t, sec) => Math.abs(Date.now() - Date.parse(t)) < sec * 1000;
const seen = new Set();

async function subscribe(env, me, b) {
  const s = b.sub || {}, k = s.keys || {};
  let good = okEndpoint(s.endpoint);
  try { good = good && unb64(k.p256dh).length === 65 && unb64(k.auth).length === 16; } catch { good = false; }
  if (!good) throw new Bad(400, 'bad subscription');
  const old = await subs(env, me.uid), item = { endpoint: s.endpoint, p256dh: k.p256dh, auth: k.auth, snd: b.snd !== false, vib: b.vib !== false };
  const list = [item, ...old.filter(x => x.endpoint !== s.endpoint)].slice(0, 5);
  if (JSON.stringify(list) !== JSON.stringify(old)) await store(env, me.uid, list); // saves the free daily write quota
  return { ok: true };
}
async function unsubscribe(env, me, b) {
  const old = await subs(env, me.uid), list = old.filter(x => x.endpoint !== b.endpoint);
  if (list.length !== old.length) await store(env, me.uid, list);
  return { ok: true };
}
async function notify(env, me, b) {
  const id = String(b.id || '');
  if (!/^[\w-]{3,270}$/.test(id)) throw new Bad(400, 'bad id');
  let to, side, title, text, url, group, once;
  if (b.kind === 'like') {
    const d = await read('likes/' + id, me.token);
    if (d.from !== me.uid || !recent(d.at, 300)) throw new Bad(403, 'not yours');
    to = d.to; side = d.side; once = 'd:' + id; group = 'w'; url = '#w=' + (side === 'p' ? 't' : 'p');
  } else if (b.kind === 'match' || b.kind === 'msg') {
    const d = await read('matches/' + id, me.token);
    if (!d.users?.includes(me.uid)) throw new Bad(403, 'not yours');
    to = d.users.find(u => u !== me.uid); side = d.p === me.uid ? 'p' : 't'; group = id; url = '#c=' + id;
    if (b.kind === 'match') { if (d.lastBy || !recent(d.lastAt, 300)) throw new Bad(403, 'not new'); once = 'd:m' + id; }
    else {
      if (d.lastBy !== me.uid || !recent(d.lastAt, 120)) throw new Bad(403, 'not new');
      const k = id + d.lastAt; if (seen.has(k)) return { sent: 0 }; if (seen.size > 5000) seen.clear(); seen.add(k);
      text = d.last.slice(0, 160);
    }
  } else throw new Bad(400, 'bad kind');
  const list = await subs(env, to);
  if (!list.length) return { sent: 0 };
  if (once) { if (await env.KV.get(once)) return { sent: 0 }; await env.KV.put(once, '1', { expirationTtl: 86400 }); }
  const name = (await read((side === 'p' ? 'players/' : 'teams/') + me.uid, me.token)).name || 'חסר אחד';
  if (b.kind === 'like') { title = side === 'p' ? `${name} רוצה לשחק אצלכם` : `${name} רוצים אותך בהרכב`; text = 'היכנס כדי לאשר'; }
  else if (b.kind === 'match') { title = 'כבר לא חסר!'; text = `יש התאמה עם ${name}`; }
  else title = name;
  const codes = await Promise.all(list.map(s => push(env, s, { t: title, b: text, u: url, g: group }).catch(() => 0)));
  const live = list.filter((_, i) => codes[i] !== 404 && codes[i] !== 410);
  if (live.length !== list.length) await store(env, to, live);
  return { sent: codes.filter(c => c >= 200 && c < 300).length };
}

export default {
  async fetch(req, env) {
    const from = req.headers.get('origin'), cors = { 'access-control-allow-origin': ORIGINS.includes(from) ? from : ORIGIN, 'access-control-allow-headers': 'authorization,content-type', 'access-control-allow-methods': 'GET,POST', 'access-control-max-age': '86400', vary: 'origin' };
    const out = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { ...cors, 'content-type': 'application/json' } });
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    const path = new URL(req.url).pathname;
    try {
      if (req.method === 'GET' && path === '/key') return out({ key: (await vapid(env)).pub });
      const fn = { '/sub': subscribe, '/unsub': unsubscribe, '/notify': notify }[path];
      if (req.method !== 'POST' || !fn) return out({ error: 'not found' }, 404);
      const me = await caller(req), raw = await req.text();
      if (raw.length > 4000) throw new Bad(413, 'too big');
      let body; try { body = JSON.parse(raw); } catch { throw new Bad(400, 'bad json'); }
      return out(await fn(env, me, body || {}));
    } catch (e) {
      if (e instanceof Bad) return out({ error: e.message }, e.status);
      console.error(e); return out({ error: 'server error' }, 500);
    }
  }
};
