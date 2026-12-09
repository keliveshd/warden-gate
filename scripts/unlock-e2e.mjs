// End-to-end check for the PWA unlock protocol, browser-side crypto included.
// Runs in Node 20+ (webcrypto + fetch). Usage:
//   BASE=http://127.0.0.1:18391 USER=admin PASS=... node scripts/unlock-e2e.mjs
const BASE = process.env.BASE || 'http://127.0.0.1:18391';
const USER = process.env.USER_NAME || 'admin';
const PASS = process.env.USER_PASS || 'adminpass123';
const USER_KEY = process.env.USER_KEY || '';

const b64 = (b) => Buffer.from(new Uint8Array(b)).toString('base64');
const unb64 = (s) => Uint8Array.from(Buffer.from(s, 'base64'));
const enc = new TextEncoder();

function fail(msg) {
  console.error('FAIL:', msg);
  process.exit(1);
}

let cookie = '';
async function call(path, opts = {}) {
  const r = await fetch(BASE + path, {
    ...opts,
    headers: { ...(opts.headers || {}), ...(cookie ? { cookie } : {}) },
    redirect: 'manual',
  });
  const set = r.headers.getSetCookie ? r.headers.getSetCookie() : [];
  for (const c of set) if (c.startsWith('wg_session=')) cookie = c.split(';')[0];
  return r;
}

const login = await call('/ui/login', {
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ user: USER, pass: PASS }).toString(),
});
if (login.status !== 303) fail(`login: ${login.status} ${await login.text()}`);
console.log('login ok');

const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
const pub = await crypto.subtle.exportKey('raw', kp.publicKey);
const reg = await call('/ui/devices/register-pwa', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ name: 'node 模拟浏览器', public_key: b64(pub) }),
});
if (!reg.ok) fail(`register: ${reg.status} ${await reg.text()}`);
const dev = await reg.json();
console.log('registered', dev.id);

// The wizard hop: key mode leaves the key in setup.json, and the console
// session can read it back to enrol this browser without a manual paste.
const rb = await call('/ui/unlock/key', { cache: 'no-store' });
if (!rb.ok) fail(`read-back: ${rb.status} ${await rb.text()}`);
const { key: storedKey } = await rb.json();
if (!storedKey) fail('read-back handed back an empty key');
if (USER_KEY && storedKey !== USER_KEY) fail(`read-back key mismatch: ${storedKey.slice(0, 8)}…`);
console.log('read-back ok, key len', storedKey.length);
// The browser hands over whatever the read-back gave it, so encrypt that — a
// fixture key of the wrong length would fail in SymKey::from_bytes (64 bytes
// decoded) before the interesting parts ever run.
const handedKey = storedKey;

const hop = await call('/ui/login?next=' + encodeURIComponent('/ui/unlock?enroll=1'));
if (hop.status !== 303) fail(`login hop: ${hop.status}`);
const hopTo = hop.headers.get('location') || '';
if (hopTo !== '/ui/unlock?enroll=1') fail(`login hop landed on ${hopTo}`);
const page = await call(hopTo);
const html = await page.text();
if (page.status !== 200 || !html.includes('id="btn-fill"')) fail('enroll page does not offer the read-back button');
const js = await (await call('/ui/unlock.js')).text();
if (!js.includes('enroll=1')) fail('unlock.js never auto-clicks the read-back on ?enroll=1');
console.log('wizard enrol hop ok');

const ch = await call('/ui/unlock/challenge?device=' + encodeURIComponent(dev.id));
if (!ch.ok) fail(`challenge: ${ch.status} ${await ch.text()}`);
const { nonce, server_key } = await ch.json();

const serverKey = await crypto.subtle.importKey('raw', unb64(server_key), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: serverKey }, eph.privateKey, 256);
const hk = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
const aes = await crypto.subtle.deriveKey(
  { name: 'HKDF', hash: 'SHA-256', salt: enc.encode(nonce), info: enc.encode('wg-unlock-v1') },
  hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const iv = crypto.getRandomValues(new Uint8Array(12));
const box = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: enc.encode(nonce) }, aes, enc.encode(handedKey));

const ts = Math.floor(Date.now() / 1000);
const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, enc.encode(`unlock|${dev.id}|${nonce}|${ts}`));
const ephPub = await crypto.subtle.exportKey('raw', eph.publicKey);

const un = await call('/ui/unlock', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ device: dev.id, nonce, ts, sig: b64(sig), eph: b64(ephPub), iv: b64(iv), box: b64(box) }),
});
if (un.status !== 303) fail(`unlock: ${un.status} ${await un.text()}`);
console.log('unlock accepted:', un.headers.get('location'));

// Replay the same body: the challenge is single-use, so this must be refused.
const replay = await call('/ui/unlock', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ device: dev.id, nonce, ts, sig: b64(sig), eph: b64(ephPub), iv: b64(iv), box: b64(box) }),
});
if (replay.status !== 400) fail(`replay should be 400, got ${replay.status}`);
console.log('replay refused:', (await replay.json()).error);

const hz = await call('/healthz');
const state = await hz.json();
if (!state.vault?.unlocked) fail(`healthz says locked: ${JSON.stringify(state.vault)}`);
console.log('healthz vault:', JSON.stringify(state.vault));

const lock = await call('/ui/lock', { method: 'POST' });
if (lock.status !== 303) fail(`lock: ${lock.status}`);
const after = await (await call('/healthz')).json();
if (after.vault?.unlocked) fail('still unlocked after lock');
console.log('locked again:', JSON.stringify(after.vault));
console.log('PASS');
