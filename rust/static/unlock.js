/* PWA-side vault key: kept in IndexedDB, handed over once per unlock.
 *
 * Protocol (mirrors rust/src/unlock.rs):
 *   sig  = ECDSA-P256(SHA-256, "unlock|device|nonce|ts")
 *   box  = AES-256-GCM(HKDF-SHA256(salt=nonce, info="wg-unlock-v1", ECDH(eph, server)), key)
 * The server's public key is ephemeral per process; the challenge dies on use.
 */
(function () {
  'use strict';
  const DB = 'wg-unlock';
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const enc = new TextEncoder();
  const $ = (id) => document.getElementById(id);
  const status = (msg, bad) => {
    const el = $('ustat');
    if (!el) return;
    el.textContent = msg;
    el.style.color = bad ? 'var(--danger, #f87171)' : '';
  };

  function openDb() {
    return new Promise((res, rej) => {
      const r = indexedDB.open(DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore('kv');
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  }
  async function get(key) {
    const db = await openDb();
    return new Promise((res, rej) => {
      const t = db.transaction('kv', 'readonly').objectStore('kv').get(key);
      t.onsuccess = () => res(t.result);
      t.onerror = () => rej(t.error);
    });
  }
  async function put(key, val) {
    const db = await openDb();
    return new Promise((res, rej) => {
      const t = db.transaction('kv', 'readwrite').objectStore('kv').put(val, key);
      t.onsuccess = () => res();
      t.onerror = () => rej(t.error);
    });
  }

  async function signingKey() {
    let kp = await get('sign');
    if (kp) return kp;
    kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    // Only the pair is stored; the private half is non-extractable.
    await put('sign', kp);
    return kp;
  }

  async function registerAndUnlock() {
    const raw = ($('key').value || '').trim();
    if (!raw) return status('先粘贴 user key', true);
    try {
      status('生成设备密钥…');
      const kp = await signingKey();
      const pub = await crypto.subtle.exportKey('raw', kp.publicKey);
      const reg = await fetch('/ui/devices/register-pwa', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ name: 'PWA 解锁设备', public_key: b64(pub) }),
      });
      if (!reg.ok) throw new Error((await reg.json()).error || '登记失败');
      const dev = await reg.json();
      await put('blob', { device: dev.id, key: raw });
      $('key').value = '';
      await unlock(dev.id, raw);
    } catch (e) {
      status(String(e.message || e), true);
    }
  }

  async function unlock(device, keyB64) {
    status('请求挑战…');
    const ch = await fetch('/ui/unlock/challenge?device=' + encodeURIComponent(device));
    if (!ch.ok) throw new Error((await ch.json()).error || '拿不到挑战');
    const { nonce, server_key } = await ch.json();
    // The server salts with the ASCII nonce, not its base64 decoding.
    const nonceBytes = new TextEncoder().encode(nonce);
    const ts = Math.floor(Date.now() / 1000);

    const serverKey = await crypto.subtle.importKey(
      'raw', unb64(server_key), { name: 'ECDH', namedCurve: 'P-256' }, false, []);
    const eph = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: serverKey }, eph.privateKey, 256);
    const hk = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    const aes = await crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: nonceBytes, info: enc.encode('wg-unlock-v1') },
      hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const box = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: nonceBytes }, aes, enc.encode(keyB64));

    const kp = await signingKey();
    const msg = `unlock|${device}|${nonce}|${ts}`;
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, enc.encode(msg));
    const ephPub = await crypto.subtle.exportKey('raw', eph.publicKey);

    status('回传密钥…');
    const r = await fetch('/ui/unlock', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        device, nonce, ts,
        sig: b64(sig), eph: b64(ephPub), iv: b64(iv), box: b64(box),
      }),
    });
    if (!r.ok) throw new Error((await r.json()).error || '解锁被拒');
    location.href = '/ui?m=' + encodeURIComponent('已解锁');
  }

  async function start() {
    if (!window.crypto || !crypto.subtle) {
      return status('这个浏览器不支持 WebCrypto，无法在本机保存密钥', true);
    }
    const blob = await get('blob');
    if (blob && blob.device && blob.key) {
      $('unlock-block').hidden = false;
      $('btn-unlock').onclick = () => unlock(blob.device, blob.key).catch((e) => status(String(e.message || e), true));
    } else {
      $('setup-block').hidden = false;
      $('btn-register').onclick = registerAndUnlock;
    }
    const remain = $('remain');
    if (remain) {
      let n = parseInt(remain.textContent, 10) || 0;
      setInterval(() => {
        n = Math.max(0, n - 1);
        remain.textContent = String(n);
      }, 1000);
    }
  }
  start().catch((e) => status(String(e.message || e), true));
})();
