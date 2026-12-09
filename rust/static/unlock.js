/* PWA-side vault key: kept in IndexedDB, handed over once per unlock.
 *
 * Protocol (mirrors rust/src/unlock.rs):
 *   sig  = ECDSA-P256(SHA-256, "unlock|device|nonce|ts")
 *   box  = AES-256-GCM(HKDF-SHA256(salt=nonce, info="wg-unlock-v1", ECDH(eph, server)), key)
 * The server's public key is ephemeral per process; the challenge dies on use.
 *
 * At rest the key can be wrapped with a WebAuthn PRF secret (B3): creating a
 * platform credential with the prf extension yields a stable 32-byte secret that
 * only appears after a fingerprint/face check. That secret, not the browser's
 * plain storage, becomes the key-encryption key. Without PRF support the key
 * stays in IndexedDB in the clear, and the page says so.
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

  const PRF_SALT = enc.encode('warden-gate|unlock|v1');

  async function platformAvailable() {
    try {
      return !!(window.PublicKeyCredential &&
        await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable());
    } catch (e) {
      return false;
    }
  }

  const prfOutput = (results) => {
    const first = results && results.prf && results.prf.results && results.prf.results.first;
    return first ? new Uint8Array(first) : null;
  };

  async function deriveKek(prf, credId) {
    const hk = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: credId, info: enc.encode(['wg', 'keywrap', 'v1'].join('-')) },
      hk, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  /** Wrap the stored key with the authenticator's PRF secret. */
  async function wrapWithBiometric(blob) {
    if (!(await platformAvailable())) {
      throw new Error('这台设备没有可用的系统认证（指纹/面容/系统 PIN）');
    }
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { name: 'warden-gate', id: location.hostname },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'warden-gate', displayName: 'warden-gate' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: {
          authenticatorAttachment: 'platform',
          residentKey: 'required',
          userVerification: 'required',
        },
        timeout: 60000,
        extensions: { prf: { eval: { first: PRF_SALT } } },
      },
    });
    let prf = prfOutput(cred.getClientExtensionResults());
    if (!prf) {
      // Some platforms only hand back PRF on an assertion, not on creation.
      const a = await navigator.credentials.get({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          allowCredentials: [{ type: 'public-key', id: cred.rawId }],
          userVerification: 'required',
          timeout: 60000,
          extensions: { prf: { eval: { first: PRF_SALT } } },
        },
      });
      prf = prfOutput(a.getClientExtensionResults());
    }
    if (!prf) throw new Error('这个浏览器没有实现 WebAuthn PRF，密钥只能明文留在本机');

    const credId = new Uint8Array(cred.rawId);
    const kek = await deriveKek(prf, credId);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, kek, enc.encode(blob.key));
    await put('blob', {
      device: blob.device,
      wrapped: { iv: b64(iv), data: b64(data), credId: b64(credId) },
    });
  }

  /** Ask the authenticator for its PRF secret and unwrap the stored key. */
  async function unwrapWithBiometric(blob) {
    const credId = unb64(blob.wrapped.credId);
    const a = await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ type: 'public-key', id: credId }],
        userVerification: 'required',
        timeout: 60000,
        extensions: { prf: { eval: { first: PRF_SALT } } },
      },
    });
    const prf = prfOutput(a.getClientExtensionResults());
    if (!prf) throw new Error('系统认证没有返回 PRF，无法解封密钥');
    const kek = await deriveKek(prf, credId);
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: unb64(blob.wrapped.iv) }, kek, unb64(blob.wrapped.data));
    return new TextDecoder().decode(plain);
  }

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
    if (blob && blob.device && (blob.key || blob.wrapped)) {
      $('setup-block').hidden = true;
      $('unlock-block').hidden = false;
      const box = $('biometric-hint');
      if (box) {
        box.textContent = blob.wrapped
          ? '本机密钥已用系统认证（指纹/面容/PIN）包裹，解锁时会先要求验证。'
          : '本机密钥以明文存在这个浏览器里。可以打开系统认证，让它变成需要指纹才能解封。';
      }
      $('btn-unlock').onclick = async () => {
        try {
          status(blob.wrapped ? '等待系统认证…' : '请求挑战…');
          const key = blob.wrapped ? await unwrapWithBiometric(blob) : blob.key;
          await unlock(blob.device, key);
        } catch (e) {
          status(String(e.message || e), true);
        }
      };
      const lend = $('btn-lend');
      if (lend) {
        lend.onclick = async () => {
          try {
            const key = blob.wrapped ? await unwrapWithBiometric(blob) : blob.key;
            status('交给 gate…');
            const r = await fetch('/ui/unlock/lend', {
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: JSON.stringify({ key }),
            });
            const j = await r.json().catch(() => ({}));
            if (!r.ok) throw new Error(j.error || ('交钥匙失败 ' + r.status));
            status('gate 已收下，MCP 现在可用；' + (j.ttl || 120) + ' 秒内 gate 会自行换 token 并续到 TTL。');
          } catch (e) {
            status(String(e.message || e), true);
          }
        };
      }
      const wa = $('btn-webauthn');
      if (wa) {
        if (blob.wrapped) {
          wa.hidden = true;
        } else {
          wa.hidden = false;
          wa.onclick = async () => {
            try {
              status('等待系统认证…');
              await wrapWithBiometric(blob);
              status('已启用：下次解锁需要指纹/面容');
              wa.hidden = true;
              if (box) box.textContent = '本机密钥已用系统认证（指纹/面容/PIN）包裹，解锁时会先要求验证。';
            } catch (e) {
              status(String(e.message || e), true);
            }
          };
        }
      }
    } else {
      $('setup-block').hidden = false;
      $('btn-register').onclick = registerAndUnlock;
      const fill = $('btn-fill');
      if (fill) {
        fill.onclick = async () => {
          try {
            status('读取 gate 上保存的密钥…');
            const r = await fetch('/ui/unlock/key', { cache: 'no-store' });
            const j = await r.json().catch(() => ({}));
            if (!r.ok) throw new Error(j.error || ('读取失败 ' + r.status));
            if (!j.key) throw new Error('gate 上没有保存密钥（pwa 模式不落盘），只能手输');
            $('key').value = j.key;
            await registerAndUnlock();
          } catch (e) {
            status(String(e.message || e), true);
          }
        };
        // The wizard lands here with ?enroll=1 in key mode: register this
        // browser right away instead of waiting for a second click.
        if (/[?&]enroll=1/.test(location.search)) fill.click();
      }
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
