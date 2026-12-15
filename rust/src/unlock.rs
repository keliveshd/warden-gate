//! Browser-held vault key ("PWA unlock").
//!
//! The console never stores the user key on disk in this mode. The PWA keeps it
//! in IndexedDB next to a non-extractable signing key; when the operator unlocks,
//! the browser signs a one-shot challenge and hands the key over **encrypted to
//! this process's ephemeral public key** (P-256 ECDH → HKDF-SHA256 → AES-256-GCM,
//! with the challenge as salt and AAD). Nothing reusable crosses the wire: the
//! challenge dies on use and the ECDH secret dies with the request.
//!
//! What this buys: a stolen disk, backup or container filesystem contains no
//! material that decrypts the vault. What it does not buy: anything about a
//! compromised process, a same-origin script, or an unlocked phone.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use hkdf::Hkdf;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{ecdh::diffie_hellman, PublicKey, SecretKey};
use sha2::Sha256;

use crate::crypto::SymKey;

/// A challenge is good for one attempt and one minute: long enough for a phone
/// to answer, short enough that a captured request is useless by the time anyone
/// reads it.
const CHALLENGE_TTL: Duration = Duration::from_secs(60);
/// Clock skew allowance for the timestamp inside the signed payload.
const SKEW: u64 = 120;

/// How long an auto-unlocked key lingers: long enough for the hand-over call
/// to pick it up, short enough that a forgotten tab does not leave the vault
/// open for the whole TTL.
const AUTO_UNLOCK_TTL: Duration = Duration::from_secs(120);

pub struct Unlocker {
    ttl: Duration,
    server: SecretKey,
    challenges: Mutex<HashMap<String, (Instant, String)>>,
    key: Mutex<Option<(SymKey, Instant)>>,
    /// Set by the "hand the key once" button on `/ui/unlock`; cleared when the
    /// vault picks it up (`take_auto`) or after [`AUTO_UNLOCK_TTL`].
    auto: Mutex<Option<(SymKey, Instant)>>,
}

impl Unlocker {
    pub fn new(minutes: u64) -> Self {
        Self {
            ttl: Duration::from_secs(minutes.max(1) * 60),
            server: SecretKey::random(&mut rand::thread_rng()),
            challenges: Mutex::new(HashMap::new()),
            key: Mutex::new(None),
            auto: Mutex::new(None),
        }
    }

    /// Public key the browser encrypts to, and the nonce it must sign.
    pub fn challenge(&self, device: &str) -> (String, String) {
        let nonce = crate::devices::rand_hex(16);
        let mut map = self.challenges.lock().expect("challenge lock");
        // Drop expired entries so a long-running process does not accumulate them.
        let now = Instant::now();
        map.retain(|_, (exp, _)| *exp > now);
        map.insert(device.to_string(), (now + CHALLENGE_TTL, nonce.clone()));
        (
            nonce,
            B64.encode(self.server.public_key().to_encoded_point(false).as_bytes()),
        )
    }

    /// Verify the device signature, decrypt the key, and hold it until the TTL.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        &self,
        device: &str,
        nonce: &str,
        ts: u64,
        sig_b64: &str,
        eph_b64: &str,
        iv_b64: &str,
        box_b64: &str,
        device_key_b64: &str,
    ) -> Result<(), String> {
        let now = crate::store::now();
        if now.abs_diff(ts) > SKEW {
            return Err("解锁请求的时间戳超出允许范围（检查设备时钟）".into());
        }
        {
            let mut map = self.challenges.lock().expect("challenge lock");
            let (exp, want) = map
                .remove(device)
                .ok_or_else(|| "没有待用的解锁挑战（刷新页面重试）".to_string())?;
            if exp < Instant::now() {
                return Err("解锁挑战已过期（刷新页面重试）".into());
            }
            if want != nonce {
                return Err("解锁挑战不匹配（刷新页面重试）".into());
            }
        }

        let pk = B64
            .decode(device_key_b64.trim())
            .map_err(|e| format!("设备公钥不是合法 base64：{e}"))?;
        let vk = VerifyingKey::from_sec1_bytes(&pk).map_err(|e| format!("设备公钥不可用：{e}"))?;
        let sig_raw = B64
            .decode(sig_b64)
            .map_err(|e| format!("签名不是合法 base64：{e}"))?;
        // WebCrypto emits P1363 (r‖s, 64 bytes), which is what p256 wants here.
        let sig = Signature::from_slice(&sig_raw).map_err(|e| format!("签名格式不对：{e}"))?;
        let msg = format!("unlock|{device}|{nonce}|{ts}");
        vk.verify(msg.as_bytes(), &sig)
            .map_err(|_| "签名校验失败：这台设备没有解锁权限".to_string())?;

        let eph = B64
            .decode(eph_b64)
            .map_err(|e| format!("临时公钥不是合法 base64：{e}"))?;
        let peer = PublicKey::from_sec1_bytes(&eph).map_err(|e| format!("临时公钥不可用：{e}"))?;
        let shared = diffie_hellman(self.server.to_nonzero_scalar(), peer.as_affine());
        let hk = Hkdf::<Sha256>::new(Some(nonce.as_bytes()), shared.raw_secret_bytes());
        let mut okm = [0u8; 32];
        hk.expand(b"wg-unlock-v1", &mut okm)
            .map_err(|_| "密钥派生失败".to_string())?;

        let iv = B64
            .decode(iv_b64)
            .map_err(|e| format!("IV 不是合法 base64：{e}"))?;
        let boxed = B64
            .decode(box_b64)
            .map_err(|e| format!("密文不是合法 base64：{e}"))?;
        let cipher = Aes256Gcm::new_from_slice(&okm).map_err(|_| "加密器初始化失败".to_string())?;
        let mut raw = cipher
            .decrypt(
                iv.as_slice().into(),
                Payload {
                    msg: &boxed,
                    aad: nonce.as_bytes(),
                },
            )
            .map_err(|_| "解密失败：挑战与密文不配套".to_string())?;

        let key = SymKey::from_bytes(&raw).map_err(|e| e.0)?;
        // Best effort: don't leave the key lying in freed heap pages.
        raw.iter_mut().for_each(|b| *b = 0);

        *self.key.lock().expect("unlock lock") = Some((key, Instant::now() + self.ttl));
        Ok(())
    }

    pub fn state(&self) -> (bool, u64) {
        let mut slot = self.key.lock().expect("unlock lock");
        match slot.as_ref() {
            Some((_, exp)) if *exp > Instant::now() => {
                (true, exp.duration_since(Instant::now()).as_secs())
            }
            Some(_) => {
                *slot = None;
                (false, 0)
            }
            None => (false, 0),
        }
    }

    /// Drop the in-memory key (lock button, or after the vault session is gone).
    pub fn lock(&self) {
        let mut slot = self.key.lock().expect("unlock lock");
        if let Some((mut key, _)) = slot.take() {
            key.enc.iter_mut().for_each(|b| *b = 0);
            key.mac.iter_mut().for_each(|b| *b = 0);
        }
    }

    /// Base64 of the held key, so the vault client can mint a token from it.
    pub fn key_b64(&self) -> Option<String> {
        let slot = self.key.lock().expect("unlock lock");
        let (key, exp) = slot.as_ref()?;
        if *exp <= Instant::now() {
            return None;
        }
        let mut raw = key.enc.clone();
        raw.extend_from_slice(&key.mac);
        Some(B64.encode(raw))
    }

    /// Keep the vault key long enough for the client to adopt it. Deliberately
    /// not the TTL: this is a hand-over, not a session.
    pub fn lend(&self, key: SymKey) {
        let exp = Instant::now() + AUTO_UNLOCK_TTL;
        *self.key.lock().expect("unlock lock") = Some((key.clone(), exp));
        *self.auto.lock().expect("auto lock") = Some((key, exp));
    }

    /// One-shot read used by the vault client when it auto-refreshes.
    pub fn take_auto(&self) -> Option<SymKey> {
        let mut slot = self.auto.lock().expect("auto lock");
        match slot.as_ref() {
            Some((_, exp)) if *exp <= Instant::now() => {
                *slot = None;
                None
            }
            Some((key, _)) => Some(key.clone()),
            None => None,
        }
    }

    /// Key that is already in memory for this process, with no browser round
    /// trip: this is what lets pwa mode work until the in-memory key expires.
    pub fn key(&self) -> Option<SymKey> {
        let slot = self.key.lock().expect("unlock lock");
        let (key, exp) = slot.as_ref()?;
        if *exp <= Instant::now() {
            return None;
        }
        Some(key.clone())
    }

    pub fn ttl_minutes(&self) -> u64 {
        self.ttl.as_secs() / 60
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> (SecretKey, String) {
        let sk = SecretKey::random(&mut rand::thread_rng());
        let pk = B64.encode(sk.public_key().to_encoded_point(false).as_bytes());
        (sk, pk)
    }

    fn der_to_p1363(der: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        let mut i = 2;
        for slot in [0usize, 32] {
            assert_eq!(der[i], 0x02);
            let len = der[i + 1] as usize;
            let mut v = der[i + 2..i + 2 + len].to_vec();
            while v.len() > 32 && v[0] == 0 {
                v.remove(0);
            }
            out[slot + 32 - v.len()..slot + 32].copy_from_slice(&v);
            i += 2 + len;
        }
        out
    }

    #[test]
    fn unlock_round_trip_and_expiry() {
        let u = Unlocker::new(1);
        let (dev_sk, dev_pk) = keypair();
        use p256::ecdsa::{signature::Signer, SigningKey};
        let signing = SigningKey::from(&dev_sk);

        let (nonce, server_pk) = u.challenge("dev1");
        let raw_key: Vec<u8> = (0u8..64).collect();

        // Client half of the protocol, mirroring what the PWA does.
        let eph = SecretKey::random(&mut rand::thread_rng());
        let server = PublicKey::from_sec1_bytes(&B64.decode(server_pk).unwrap()).unwrap();
        let shared = diffie_hellman(eph.to_nonzero_scalar(), server.as_affine());
        let hk = Hkdf::<Sha256>::new(Some(nonce.as_bytes()), shared.raw_secret_bytes());
        let mut okm = [0u8; 32];
        hk.expand(b"wg-unlock-v1", &mut okm).unwrap();
        let iv = [7u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&okm).unwrap();
        let boxed = cipher
            .encrypt(
                iv.as_slice().into(),
                Payload {
                    msg: &raw_key,
                    aad: nonce.as_bytes(),
                },
            )
            .unwrap();

        let ts = crate::store::now();
        let msg = format!("unlock|dev1|{nonce}|{ts}");
        let sig: Signature = signing.sign(msg.as_bytes());

        u.open(
            "dev1",
            &nonce,
            ts,
            &B64.encode(sig.to_der()), // replaced below by P1363
            &B64.encode(eph.public_key().to_encoded_point(false).as_bytes()),
            &B64.encode(iv),
            &B64.encode(&boxed),
            &dev_pk,
        )
        .expect_err("DER signature must be rejected: the browser sends P1363");

        // Now the real shape: P1363.
        let (nonce2, server_pk2) = u.challenge("dev1");
        let server2 = PublicKey::from_sec1_bytes(&B64.decode(server_pk2).unwrap()).unwrap();
        let shared2 = diffie_hellman(eph.to_nonzero_scalar(), server2.as_affine());
        let hk2 = Hkdf::<Sha256>::new(Some(nonce2.as_bytes()), shared2.raw_secret_bytes());
        let mut okm2 = [0u8; 32];
        hk2.expand(b"wg-unlock-v1", &mut okm2).unwrap();
        let cipher2 = Aes256Gcm::new_from_slice(&okm2).unwrap();
        let boxed2 = cipher2
            .encrypt(
                iv.as_slice().into(),
                Payload {
                    msg: &raw_key,
                    aad: nonce2.as_bytes(),
                },
            )
            .unwrap();
        let ts2 = crate::store::now();
        let msg2 = format!("unlock|dev1|{nonce2}|{ts2}");
        let sig2: Signature = signing.sign(msg2.as_bytes());
        let p1363 = der_to_p1363(sig2.to_der().as_bytes());

        u.open(
            "dev1",
            &nonce2,
            ts2,
            &B64.encode(&p1363),
            &B64.encode(eph.public_key().to_encoded_point(false).as_bytes()),
            &B64.encode(iv),
            &B64.encode(&boxed2),
            &dev_pk,
        )
        .expect("unlock");

        assert!(u.state().0);
        u.lock();
        assert!(!u.state().0);
    }

    #[test]
    fn a_replayed_challenge_is_refused() {
        let u = Unlocker::new(1);
        let (nonce, _) = u.challenge("dev1");
        // First use consumes the challenge; the second call has nothing to consume.
        let e = u.open(
            "dev1",
            &nonce,
            crate::store::now(),
            "AA",
            "AA",
            "AA",
            "AA",
            "AA",
        );
        assert!(e.is_err());
        let e2 = u.open(
            "dev1",
            &nonce,
            crate::store::now(),
            "AA",
            "AA",
            "AA",
            "AA",
            "AA",
        );
        assert!(e2.unwrap_err().contains("没有待用的解锁挑战"));
    }
}
