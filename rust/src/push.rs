//! Web Push (RFC 8291 `aes128gcm`) with VAPID `ES256` signing.
//!
//! Everything here is pure Rust: `p256` for ECDH/ECDSA, `hkdf` for the key
//! schedule, `aes-gcm` for the payload. No `ring`/OpenSSL, so the binary keeps
//! building without a C toolchain.
//!
//! The VAPID key pair is a raw P-256 scalar given as base64url in
//! `VAPID_PRIVATE_KEY`; the public key is derived, so only one secret is ever
//! stored. Generate a pair with `warden-gate --gen-vapid`.

use std::fs;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::Aead;
use aes_gcm::{Aes128Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine as _;
use hkdf::Hkdf;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// One browser/device registration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Subscription {
    pub endpoint: String,
    #[serde(default)]
    pub p256dh: String,
    #[serde(default)]
    pub auth: String,
    #[serde(default)]
    pub ua: String,
    #[serde(default)]
    pub created_at: u64,
}

impl Subscription {
    pub fn from_web_push(endpoint: &str, p256dh: &str, auth: &str, ua: &str) -> Self {
        Self {
            endpoint: endpoint.to_string(),
            p256dh: p256dh.to_string(),
            auth: auth.to_string(),
            ua: ua.to_string(),
            created_at: now(),
        }
    }
}

fn b64(data: &[u8]) -> String {
    B64URL.encode(data)
}

fn unb64(data: &str) -> Result<Vec<u8>, String> {
    B64URL
        .decode(data.trim())
        .map_err(|e| format!("base64: {e}"))
}

/// VAPID key pair derived from a single 32-byte scalar.
pub struct Vapid {
    secret: SecretKey,
    public_b64: String,
    subject: String,
}

impl Vapid {
    /// `key` is base64url of the raw 32-byte P-256 scalar.
    pub fn from_b64(key: &str, subject: &str) -> Result<Self, String> {
        let raw = unb64(key)?;
        Self::from_bytes(&raw, subject)
    }

    pub fn from_bytes(raw: &[u8], subject: &str) -> Result<Self, String> {
        let secret = SecretKey::from_slice(raw).map_err(|e| format!("vapid key: {e}"))?;
        let public = secret
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        Ok(Self {
            public_b64: b64(&public),
            secret,
            subject: subject.to_string(),
        })
    }

    /// Fresh key pair, returned as (private_b64, public_b64).
    pub fn generate() -> (String, String) {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let secret = SecretKey::from_slice(&raw).expect("random scalar");
        let public = secret
            .public_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec();
        (b64(&raw), b64(&public))
    }

    pub fn public_key(&self) -> &str {
        &self.public_b64
    }

    /// `Authorization` header value for one push endpoint.
    pub fn authorization(&self, endpoint: &str) -> Result<String, String> {
        let aud = endpoint_origin(endpoint)?;
        let header = r#"{"typ":"JWT","alg":"ES256"}"#;
        let claims = format!(
            r#"{{"aud":"{aud}","exp":{},"sub":"{}"}}"#,
            now() + 12 * 3600,
            self.subject.replace('"', "")
        );
        let signing_input = format!("{}.{}", b64(header.as_bytes()), b64(claims.as_bytes()));
        let key = SigningKey::from(&self.secret);
        let sig: Signature = key.sign(signing_input.as_bytes());
        let jwt = format!("{}.{}", signing_input, b64(&sig.to_bytes()));
        Ok(format!("vapid t={jwt}, k={}", self.public_b64))
    }
}

fn endpoint_origin(endpoint: &str) -> Result<String, String> {
    let rest = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .ok_or_else(|| format!("unsupported endpoint: {endpoint}"))?;
    let scheme = if endpoint.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    let host = rest.split('/').next().unwrap_or(rest);
    Ok(format!("{scheme}://{host}"))
}

/// RFC 8291 `aes128gcm` body for one subscription.
pub fn encrypt(sub: &Subscription, payload: &[u8]) -> Result<Vec<u8>, String> {
    let ua_public = unb64(&sub.p256dh)?;
    let auth_secret = unb64(&sub.auth)?;
    if ua_public.len() != 65 {
        return Err(format!("p256dh must be 65 bytes, got {}", ua_public.len()));
    }
    let ua_key = PublicKey::from_sec1_bytes(&ua_public).map_err(|e| format!("p256dh: {e}"))?;

    // Ephemeral application-server key pair.
    let mut as_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut as_raw);
    let as_secret = SecretKey::from_slice(&as_raw).map_err(|e| format!("as key: {e}"))?;
    let as_public = as_secret
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();

    // IKM = HKDF(salt=auth_secret, ikm=ECDH, info="WebPush: info\0"||ua||as)
    let shared = p256::ecdh::diffie_hellman(as_secret.to_nonzero_scalar(), ua_key.as_affine())
        .raw_secret_bytes()
        .to_vec();
    let mut key_info = b"WebPush: info\x00".to_vec();
    key_info.extend_from_slice(&ua_public);
    key_info.extend_from_slice(&as_public);
    let ikm = hkdf_expand(&auth_secret, &shared, &key_info, 32)?;

    // RFC 8188 content coding.
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let cek = hkdf_expand(&salt, &ikm, b"Content-Encoding: aes128gcm\x00", 16)?;
    let nonce = hkdf_expand(&salt, &ikm, b"Content-Encoding: nonce\x00", 12)?;

    let mut plain = payload.to_vec();
    plain.push(0x02); // last-record padding delimiter

    let cipher = Aes128Gcm::new_from_slice(&cek).map_err(|e| format!("cek: {e}"))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plain.as_ref())
        .map_err(|e| format!("encrypt: {e}"))?;

    let mut body = Vec::with_capacity(16 + 4 + 1 + 65 + ciphertext.len());
    body.extend_from_slice(&salt);
    body.extend_from_slice(&4096u32.to_be_bytes());
    body.push(65u8);
    body.extend_from_slice(&as_public);
    body.extend_from_slice(&ciphertext);
    Ok(body)
}

fn hkdf_expand(salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Result<Vec<u8>, String> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = vec![0u8; len];
    hk.expand(info, &mut out)
        .map_err(|e| format!("hkdf: {e}"))?;
    Ok(out)
}

#[cfg(test)]
fn decrypt_with_auth(
    ua_secret_raw: &[u8],
    auth_secret: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, String> {
    let ua_secret = SecretKey::from_slice(ua_secret_raw).map_err(|e| e.to_string())?;
    let ua_public = ua_secret
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let salt = &body[..16];
    let as_public = &body[21..86];
    let ciphertext = &body[86..];
    let as_key = PublicKey::from_sec1_bytes(as_public).map_err(|e| e.to_string())?;
    let shared = p256::ecdh::diffie_hellman(ua_secret.to_nonzero_scalar(), as_key.as_affine())
        .raw_secret_bytes()
        .to_vec();
    let mut key_info = b"WebPush: info\x00".to_vec();
    key_info.extend_from_slice(&ua_public);
    key_info.extend_from_slice(as_public);
    let ikm = hkdf_expand(auth_secret, &shared, &key_info, 32)?;
    let cek = hkdf_expand(salt, &ikm, b"Content-Encoding: aes128gcm\x00", 16)?;
    let nonce = hkdf_expand(salt, &ikm, b"Content-Encoding: nonce\x00", 12)?;
    let cipher = Aes128Gcm::new_from_slice(&cek).map_err(|e| e.to_string())?;
    let mut plain = cipher
        .decrypt(Nonce::from_slice(&nonce), ciphertext)
        .map_err(|e| format!("decrypt: {e}"))?;
    while plain.last() == Some(&0) {
        plain.pop();
    }
    if plain.last() == Some(&0x02) {
        plain.pop();
    }
    Ok(plain)
}

/// Subscription registry persisted as JSONL next to the request ledger.
/// Cheap to clone: every field is reference counted, so a background
/// thread can hold its own handle while the handler keeps the original.
#[derive(Clone)]
pub struct Pusher {
    subs: Arc<Mutex<Vec<Subscription>>>,
    path: Arc<String>,
    vapid: Option<Arc<Vapid>>,
    ttl: u32,
}

impl Pusher {
    pub fn open(path: &str, vapid: Option<Vapid>, ttl: u32) -> Self {
        let mut subs = Vec::new();
        if let Ok(raw) = fs::read_to_string(path) {
            for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                if let Ok(s) = serde_json::from_str::<Subscription>(line) {
                    if !subs.iter().any(|x: &Subscription| x.endpoint == s.endpoint) {
                        subs.push(s);
                    }
                }
            }
        }
        Self {
            subs: Arc::new(Mutex::new(subs)),
            path: Arc::new(path.to_string()),
            vapid: vapid.map(Arc::new),
            ttl,
        }
    }

    pub fn enabled(&self) -> bool {
        self.vapid.is_some()
    }

    pub fn public_key(&self) -> Option<&str> {
        self.vapid.as_ref().map(|v| v.public_key())
    }

    /// Snapshot of every live subscription, for the device console.
    pub fn subs(&self) -> Vec<Subscription> {
        self.subs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Additive import from a backup: endpoints that already exist are skipped.
    pub fn merge(&self, incoming: Vec<Subscription>) -> (usize, usize) {
        let (mut added, mut skipped) = (0, 0);
        {
            let mut subs = self.subs.lock().unwrap_or_else(|e| e.into_inner());
            for s in incoming {
                if s.endpoint.trim().is_empty() || subs.iter().any(|x| x.endpoint == s.endpoint) {
                    skipped += 1;
                    continue;
                }
                subs.push(s);
                added += 1;
            }
        }
        if added > 0 {
            self.save();
        }
        (added, skipped)
    }

    pub fn count(&self) -> usize {
        self.subs.lock().map(|s| s.len()).unwrap_or(0)
    }

    fn save(&self) {
        let snapshot = match self.subs.lock() {
            Ok(s) => s.clone(),
            Err(e) => e.into_inner().clone(),
        };
        let mut out = String::new();
        for s in &snapshot {
            if let Ok(line) = serde_json::to_string(s) {
                out.push_str(&line);
                out.push('\n');
            }
        }
        let tmp = format!("{}.tmp", self.path);
        if let Some(dir) = std::path::Path::new(self.path.as_str()).parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Ok(mut f) = fs::File::create(&tmp) {
            let _ = f.write_all(out.as_bytes());
        }
        let _ = fs::rename(&tmp, self.path.as_str());
    }

    pub fn upsert(&self, sub: Subscription) {
        {
            let mut subs = self.subs.lock().unwrap_or_else(|e| e.into_inner());
            subs.retain(|s| s.endpoint != sub.endpoint);
            subs.push(sub);
        }
        self.save();
    }

    pub fn remove(&self, endpoint: &str) -> bool {
        let removed = {
            let mut subs = self.subs.lock().unwrap_or_else(|e| e.into_inner());
            let before = subs.len();
            subs.retain(|s| s.endpoint != endpoint);
            subs.len() != before
        };
        if removed {
            self.save();
        }
        removed
    }

    /// Push one payload to a single endpoint. `Err` carries the reason; the
    /// caller decides whether to prune (see `broadcast`).
    pub fn send_to(&self, endpoint: &str, payload: &serde_json::Value) -> Result<(), String> {
        let vapid = match self.vapid.clone() {
            Some(v) => v,
            None => return Err("push disabled: no VAPID key".to_string()),
        };
        let sub = {
            let subs = self.subs.lock().unwrap_or_else(|e| e.into_inner());
            subs.iter()
                .find(|s| s.endpoint == endpoint)
                .cloned()
                .ok_or_else(|| "unknown subscription".to_string())?
        };
        let body = payload.to_string();
        send_one(&vapid, &sub, body.as_bytes(), self.ttl)
    }

    /// Per-endpoint outcome, so callers can attribute a failure to a device
    /// row instead of only counting them.
    pub fn broadcast_detailed(&self, payload: &serde_json::Value) -> Vec<(String, bool, String)> {
        let Some(vapid) = self.vapid.as_ref() else {
            return vec![(String::new(), false, "push disabled: no VAPID key".into())];
        };
        let body = payload.to_string();
        let targets = match self.subs.lock() {
            Ok(s) => s.clone(),
            Err(e) => e.into_inner().clone(),
        };
        let mut out = Vec::with_capacity(targets.len());
        let mut dropped = Vec::new();
        for sub in targets {
            match send_one(vapid, &sub, body.as_bytes(), self.ttl) {
                Ok(()) => out.push((sub.endpoint.clone(), true, String::new())),
                Err(e) if e.starts_with("gone") => {
                    dropped.push(sub.endpoint.clone());
                    out.push((sub.endpoint.clone(), false, "订阅已失效".to_string()));
                }
                Err(e) => out.push((sub.endpoint.clone(), false, e)),
            }
        }
        for endpoint in &dropped {
            self.remove(endpoint);
        }
        out
    }

    /// Send one JSON payload to every registered device.
    /// Returns `(delivered, dropped, errors)`.
    pub fn broadcast(&self, payload: &serde_json::Value) -> (usize, usize, Vec<String>) {
        let report = self.broadcast_detailed(payload);
        let delivered = report.iter().filter(|(_, ok, _)| *ok).count();
        let dropped = report
            .iter()
            .filter(|(ep, ok, e)| !*ok && !ep.is_empty() && e == "订阅已失效")
            .count();
        let errors = report
            .into_iter()
            .filter(|(_, ok, e)| !*ok && !e.is_empty() && e != "订阅已失效")
            .map(|(_, _, e)| e)
            .collect();
        (delivered, dropped, errors)
    }
}

fn send_one(vapid: &Vapid, sub: &Subscription, payload: &[u8], ttl: u32) -> Result<(), String> {
    let body = encrypt(sub, payload)?;
    let auth = vapid.authorization(&sub.endpoint)?;
    // Build the connector explicitly: with `default-features = false` the
    // default agent can end up as "no TLS backend", which turns every push
    // service call into a local error instead of a network request.
    let tls = native_tls::TlsConnector::builder()
        .build()
        .map(std::sync::Arc::new)
        .map_err(|e| format!("tls init: {e}"))?;
    let agent = ureq::AgentBuilder::new()
        .tls_connector(tls)
        .timeout_connect(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(10))
        .build();
    match agent
        .post(&sub.endpoint)
        .set("Authorization", &auth)
        .set("Content-Encoding", "aes128gcm")
        .set("Content-Type", "application/octet-stream")
        .set("TTL", &ttl.to_string())
        .set("Urgency", "high")
        .send_bytes(&body)
    {
        Ok(_) => Ok(()),
        Err(ureq::Error::Status(404, _)) | Err(ureq::Error::Status(410, _)) => {
            Err(format!("gone {}", sub.endpoint))
        }
        Err(e) => Err(format!("push failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ua_pair() -> (Vec<u8>, String) {
        let mut raw = [7u8; 32];
        raw[0] = 42;
        let secret = SecretKey::from_slice(&raw).expect("ua key");
        (
            raw.to_vec(),
            b64(secret.public_key().to_encoded_point(false).as_bytes()),
        )
    }

    #[test]
    fn vapid_public_key_is_65_bytes() {
        let (private, public) = Vapid::generate();
        let v = Vapid::from_b64(&private, "mailto:test@example.com").expect("vapid");
        assert_eq!(v.public_key(), public);
        assert_eq!(unb64(&public).expect("b64").len(), 65);
    }

    #[test]
    fn vapid_authorization_is_es256_jwt() {
        let (private, _) = Vapid::generate();
        let v = Vapid::from_b64(&private, "mailto:test@example.com").expect("vapid");
        let header = v
            .authorization("https://push.example.com/x")
            .expect("auth header");
        assert!(header.starts_with("vapid t="), "{header}");
        let jwt = header
            .trim_start_matches("vapid t=")
            .split(", k=")
            .next()
            .expect("jwt");
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let claims = String::from_utf8(unb64(parts[1]).expect("claims")).expect("utf8");
        assert!(
            claims.contains("\"aud\":\"https://push.example.com\""),
            "{claims}"
        );
        assert_eq!(unb64(parts[2]).expect("sig").len(), 64);
    }

    #[test]
    fn vapid_jwt_signature_verifies() {
        use p256::ecdsa::signature::Verifier as _;
        use p256::ecdsa::{Signature, VerifyingKey};

        let (private, _) = Vapid::generate();
        let v = Vapid::from_b64(&private, "mailto:test@example.com").expect("vapid");
        let header = v
            .authorization("https://push.example.com/x")
            .expect("auth header");
        let jwt = header
            .trim_start_matches("vapid t=")
            .split(", k=")
            .next()
            .expect("jwt")
            .to_string();
        let parts: Vec<&str> = jwt.split('.').collect();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = Signature::from_slice(&unb64(parts[2]).expect("sig")).expect("sig");
        let key_bytes = unb64(v.public_key()).expect("pub");
        let vk = VerifyingKey::from_sec1_bytes(&key_bytes).expect("vk");
        vk.verify(signing_input.as_bytes(), &sig)
            .expect("valid signature");
    }

    #[test]
    fn payload_roundtrips_through_aes128gcm() {
        let (ua_raw, ua_public) = ua_pair();
        let auth = [9u8; 16];
        let sub = Subscription {
            endpoint: "https://push.example.com/abc".into(),
            p256dh: ua_public,
            auth: b64(&auth),
            ua: String::new(),
            created_at: 0,
        };
        let plain = br#"{"title":"hello","body":"world"}"#;
        let body = encrypt(&sub, plain).expect("encrypt");
        assert_eq!(body.len(), 16 + 4 + 1 + 65 + plain.len() + 1 + 16);
        let back = decrypt_with_auth(&ua_raw, &auth, &body).expect("decrypt");
        assert_eq!(back, plain.to_vec());
    }

    #[test]
    fn broadcast_reports_delivery_and_prunes_gone() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // Two endpoints: one answers 201, the other is gone (410).
        let ok_listener = TcpListener::bind("127.0.0.1:0").expect("bind ok");
        let ok_port = ok_listener.local_addr().expect("addr").port();
        let gone_listener = TcpListener::bind("127.0.0.1:0").expect("bind gone");
        let gone_port = gone_listener.local_addr().expect("addr").port();

        fn serve(listener: TcpListener, status: &'static str) {
            let (mut sock, _) = listener.accept().expect("accept");
            sock.set_read_timeout(Some(std::time::Duration::from_millis(200)))
                .expect("timeout");
            // Drain the whole request (headers + body) before answering, then
            // keep the socket alive briefly so the client can read the reply.
            let mut seen = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        seen.extend_from_slice(&buf[..n]);
                        if seen.windows(4).any(|w| w == b"\r\n\r\n") && n < buf.len() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let reply =
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = sock.write_all(reply.as_bytes());
            let _ = sock.flush();
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        let ok_handle = std::thread::spawn(move || serve(ok_listener, "201 Created"));
        let gone_handle = std::thread::spawn(move || serve(gone_listener, "410 Gone"));

        let (ua_raw, ua_public) = ua_pair();
        let auth = b64(&[3u8; 16]);
        let dir = std::env::temp_dir().join(format!("wg-push-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmpdir");
        let (private, _) = Vapid::generate();
        let vapid = Vapid::from_b64(&private, "mailto:test@example.com").expect("vapid");
        let pusher = Pusher::open(
            dir.join("subs.jsonl").to_str().expect("path"),
            Some(vapid),
            60,
        );
        pusher.upsert(Subscription {
            endpoint: format!("http://127.0.0.1:{ok_port}/ok"),
            p256dh: ua_public.clone(),
            auth: auth.clone(),
            ua: "test".into(),
            created_at: 0,
        });
        pusher.upsert(Subscription {
            endpoint: format!("http://127.0.0.1:{gone_port}/gone"),
            p256dh: ua_public,
            auth,
            ua: "test".into(),
            created_at: 0,
        });
        assert_eq!(pusher.count(), 2);

        let (sent, dropped, errors) = pusher.broadcast(&serde_json::json!({"title": "t"}));
        ok_handle.join().expect("ok thread");
        gone_handle.join().expect("gone thread");
        assert_eq!(sent, 1, "errors: {errors:?}");
        assert_eq!(dropped, 1);
        assert_eq!(pusher.count(), 1, "the 410 endpoint must be pruned");
        let _ = ua_raw;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampering_breaks_the_payload() {
        let (ua_raw, ua_public) = ua_pair();
        let auth = [9u8; 16];
        let sub = Subscription {
            endpoint: "https://push.example.com/abc".into(),
            p256dh: ua_public,
            auth: b64(&auth),
            ua: String::new(),
            created_at: 0,
        };
        let mut body = encrypt(&sub, b"secret").expect("encrypt");
        let last = body.len() - 1;
        body[last] ^= 0x01;
        assert!(decrypt_with_auth(&ua_raw, &auth, &body).is_err());
    }
}
