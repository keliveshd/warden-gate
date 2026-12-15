//! Bitwarden / Vaultwarden crypto: KDF, EncString, RSA unwrapping.
//!
//! Only what the gate needs: derive the master key from the password, decrypt the
//! user symmetric key and the RSA private key from the login response, unwrap
//! organisation keys with that RSA key, and decrypt/encrypt cipher fields.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::Sha256;

type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type HmacSha256 = Hmac<Sha256>;

pub const KDF_PBKDF2: u32 = 0;
pub const KDF_ARGON2ID: u32 = 1;

#[derive(Debug)]
pub struct GateError(pub String);

impl std::fmt::Display for GateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for GateError {}

impl From<std::io::Error> for GateError {
    fn from(e: std::io::Error) -> Self {
        GateError(format!("io: {e}"))
    }
}

pub type Result<T> = std::result::Result<T, GateError>;

pub fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(GateError(msg.into()))
}

/// 64-byte symmetric key: 32 bytes AES + 32 bytes HMAC.
#[derive(Clone)]
pub struct SymKey {
    pub enc: Vec<u8>,
    pub mac: Vec<u8>,
}

impl std::fmt::Debug for SymKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymKey(redacted)")
    }
}

impl SymKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 64 {
            return err(format!(
                "symmetric key is {} bytes, expected 64",
                bytes.len()
            ));
        }
        Ok(Self {
            enc: bytes[..32].to_vec(),
            mac: bytes[32..64].to_vec(),
        })
    }
}

/// Derive the master key for the given KDF parameters.
pub fn derive_master_key(
    password: &str,
    email: &str,
    kdf: u32,
    iterations: u32,
    memory: Option<u32>,
    parallelism: Option<u32>,
) -> Result<Vec<u8>> {
    let salt = email.trim().to_ascii_lowercase();
    let mut out = vec![0u8; 32];
    match kdf {
        KDF_PBKDF2 => {
            let iters = if iterations == 0 {
                600_000
            } else {
                iterations.max(1)
            };
            pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt.as_bytes(), iters, &mut out);
            Ok(out)
        }
        KDF_ARGON2ID => {
            use argon2::{Algorithm, Argon2, Params, Version};
            let mem = memory.unwrap_or(64).max(8);
            let par = parallelism.unwrap_or(4).max(1);
            let iters = iterations.max(1);
            let params = Params::new(mem * 1024, iters, par, Some(32))
                .map_err(|e| GateError(format!("argon2 params: {e}")))?;
            let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            a2.hash_password_into(password.as_bytes(), salt.as_bytes(), &mut out)
                .map_err(|e| GateError(format!("argon2: {e}")))?;
            Ok(out)
        }
        other => err(format!("unsupported kdf type {other}")),
    }
}

/// HKDF-expand the master key into the 64-byte stretched key.
pub fn stretch_master_key(master: &[u8]) -> Result<SymKey> {
    let hk = hkdf::Hkdf::<Sha256>::from_prk(master)
        .map_err(|_| GateError("master key too short for hkdf".into()))?;
    let mut enc = [0u8; 32];
    let mut mac = [0u8; 32];
    hk.expand(b"enc", &mut enc)
        .map_err(|e| GateError(format!("hkdf enc: {e}")))?;
    hk.expand(b"mac", &mut mac)
        .map_err(|e| GateError(format!("hkdf mac: {e}")))?;
    Ok(SymKey {
        enc: enc.to_vec(),
        mac: mac.to_vec(),
    })
}

/// `masterPasswordHash` sent to the identity endpoint.
///
/// Bitwarden derives it as PBKDF2-SHA256(key = HKDF-Expand(masterKey, "auth", 32),
/// password, 1 iteration). Hashing the *unstretched* master key instead produces a
/// value the server always rejects as "username or password is incorrect", which is
/// why the API-key path papered over a broken password login.
pub fn master_password_hash(auth_key: &[u8], password: &str) -> String {
    let mut out = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(auth_key, password.as_bytes(), 1, &mut out);
    B64.encode(out)
}

/// HKDF-Expand(masterKey, "auth", 32) — the key the server-side hash is built from.
pub fn stretch_auth_key(master: &[u8]) -> Result<[u8; 32]> {
    let hk = hkdf::Hkdf::<Sha256>::from_prk(master)
        .map_err(|_| GateError("master key too short for hkdf".into()))?;
    let mut auth = [0u8; 32];
    hk.expand(b"auth", &mut auth)
        .map_err(|e| GateError(format!("hkdf auth: {e}")))?;
    Ok(auth)
}

/// A parsed Bitwarden encrypted string.
#[derive(Debug, Clone)]
pub enum EncString {
    /// type 0: AES-128-CBC + HMAC-SHA256
    Aes128CbcHmac {
        iv: Vec<u8>,
        ct: Vec<u8>,
        mac: Vec<u8>,
    },
    /// type 2: AES-256-CBC + HMAC-SHA256
    Aes256CbcHmac {
        iv: Vec<u8>,
        ct: Vec<u8>,
        mac: Vec<u8>,
    },
    /// type 4: RSA-2048 OAEP-SHA1
    RsaOaepSha1(Vec<u8>),
    /// type 6: RSA-2048 OAEP-SHA256
    RsaOaepSha256(Vec<u8>),
}

impl EncString {
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        let (head, rest) = raw
            .split_once('.')
            .ok_or_else(|| GateError("encstring: missing type prefix".into()))?;
        let kind: u32 = head
            .parse()
            .map_err(|_| GateError(format!("encstring: bad type {head:?}")))?;
        let parts: Vec<&str> = rest.split('|').collect();
        let dec = |s: &str| -> Result<Vec<u8>> {
            B64.decode(s)
                .map_err(|e| GateError(format!("encstring: base64: {e}")))
        };
        match kind {
            0 | 2 => {
                if parts.len() == 3 {
                    let (iv, ct, mac) = (dec(parts[0])?, dec(parts[1])?, dec(parts[2])?);
                    return Ok(if kind == 0 {
                        EncString::Aes128CbcHmac { iv, ct, mac }
                    } else {
                        EncString::Aes256CbcHmac { iv, ct, mac }
                    });
                }
                // legacy single-blob form
                let blob = dec(rest)?;
                if kind == 0 {
                    if blob.len() < 48 {
                        return err("encstring: type 0 blob too short");
                    }
                    let (iv, ct, mac) = (
                        &blob[..16],
                        &blob[16..blob.len() - 32],
                        &blob[blob.len() - 32..],
                    );
                    Ok(EncString::Aes128CbcHmac {
                        iv: iv.to_vec(),
                        ct: ct.to_vec(),
                        mac: mac.to_vec(),
                    })
                } else {
                    if blob.len() < 48 {
                        return err("encstring: type 2 blob too short");
                    }
                    let (iv, ct, mac) = (
                        &blob[..16],
                        &blob[16..blob.len() - 32],
                        &blob[blob.len() - 32..],
                    );
                    Ok(EncString::Aes256CbcHmac {
                        iv: iv.to_vec(),
                        ct: ct.to_vec(),
                        mac: mac.to_vec(),
                    })
                }
            }
            4 => Ok(EncString::RsaOaepSha1(dec(rest)?)),
            6 => Ok(EncString::RsaOaepSha256(dec(rest)?)),
            other => err(format!("encstring: unsupported type {other}")),
        }
    }

    /// Decrypt with a symmetric key.
    pub fn decrypt_sym(&self, key: &SymKey) -> Result<Vec<u8>> {
        match self {
            EncString::Aes256CbcHmac { iv, ct, mac } => {
                decrypt_cbc::<aes::Aes256>(key, iv, ct, mac)
            }
            EncString::Aes128CbcHmac { iv, ct, mac } => {
                if ct.is_empty() {
                    return Ok(Vec::new());
                }
                let mut macv = HmacSha256::new_from_slice(&key.mac)
                    .map_err(|e| GateError(format!("hmac: {e}")))?;
                macv.update(iv);
                macv.update(ct);
                let want = macv.finalize().into_bytes();
                if want.as_slice() != mac {
                    return err("decrypt: mac mismatch (wrong key?)");
                }
                let dec = Aes128CbcDec::new_from_slices(&key.enc[..16], iv)
                    .map_err(|e| GateError(format!("aes128: {e}")))?;
                let pt = dec
                    .decrypt_padded_vec_mut::<Pkcs7>(ct)
                    .map_err(|e| GateError(format!("aes128 decrypt: {e}")))?;
                Ok(pt)
            }
            EncString::RsaOaepSha1(_) | EncString::RsaOaepSha256(_) => {
                err("decrypt: rsa payload needs a private key")
            }
        }
    }

    pub fn decrypt_rsa(&self, key: &RsaPrivateKey) -> Result<Vec<u8>> {
        match self {
            EncString::RsaOaepSha1(ct) => key
                .decrypt(Oaep::new::<Sha1>(), ct)
                .map_err(|e| GateError(format!("rsa oaep-sha1: {e}"))),
            EncString::RsaOaepSha256(ct) => key
                .decrypt(Oaep::new::<sha2::Sha256>(), ct)
                .map_err(|e| GateError(format!("rsa oaep-sha256: {e}"))),
            _ => err("decrypt_rsa: not an rsa payload"),
        }
    }
}

fn decrypt_cbc<C>(key: &SymKey, iv: &[u8], ct: &[u8], mac: &[u8]) -> Result<Vec<u8>>
where
    C: cbc::cipher::BlockCipher
        + cbc::cipher::KeyInit
        + cbc::cipher::BlockEncryptMut
        + cbc::cipher::BlockDecryptMut,
{
    let _ = std::marker::PhantomData::<C>;
    if ct.is_empty() {
        return Ok(Vec::new());
    }
    let mut macv =
        HmacSha256::new_from_slice(&key.mac).map_err(|e| GateError(format!("hmac: {e}")))?;
    macv.update(iv);
    macv.update(ct);
    let want = macv.finalize().into_bytes();
    if want.as_slice() != mac {
        return err("decrypt: mac mismatch (wrong key?)");
    }
    let dec = Aes256CbcDec::new_from_slices(&key.enc[..32], iv)
        .map_err(|e| GateError(format!("aes256: {e}")))?;
    let pt = dec
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|e| GateError(format!("aes256 decrypt: {e}")))?;
    Ok(pt)
}

/// Encrypt a UTF-8 string into a type-2 EncString.
pub fn encrypt_str(plain: &str, key: &SymKey) -> Result<String> {
    if plain.is_empty() {
        return Ok(String::from("2."));
    }
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut iv);
    let enc = Aes256CbcEnc::new_from_slices(&key.enc[..32], &iv)
        .map_err(|e| GateError(format!("aes256 enc: {e}")))?;
    let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(plain.as_bytes());
    let mut macv =
        HmacSha256::new_from_slice(&key.mac).map_err(|e| GateError(format!("hmac: {e}")))?;
    macv.update(&iv);
    macv.update(&ct);
    let mac = macv.finalize().into_bytes();
    Ok(format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(&ct),
        B64.encode(mac)
    ))
}

/// Decrypt an optional field, returning "" for absent/empty values.
pub fn decrypt_field(raw: &Option<String>, key: &SymKey) -> Result<String> {
    match raw {
        None => Ok(String::new()),
        Some(s) if s.is_empty() => Ok(String::new()),
        Some(s) if !s.contains('.') => Ok(s.clone()),
        Some(s) => {
            let enc = EncString::parse(s)?;
            let bytes = enc.decrypt_sym(key)?;
            String::from_utf8(bytes).map_err(|e| GateError(format!("utf8: {e}")))
        }
    }
}

pub fn load_private_key(enc: &EncString, key: &SymKey) -> Result<RsaPrivateKey> {
    let der = enc.decrypt_sym(key)?;
    RsaPrivateKey::from_pkcs8_der(&der)
        .or_else(|_| rsa::pkcs1::DecodeRsaPrivateKey::from_pkcs1_der(&der))
        .map_err(|e| GateError(format!("rsa private key: {e}")))
}

pub fn unwrap_org_key(enc: &EncString, priv_key: &RsaPrivateKey) -> Result<SymKey> {
    let bytes = enc.decrypt_rsa(priv_key)?;
    SymKey::from_bytes(&bytes)
}

#[allow(dead_code)]
pub fn public_key_b64(priv_key: &RsaPrivateKey) -> Result<String> {
    use rsa::pkcs8::EncodePublicKey;
    let pem = RsaPublicKey::from(priv_key)
        .to_public_key_der()
        .map_err(|e| GateError(format!("public key: {e}")))?;
    Ok(B64.encode(pem.as_bytes()))
}

#[cfg(test)]
mod hash_tests {
    use super::{derive_master_key, master_password_hash, stretch_auth_key};
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    /// Pinned against an independent implementation of the Bitwarden client
    /// formula: PBKDF2(600k) -> HKDF("auth") -> PBKDF2(1, key=auth, salt=password).
    #[test]
    fn master_password_hash_matches_the_reference_formula() {
        let master = derive_master_key("corr3ct horse", "unit@example.com", 0, 600_000, None, None)
            .expect("master");
        assert_eq!(
            B64.encode(&master),
            "gXFO51jaJbj4/8oUgxwRoQHwOrn47xJtS7FErb+pMKw="
        );
        let auth = stretch_auth_key(&master).expect("auth");
        assert_eq!(
            master_password_hash(&auth, "corr3ct horse"),
            "YJD+JlvcnhflRUCNLWZqaKgTVyfhZydjFZphzNF9fwQ="
        );
    }

    #[test]
    fn auth_key_is_not_the_raw_master_key() {
        let master = derive_master_key("corr3ct horse", "unit@example.com", 0, 600_000, None, None)
            .expect("master");
        let auth = stretch_auth_key(&master).expect("auth");
        assert_ne!(auth.to_vec(), master);
        // the pre-fix bug: hashing with the raw master key gave a different value
        assert_ne!(
            master_password_hash(&auth, "corr3ct horse"),
            master_password_hash(&master, "corr3ct horse")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_str() {
        let key = SymKey {
            enc: vec![7u8; 32],
            mac: vec![9u8; 32],
        };
        let enc = encrypt_str("hunter2", &key).unwrap();
        assert!(enc.starts_with("2."));
        let back = decrypt_field(&Some(enc), &key).unwrap();
        assert_eq!(back, "hunter2");
    }

    #[test]
    fn master_key_is_deterministic() {
        let a = derive_master_key("pw", "User@Example.com", KDF_PBKDF2, 1000, None, None).unwrap();
        let b = derive_master_key("pw", "user@example.com", KDF_PBKDF2, 1000, None, None).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.len(), 32);
    }
}
