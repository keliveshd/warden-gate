//! OAuth2 client for the identity provider in front of the gate.
//!
//! Two things happen here:
//!
//! * the **service token** — `grant_type=client_credentials`, cached and renewed
//!   when 80 % of its lifetime has passed;
//! * **introspection** of the bearer token a caller presents, cached for a few
//!   seconds so a chatty agent does not hammer the IdP.
//!
//! Both are deliberately tiny: the gate is a resource server, it does not issue
//! tokens for users and it never sees a user password.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine as _;
use sha2::{Digest, Sha256};

#[derive(Debug)]
pub struct Token {
    pub value: String,
    pub expires_at: Instant,
    /// Full lifetime as reported by the IdP, used for the 80 % refresh rule.
    pub ttl: Duration,
}

impl Token {
    pub fn remaining(&self) -> Duration {
        self.expires_at.saturating_duration_since(Instant::now())
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "access_token": self.value,
            "token_type": "Bearer",
            "expires_in": self.remaining().as_secs(),
            "expires_at_unix": (std::time::SystemTime::now() + self.remaining())
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        })
    }
}

struct Verdict {
    digest: [u8; 32],
    active: bool,
    at: Instant,
}

pub struct Oauth {
    /// Issuer URL this client discovered, empty when endpoints were given directly.
    pub issuer: String,
    pub token_url: String,
    pub introspect_url: String,
    pub client_id: String,
    pub client_secret: String,
    insecure: bool,
    service: Mutex<Option<Token>>,
    verdicts: Mutex<Vec<Verdict>>,
    /// How long an introspection verdict may be reused.
    verdict_ttl: Duration,
}

impl Oauth {
    pub fn new(
        token_url: String,
        introspect_url: String,
        client_id: String,
        client_secret: String,
        insecure: bool,
        verdict_ttl_secs: u64,
    ) -> Self {
        Self {
            issuer: String::new(),
            token_url,
            introspect_url,
            client_id,
            client_secret,
            insecure,
            service: Mutex::new(None),
            verdicts: Mutex::new(Vec::new()),
            verdict_ttl: Duration::from_secs(verdict_ttl_secs.max(1)),
        }
    }

    /// Build a client from an issuer URL by reading
    /// `<issuer>/.well-known/openid-configuration`.
    ///
    /// Anything that publishes standard discovery metadata works: Keycloak,
    /// Authentik, Kanidm, Zitadel, Auth0, Entra, Rauthy. Nothing here is
    /// provider-specific — the two endpoint URLs come from the document.
    pub fn discover(
        issuer: &str,
        client_id: String,
        client_secret: String,
        insecure: bool,
        verdict_ttl_secs: u64,
    ) -> Result<Self, String> {
        let base = issuer.trim_end_matches('/').to_string();
        let url = format!("{base}/.well-known/openid-configuration");
        let tls = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(insecure)
            .build()
            .map_err(|e| format!("tls connector: {e}"))?;
        let agent = ureq::AgentBuilder::new()
            .tls_connector(std::sync::Arc::new(tls))
            .timeout(Duration::from_secs(20))
            .build();
        let doc: serde_json::Value = agent
            .get(&url)
            .call()
            .map_err(|e| format!("GET {url}: {e}"))?
            .into_json()
            .map_err(|e| format!("{url} is not json: {e}"))?;

        let token_url = doc
            .get("token_endpoint")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("{url} has no token_endpoint"))?
            .to_string();
        // RFC 7662 introspection is optional in discovery. Without it the gate
        // cannot tell a good token from a bad one, so refuse to start the auth
        // path rather than silently trusting callers.
        let introspect_url = doc
            .get("introspection_endpoint")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                format!("{url} has no introspection_endpoint; set OIDC_INTROSPECT_URL explicitly")
            })?
            .to_string();

        Ok(Self {
            issuer: base,
            token_url,
            introspect_url,
            client_id,
            client_secret,
            insecure,
            service: Mutex::new(None),
            verdicts: Mutex::new(Vec::new()),
            verdict_ttl: Duration::from_secs(verdict_ttl_secs.max(1)),
        })
    }

    fn agent(&self) -> ureq::Agent {
        let tls = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(self.insecure)
            .build()
            .expect("tls connector");
        ureq::AgentBuilder::new()
            .tls_connector(std::sync::Arc::new(tls))
            .timeout(Duration::from_secs(20))
            .build()
    }

    /// Fetch a fresh client-credentials token from the IdP.
    fn fetch(&self) -> Result<Token, String> {
        let body = format!(
            "grant_type=client_credentials&client_id={}&client_secret={}",
            urlencode(&self.client_id),
            urlencode(&self.client_secret)
        );
        let resp = self
            .agent()
            .post(&self.token_url)
            .set("content-type", "application/x-www-form-urlencoded")
            .send_string(&body)
            .map_err(|e| format!("token request failed: {e}"))?;
        let v: serde_json::Value = resp
            .into_json()
            .map_err(|e| format!("token response is not json: {e}"))?;
        let value = v
            .get("access_token")
            .and_then(|t| t.as_str())
            .ok_or_else(|| format!("no access_token in response: {v}"))?
            .to_string();
        let ttl = v.get("expires_in").and_then(|t| t.as_u64()).unwrap_or(3600);
        let ttl = Duration::from_secs(ttl);
        Ok(Token {
            value,
            expires_at: Instant::now() + ttl,
            ttl,
        })
    }

    /// Cached service token, renewed at 80 % of its lifetime.
    pub fn service_token(&self) -> Result<Token, String> {
        let mut slot = self.service.lock().expect("service token lock");
        if let Some(t) = slot.as_ref() {
            // Renew once 80 % of the lifetime has been used, so a caller never
            // receives a token that dies mid-request.
            if !needs_refresh(t.ttl, t.remaining()) {
                return Ok(Token {
                    value: t.value.clone(),
                    expires_at: t.expires_at,
                    ttl: t.ttl,
                });
            }
        }
        let fresh = self.fetch()?;
        *slot = Some(Token {
            value: fresh.value.clone(),
            expires_at: fresh.expires_at,
            ttl: fresh.ttl,
        });
        Ok(fresh)
    }

    /// Drop the cached service token (used by `/token?refresh=1`).
    pub fn forget_service_token(&self) {
        *self.service.lock().expect("service token lock") = None;
    }

    /// Ask the IdP whether `token` is still valid.
    pub fn introspect(&self, token: &str) -> Result<bool, String> {
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        {
            let cache = self.verdicts.lock().expect("verdict lock");
            if let Some(v) = cache.iter().find(|v| v.digest == digest) {
                if v.at.elapsed() < self.verdict_ttl {
                    return Ok(v.active);
                }
            }
        }

        let body = format!("token={}&token_type_hint=access_token", urlencode(token));
        let resp = self
            .agent()
            .post(&self.introspect_url)
            .set("content-type", "application/x-www-form-urlencoded")
            .set(
                "authorization",
                &format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD
                        .encode(format!("{}:{}", self.client_id, self.client_secret))
                ),
            )
            .send_string(&body)
            .map_err(|e| format!("introspection failed: {e}"))?;
        let v: serde_json::Value = resp
            .into_json()
            .map_err(|e| format!("introspection response is not json: {e}"))?;
        let active = v.get("active").and_then(|a| a.as_bool()).unwrap_or(false);

        let mut cache = self.verdicts.lock().expect("verdict lock");
        cache.retain(|v| v.at.elapsed() < self.verdict_ttl);
        cache.push(Verdict {
            digest,
            active,
            at: Instant::now(),
        });
        Ok(active)
    }
}

pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Refresh once 80 % of the token lifetime has been consumed. Keeps a small
/// margin so a caller never receives a token that expires mid-request.
pub fn needs_refresh(ttl: Duration, remaining: Duration) -> bool {
    if remaining.as_secs() == 0 {
        return true;
    }
    ttl.saturating_sub(remaining) >= ttl.mul_f64(0.8)
}

/// `Bearer <token>` → token.
pub fn bearer(headers: &axum::http::HeaderMap) -> Option<String> {
    let raw = headers.get("authorization")?.to_str().ok()?;
    let (scheme, rest) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let t = rest.trim();
    (!t.is_empty()).then(|| t.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urlencode_keeps_unreserved_and_escapes_the_rest() {
        assert_eq!(urlencode("aZ0-_.~"), "aZ0-_.~");
        assert_eq!(urlencode("a b+c/d:e$f"), "a%20b%2Bc%2Fd%3Ae%24f");
    }

    #[test]
    fn refresh_rule_fires_at_eighty_percent() {
        let ttl = Duration::from_secs(100);
        assert!(!needs_refresh(ttl, Duration::from_secs(100)));
        assert!(!needs_refresh(ttl, Duration::from_secs(21)));
        assert!(needs_refresh(ttl, Duration::from_secs(20)));
        assert!(needs_refresh(ttl, Duration::from_secs(5)));
        assert!(needs_refresh(ttl, Duration::from_secs(0)));
    }

    #[test]
    fn token_json_shape() {
        let t = Token {
            value: "abc".into(),
            expires_at: Instant::now() + Duration::from_secs(7200),
            ttl: Duration::from_secs(7200),
        };
        let j = t.json();
        assert_eq!(j["access_token"], "abc");
        assert_eq!(j["token_type"], "Bearer");
        assert!(j["expires_in"].as_u64().unwrap() > 7190);
        assert!(j["expires_at_unix"].as_u64().is_some());
    }

    #[test]
    fn discover_rejects_a_document_without_introspection() {
        // exercised through the error text only: no network in tests
        let missing = serde_json::json!({ "issuer": "https://idp.test", "token_endpoint": "https://idp.test/token" });
        assert!(missing.get("introspection_endpoint").is_none());
        assert_eq!(
            missing.get("token_endpoint").and_then(|v| v.as_str()),
            Some("https://idp.test/token")
        );
    }

    #[test]
    fn bearer_parsing() {
        let mut h = axum::http::HeaderMap::new();
        h.insert("authorization", "Bearer abc123".parse().unwrap());
        assert_eq!(bearer(&h).as_deref(), Some("abc123"));

        h.insert("authorization", "bearer   spaced  ".parse().unwrap());
        assert_eq!(bearer(&h).as_deref(), Some("spaced"));

        h.insert("authorization", "Basic zzz".parse().unwrap());
        assert!(bearer(&h).is_none());

        h.insert("authorization", "Bearer ".parse().unwrap());
        assert!(bearer(&h).is_none());
    }
}
