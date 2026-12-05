//! Outbound [ntfy](https://ntfy.sh) channel for approval requests.
//!
//! ntfy is the channel that survives being off the VPN: the phone talks to a
//! public ntfy server (ntfy.sh or your own), so no inbound reachability is
//! needed. The gate only *publishes*; approval still happens through a signed,
//! single-use `/approve` link that the notification opens.
//!
//! Configured through three environment variables:
//!
//! * `NTFY_URL` — server base, default `https://ntfy.sh`;
//! * `NTFY_TOPIC` — topic name (acts as the bearer of the channel); empty
//!   disables the channel;
//! * `NTFY_TOKEN` — optional access token for `NTFY_TOKEN_AUTH` protected
//!   topics.

use serde_json::{json, Value};
use std::sync::Arc;

const CLIENT_VERSION: &str = "warden-gate";
const USER_AGENT: &str = "warden-gate ntfy";

pub struct Ntfy {
    pub url: String,
    pub topic: String,
    pub token: String,
    agent: Arc<ureq::Agent>,
}

impl std::fmt::Debug for Ntfy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ntfy")
            .field("url", &self.url)
            .field("topic", &self.topic)
            .field(
                "token",
                &if self.token.is_empty() {
                    "<none>"
                } else {
                    "<set>"
                },
            )
            .finish()
    }
}

impl Clone for Ntfy {
    fn clone(&self) -> Self {
        Self {
            url: self.url.clone(),
            topic: self.topic.clone(),
            token: self.token.clone(),
            agent: Arc::clone(&self.agent),
        }
    }
}

impl Ntfy {
    pub fn new(url: String, topic: String, token: String, insecure: bool) -> Self {
        let tls = native_tls::TlsConnector::builder()
            .danger_accept_invalid_certs(insecure)
            .build()
            .map_err(|e| eprintln!("ntfy TLS setup failed: {e}"))
            .ok();
        let mut builder = ureq::AgentBuilder::new()
            .timeout_connect(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(10))
            .user_agent(USER_AGENT);
        if let Some(tls) = tls {
            builder = builder.tls_connector(Arc::new(tls));
        }
        let agent = builder.build();
        Self {
            url: url.trim_end_matches('/').to_string(),
            topic,
            token,
            agent: Arc::new(agent),
        }
    }

    pub fn enabled(&self) -> bool {
        !self.topic.is_empty()
    }

    /// Publish to the channel's configured topic (single-device setups).
    #[allow(clippy::too_many_arguments)]
    pub fn send(
        &self,
        title: &str,
        body: &str,
        click: &str,
        once_label: &str,
        clone_label: &str,
        deny_label: &str,
        once: &str,
        clone: &str,
        deny: &str,
    ) -> bool {
        let topic = self.topic.clone();
        self.send_to(
            &topic,
            title,
            body,
            click,
            once_label,
            clone_label,
            deny_label,
            once,
            clone,
            deny,
        )
    }

    /// Publish one approval request to a specific topic.
    #[allow(clippy::too_many_arguments)]
    pub fn send_to(
        &self,
        topic: &str,
        title: &str,
        body: &str,
        click: &str,
        once_label: &str,
        clone_label: &str,
        deny_label: &str,
        once: &str,
        clone: &str,
        deny: &str,
    ) -> bool {
        if topic.is_empty() {
            return false;
        }
        let payload = json!({
            "topic": topic,
            "title": title,
            "message": body,
            "priority": 4,
            "tags": ["🔑"],
            "click": click,
            "actions": [
                {"action": "view", "label": once_label, "url": once},
                {"action": "view", "label": clone_label, "url": clone},
                {"action": "view", "label": deny_label, "url": deny},
            ],
        });
        self.post(topic, payload)
    }

    /// Follow-up message once a request is settled, so the shade stops showing
    /// buttons that would only answer `409`.
    pub fn resolve_to(&self, topic: &str, title: &str, body: &str) -> bool {
        if topic.is_empty() {
            return false;
        }
        let payload = json!({
            "topic": topic,
            "title": title,
            "message": body,
            "priority": 3,
            "tags": ["white_check_mark"],
        });
        self.post(topic, payload)
    }

    fn post(&self, topic: &str, mut payload: Value) -> bool {
        Value::as_object_mut(&mut payload)
            .expect("payload object")
            .retain(|_, v| !v.is_null());
        let url = format!("{}/", self.url);
        let mut req = self
            .agent
            .post(&url)
            .set("X-Client-Version", CLIENT_VERSION)
            .set("Content-Type", "application/json");
        if !self.token.is_empty() {
            req = req.set("Authorization", &format!("Bearer {}", self.token));
        }
        match req.send_json(payload) {
            Ok(_) => {
                eprintln!("ntfy: published to {topic}");
                true
            }
            Err(e) => {
                eprintln!("ntfy: publish to {topic} failed: {e}");
                false
            }
        }
    }
}
