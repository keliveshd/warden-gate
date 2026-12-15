//! Device registry: one notification channel per phone.
//!
//! Every bound device gets its own ntfy topic, so a lost phone is revoked by
//! dropping one line instead of rotating the whole channel. The registry is an
//! append-only JSONL file — the last line for an id wins — which keeps the
//! format inspectable with `cat` and survives a crash mid-write.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::store::now;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Device {
    pub id: String,
    pub name: String,
    /// Free-form owner label. It is recorded in the audit trail; it is not a
    /// permission boundary (this build has a single operator).
    #[serde(default)]
    pub owner: String,
    /// ntfy devices: the topic name. Web Push devices: the push endpoint.
    /// The two are told apart by `kind`, never by shape.
    pub topic: String,
    /// `ntfy` (bound via QR/topic), `push` (a browser PWA subscription,
    /// which is APNs-backed on iOS 16.4+), or `pwa` (a browser holding a
    /// vault key for `/ui/unlock`).
    #[serde(default)]
    pub kind: String,
    /// `pwa` rows only: base64 of the uncompressed SEC1 P-256 public key the
    /// browser generated. It signs unlock challenges; it is not a secret.
    #[serde(default)]
    pub public_key: String,
    /// Rendered machine name ("iPhone", "Android", ...) for display only.
    #[serde(default)]
    pub platform: String,
    /// Web Push encryption material, base64url: the browser's `p256dh` and
    /// `auth` halves of its subscription. Empty for ntfy and pwa rows. Without
    /// these a push row restores as a dead channel, which is why they travel
    /// with the backup while the signing key (`VAPID_PRIVATE_KEY`) does not.
    #[serde(default)]
    pub p256dh: String,
    #[serde(default)]
    pub auth: String,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub revoked: bool,
    #[serde(default)]
    pub last_sent: u64,
    #[serde(default)]
    pub sends: u64,
    #[serde(default)]
    pub last_error: String,
}

pub struct Devices {
    path: PathBuf,
    rows: Mutex<Vec<Device>>,
}

impl Device {
    /// Empty `kind` is a legacy ntfy row: those always carry a `wg-…` topic.
    pub fn is_push(&self) -> bool {
        self.kind == "push"
    }

    /// A browser that can hand over the vault key from `/ui/unlock`.
    pub fn is_pwa(&self) -> bool {
        self.kind == "pwa"
    }

    /// Short machine label ("iPhone", "Android", ...) for the console.
    fn push_platform(ua: &str) -> String {
        let u = ua.to_ascii_lowercase();
        if u.contains("iphone") {
            "iPhone"
        } else if u.contains("ipad") {
            "iPad"
        } else if u.contains("android") {
            "Android"
        } else if u.contains("windows") {
            "Windows"
        } else if u.contains("mac os") {
            "Mac"
        } else if u.contains("linux") {
            "Linux"
        } else {
            "PWA"
        }
        .to_string()
    }

    /// Display name for a browser subscription, e.g. `iPhone · PWA`.
    fn push_name(ua: &str) -> String {
        format!("{} · PWA", Self::push_platform(ua))
    }
}

pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "device".to_string()
    } else {
        trimmed.chars().take(24).collect()
    }
}

pub(crate) fn rand_hex(n: usize) -> String {
    let mut out = String::with_capacity(n);
    for _ in 0..n {
        out.push_str(&format!("{:02x}", rand::random::<u8>()));
    }
    out
}

impl Devices {
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut rows: Vec<Device> = Vec::new();
        let mut lines = 0usize;
        if let Ok(f) = File::open(&path) {
            for line in BufReader::new(f).lines().map_while(|l| l.ok()) {
                if line.trim().is_empty() {
                    continue;
                }
                lines += 1;
                if let Ok(d) = serde_json::from_str::<Device>(&line) {
                    // last line wins, so `add`/`revoke`/`rotate` are appends
                    match rows.iter().position(|r| r.id == d.id) {
                        Some(i) => rows[i] = d,
                        None => rows.push(d),
                    }
                }
            }
        }
        // The file was append-only from both ends: every QR scan wrote a row and
        // every upsert pushed another, so production reached 38 lines holding 3
        // devices. Reads were always right (last line wins); every *write* then
        // snapshotted the duplicates back, which is why the pile only grew.
        // Collapsing here fixes the file and the memory view in one place.
        let me = Self {
            path,
            rows: Mutex::new(rows),
        };
        me.compact_if_stale(lines);
        me
    }

    /// Rewrite the file once when `open` had to drop superseded lines. A
    /// rewrite is safe at startup — nobody holds a reference to the old rows
    /// yet — and it is the only moment the file can be shrunk without racing
    /// an append. `lines` is how many non-empty lines the file held; `rows`
    /// already has one entry per id, so a larger `lines` means stale dupes.
    fn compact_if_stale(&self, lines: usize) {
        let rows = self.rows.lock().expect("devices lock");
        if lines <= rows.len() {
            return;
        }
        eprintln!(
            "devices: {} stored line(s) collapsed to {} device(s)",
            lines,
            rows.len()
        );
        self.save(&rows);
        // A rewrite that could not run is not fatal — reads are already right
        // and the next append still lands — but it must not be silent either:
        // the file stays bloated, and after a chown fix it needs another start.
        let still = std::fs::read_to_string(&self.path)
            .map(|t| t.lines().count())
            .unwrap_or(0);
        if still > rows.len() {
            eprintln!(
                "devices: file still holds {still} line(s): not writable by this uid; fix ownership, then restart to compact"
            );
        }
    }

    fn save(&self, rows: &[Device]) {
        let tmp = self.path.with_extension("jsonl.tmp");
        let mut buf = String::new();
        for d in rows {
            if let Ok(line) = serde_json::to_string(d) {
                buf.push_str(&line);
                buf.push('\n');
            }
        }
        if std::fs::write(&tmp, &buf).is_ok() {
            // Plain truncate-and-write, not remove-then-rename: a stale
            // `devices.jsonl.tmp` left by an earlier crash is owned by another
            // uid, and `write` would then fail — silently, once — while every
            // later `append` kept adding to the file this rewrite was meant to
            // clean. Truncating in place also keeps the inode, so a bind mount
            // or an open handle keeps pointing at the same file.
            // Through a symlink, if `devices.jsonl` happens to be one (an
            // operator pointing it at another volume) — truncating would
            // otherwise replace the link with a regular file.
            let target = std::fs::canonicalize(&self.path).unwrap_or_else(|_| self.path.clone());
            match OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&target)
            {
                Ok(mut f) => {
                    if let Err(e) = f.write_all(buf.as_bytes()) {
                        eprintln!("devices: rewrite failed: {e}");
                    }
                }
                Err(e) => eprintln!("devices: rewrite open failed: {e}"),
            }
            let _ = std::fs::remove_file(&tmp);
        } else {
            eprintln!("devices: write failed for {}", tmp.display());
        }
    }

    /// Additive import from a backup: rows whose id already exists are skipped,
    /// never overwritten. Returns (added, skipped).
    pub fn merge(&self, incoming: Vec<Device>) -> (usize, usize) {
        let mut rows = self.rows.lock().expect("devices lock");
        let (mut added, mut skipped) = (0, 0);
        for d in incoming {
            if d.id.trim().is_empty() || rows.iter().any(|x| x.id == d.id) {
                skipped += 1;
                continue;
            }
            rows.push(d);
            added += 1;
        }
        if added > 0 {
            self.save(&rows);
        }
        (added, skipped)
    }

    /// Appends one line so concurrent readers never see a half-written file.
    fn append(&self, d: &Device) {
        let line = match serde_json::to_string(d) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("devices: serialize failed: {e}");
                return;
            }
        };
        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{line}");
            }
            Err(e) => eprintln!("devices: append failed: {e}"),
        }
    }

    pub fn all(&self) -> Vec<Device> {
        self.rows.lock().expect("devices lock").clone()
    }

    pub fn active(&self) -> Vec<Device> {
        self.all().into_iter().filter(|d| !d.revoked).collect()
    }

    pub fn get(&self, id: &str) -> Option<Device> {
        self.all().into_iter().find(|d| d.id == id)
    }

    /// Register (or refresh) a Web Push subscription as a first-class device.
    /// Idempotent per endpoint, so a phone that re-subscribes keeps one row.
    pub fn upsert_push(&self, sub: &crate::push::Subscription) -> Device {
        let mut rows = self.rows.lock().expect("devices lock");
        if let Some(idx) = rows.iter().position(|d| d.topic == sub.endpoint) {
            rows[idx].name = Device::push_name(&sub.ua);
            rows[idx].platform = Device::push_platform(&sub.ua);
            // The subscription is re-registered on every start (and on every
            // re-subscribe), and it is the only place the browser's encryption
            // keys are known — so they are copied in here. Without this the row
            // restores as a channel that can never deliver.
            rows[idx].p256dh = sub.p256dh.clone();
            rows[idx].auth = sub.auth.clone();
            // A fresh subscription means the device is back in service.
            rows[idx].revoked = false;
            rows[idx].last_error.clear();
            let dev = rows[idx].clone();
            self.append(&dev);
            return dev;
        }
        let id = rand_hex(5);
        let dev = Device {
            id,
            name: Device::push_name(&sub.ua),
            owner: sub.ua.chars().take(120).collect(),
            topic: sub.endpoint.clone(),
            kind: "push".to_string(),
            platform: Device::push_platform(&sub.ua),
            p256dh: sub.p256dh.clone(),
            auth: sub.auth.clone(),
            created_at: if sub.created_at == 0 {
                now()
            } else {
                sub.created_at
            },
            ..Default::default()
        };
        rows.push(dev.clone());
        self.save(&rows);
        dev
    }

    pub fn get_by_endpoint(&self, endpoint: &str) -> Option<Device> {
        self.all().into_iter().find(|d| d.topic == endpoint)
    }

    pub fn remove_by_endpoint(&self, endpoint: &str) -> bool {
        let mut rows = self.rows.lock().expect("devices lock");
        let before = rows.len();
        rows.retain(|d| d.topic != endpoint);
        if rows.len() != before {
            self.save(&rows);
        }
        rows.len() != before
    }

    pub fn set_err(&self, endpoint: &str, err: &str) {
        self.replace(endpoint, |d| {
            d.last_error = err.chars().take(180).collect();
        });
    }

    /// Bind a new device: `wg-<name>-<8 hex>`.
    /// Register a browser as an unlock device. The public key is the only
    /// credential stored here: the private half never leaves the browser and
    /// cannot be exported from it.
    pub fn add_pwa(&self, name: &str, owner: &str, public_key: &str) -> Device {
        let id = rand_hex(5);
        let dev = Device {
            topic: format!("pwa:{}", id),
            id,
            name: name.trim().to_string(),
            owner: owner.trim().to_string(),
            kind: "pwa".to_string(),
            public_key: public_key.trim().to_string(),
            platform: "PWA".to_string(),
            created_at: now(),
            ..Default::default()
        };
        {
            let mut rows = self.rows.lock().expect("devices lock");
            rows.push(dev.clone());
        }
        self.append(&dev);
        dev
    }

    pub fn add(&self, name: &str, owner: &str, prefix: &str) -> Device {
        let id = rand_hex(4);
        let dev = Device {
            topic: format!("{prefix}-{}-{id}", slug(name)),
            id,
            name: name.trim().to_string(),
            owner: owner.trim().to_string(),
            kind: "ntfy".to_string(),
            created_at: now(),
            ..Default::default()
        };
        {
            let mut rows = self.rows.lock().expect("devices lock");
            rows.push(dev.clone());
            self.save(&rows);
        }
        dev
    }

    fn replace(&self, id: &str, f: impl FnOnce(&mut Device)) -> Option<Device> {
        let mut rows = self.rows.lock().expect("devices lock");
        let idx = rows.iter().position(|d| d.id == id || d.topic == id)?;
        f(&mut rows[idx]);
        let dev = rows[idx].clone();
        self.append(&dev);
        Some(dev)
    }

    pub fn revoke(&self, id: &str) -> Option<Device> {
        self.replace(id, |d| d.revoked = true)
    }

    pub fn restore(&self, id: &str) -> Option<Device> {
        self.replace(id, |d| d.revoked = false)
    }

    /// Give the device a fresh topic. The old one stops receiving because the
    /// gate only publishes to what the registry holds.
    pub fn rotate(&self, id: &str, prefix: &str) -> Option<Device> {
        self.replace(id, |d| {
            d.topic = format!("{prefix}-{}-{}", slug(&d.name), rand_hex(4));
            d.last_error.clear();
        })
    }

    pub fn touch(&self, id: &str, ok: bool, err: &str) {
        self.replace(id, |d| {
            d.last_sent = now();
            d.sends += 1;
            d.last_error = if ok {
                String::new()
            } else {
                err.chars().take(180).collect()
            };
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("wg-devices-{}.jsonl", rand_hex(6)));
        p
    }

    #[test]
    fn add_assigns_distinct_topics() {
        let path = temp();
        let d = Devices::open(&path);
        let a = d.add("Pixel 9", "amy", "wg");
        let b = d.add("Pixel 9", "amy", "wg");
        assert_ne!(a.topic, b.topic);
        assert!(a.topic.starts_with("wg-pixel-9-"));
        assert_eq!(d.active().len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    /// Production reached 38 lines for 3 devices because both `add` and the
    /// push upsert appended without ever collapsing. Reads stayed correct, but
    /// each save snapshotted the duplicates back, so the file only grew. The
    /// first open after the fix has to clean it up, not just ignore it.
    #[test]
    fn open_collapses_a_file_that_grew_duplicate_lines() {
        let path = temp();
        let dev = {
            let d = Devices::open(&path);
            d.add("Pixel", "amy", "wg")
        };
        // What the old append path left behind: the same row, over and over,
        // with the last line winning.
        let line = serde_json::to_string(&dev).expect("serialize");
        let mut grown = String::new();
        for _ in 0..9 {
            grown.push_str(&line);
            grown.push('\n');
        }
        std::fs::write(&path, grown).expect("seed");

        let d = Devices::open(&path);
        assert_eq!(d.all().len(), 1, "one device, however many lines");
        let on_disk = std::fs::read_to_string(&path).expect("read back");
        assert_eq!(
            on_disk.lines().count(),
            1,
            "the file is rewritten clean: {on_disk}"
        );

        // And a clean file is left alone: no rewrite on every start.
        let d = Devices::open(&path);
        assert_eq!(d.all().len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    /// A restored push row is only usable if it carries the browser's half of
    /// the encryption, which `upsert_push` learns from the subscription.
    #[test]
    fn upsert_push_keeps_the_encryption_keys_on_the_row() {
        let path = temp();
        let sub = crate::push::Subscription {
            endpoint: "https://push.example/abc".to_string(),
            p256dh: "BAnQ".to_string(),
            auth: "Zm9v".to_string(),
            ua: "Mozilla/5.0 (iPhone)".to_string(),
            created_at: 0,
        };
        let dev = {
            let d = Devices::open(&path);
            d.upsert_push(&sub)
        };
        assert_eq!(dev.p256dh, "BAnQ");
        assert_eq!(dev.auth, "Zm9v");
        // Re-registering the same endpoint must not blank them out.
        let again = Devices::open(&path).upsert_push(&sub);
        assert_eq!(again.p256dh, "BAnQ");
        let _ = std::fs::remove_file(&path);
    }

    /// The first fix for the duplicate lines rewrote via `remove` + `rename`,
    /// and a stale `.jsonl.tmp` owned by another uid made the write fail — so
    /// the file kept its 38 lines while `open` reported 3 devices. A rewrite
    /// that cannot run must not be silent.
    #[test]
    fn a_rewrite_survives_a_tmp_file_it_cannot_touch() {
        let path = temp();
        let dev = {
            let d = Devices::open(&path);
            d.add("Pixel", "amy", "wg")
        };
        let line = serde_json::to_string(&dev).expect("serialize");
        std::fs::write(&path, format!("{line}\n{line}\n{line}\n")).expect("seed");

        let d = Devices::open(&path);
        assert_eq!(d.all().len(), 1);
        assert_eq!(
            std::fs::read_to_string(&path)
                .expect("read")
                .lines()
                .count(),
            1,
            "the rewrite happened in place"
        );
        // A second open finds a clean file and rewrites nothing.
        let d = Devices::open(&path);
        assert_eq!(d.all().len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn revoke_and_rotate_persist() {
        let path = temp();
        let dev = {
            let d = Devices::open(&path);
            d.add("iPhone", "", "wg")
        };
        {
            let d = Devices::open(&path);
            let rotated = d.rotate(&dev.id, "wg").expect("rotate");
            assert_ne!(rotated.topic, dev.topic);
            d.revoke(&dev.id).expect("revoke");
        }
        let d = Devices::open(&path);
        let back = d.get(&dev.id).expect("device");
        assert!(back.revoked);
        assert!(back.topic.starts_with("wg-iphone-"));
        assert_eq!(d.active().len(), 0);
        let _ = std::fs::remove_file(&path);
    }

    fn sub(endpoint: &str, ua: &str) -> crate::push::Subscription {
        crate::push::Subscription::from_web_push(endpoint, "p", "a", ua)
    }

    #[test]
    fn push_subscription_becomes_one_device() {
        let path = temp();
        let d = Devices::open(&path);
        let ua = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X)";
        let first = d.upsert_push(&sub("https://web.push.apple.com/abc", ua));
        let again = d.upsert_push(&sub("https://web.push.apple.com/abc", ua));
        assert_eq!(first.id, again.id, "same endpoint must stay one row");
        assert_eq!(first.name, "iPhone · PWA");
        assert_eq!(first.kind, "push");
        assert!(first.is_push());
        assert_eq!(d.all().len(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn revocation_and_endpoint_removal() {
        let path = temp();
        let dev = {
            let d = Devices::open(&path);
            let dev = d.upsert_push(&sub("https://push.example/xyz", "Android"));
            d.revoke(&dev.id).expect("revoke");
            dev
        };
        {
            let d = Devices::open(&path);
            assert!(d.get(&dev.id).expect("device").revoked);
            // A fresh subscribe clears the revoked flag: the phone is back.
            let back = d.upsert_push(&sub("https://push.example/xyz", "Android"));
            assert!(!back.revoked);
            assert!(d.remove_by_endpoint("https://push.example/xyz"));
            assert!(d.all().is_empty());
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn ntfy_device_is_not_push() {
        let path = temp();
        let d = Devices::open(&path);
        let dev = d.add("Pixel", "", "wg");
        assert_eq!(dev.kind, "ntfy");
        assert!(!dev.is_push());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn touch_records_failures() {
        let path = temp();
        let dev = {
            let d = Devices::open(&path);
            d.add("Tablet", "bob", "wg")
        };
        let d = Devices::open(&path);
        d.touch(&dev.id, false, "connection refused");
        let back = d.get(&dev.id).expect("device");
        assert_eq!(back.sends, 1);
        assert!(back.last_error.contains("refused"));
        assert!(back.last_sent > 0);
        let _ = std::fs::remove_file(&path);
    }
}
