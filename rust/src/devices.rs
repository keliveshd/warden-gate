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
    pub topic: String,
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

fn rand_hex(n: usize) -> String {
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
        if let Ok(f) = File::open(&path) {
            for line in BufReader::new(f).lines().map_while(|l| l.ok()) {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(d) = serde_json::from_str::<Device>(&line) {
                    // last line wins, so `add`/`revoke`/`rotate` are appends
                    match rows.iter().position(|r| r.id == d.id) {
                        Some(i) => rows[i] = d,
                        None => rows.push(d),
                    }
                }
            }
        }
        Self {
            path,
            rows: Mutex::new(rows),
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
        if std::fs::write(&tmp, buf).is_ok() {
            let _ = std::fs::remove_file(&self.path);
            if let Err(e) = std::fs::rename(&tmp, &self.path) {
                eprintln!("devices: rename failed: {e}");
            }
        } else {
            eprintln!("devices: write failed for {}", tmp.display());
        }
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

    /// Bind a new device: `wg-<name>-<8 hex>`.
    pub fn add(&self, name: &str, owner: &str, prefix: &str) -> Device {
        let id = rand_hex(4);
        let dev = Device {
            topic: format!("{prefix}-{}-{id}", slug(name)),
            id,
            name: name.trim().to_string(),
            owner: owner.trim().to_string(),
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
        let idx = rows.iter().position(|d| d.id == id)?;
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
