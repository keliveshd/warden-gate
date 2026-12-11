//! Approval request store: in-memory state persisted as JSON lines on disk.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: String,
    pub term: String,
    #[serde(default)]
    pub reason: String,
    pub item_id: String,
    pub item_name: String,
    pub status: String,
    pub created_at: u64,
    pub expires_at: u64,
    #[serde(default)]
    pub decided_at: u64,
    #[serde(default)]
    pub used_at: u64,
    #[serde(default)]
    pub agent: String,
    /// Which collection the request was filed against. Empty on rows written
    /// before 0.5, which means "the only one that existed then".
    #[serde(default)]
    pub collection_id: String,
    #[serde(default)]
    pub collection_label: String,
    /// Which channel settled the request: `web`, `ntfy:<device>` or `push`.
    #[serde(default)]
    pub decided_by: String,
}

pub struct Store {
    path: PathBuf,
    pub rows: Mutex<Vec<Request>>,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Store {
    pub fn open(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let mut rows = Vec::new();
        if let Ok(f) = File::open(&path) {
            for line in BufReader::new(f).lines().map_while(|l| l.ok()) {
                if line.trim().is_empty() {
                    continue;
                }
                if let Ok(r) = serde_json::from_str::<Request>(&line) {
                    rows.push(r);
                }
            }
        }
        Self {
            path,
            rows: Mutex::new(rows),
        }
    }

    fn append(&self, r: &Request) {
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            if let Ok(line) = serde_json::to_string(r) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    pub fn add(&self, r: Request) -> Request {
        self.append(&r);
        self.rows.lock().expect("store lock").push(r.clone());
        r
    }

    /// Additive import from a backup: ids that already exist are skipped, so a
    /// settled decision is never rewritten. Returns (added, skipped).
    pub fn merge(&self, incoming: Vec<Request>) -> (usize, usize) {
        self.merge_detailed(incoming).0
    }

    /// Same as [`Store::merge`] plus the rows it could not store at all, so a
    /// restore can warn about real losses without crying wolf over replays.
    ///
    /// Why rows are counted as skipped at all: an id we already hold is kept as
    /// it is — a settled decision is never rewritten by a restore, and a
    /// replayed bundle is a no-op instead of a duplicate. `refused` used to
    /// collect those duplicate ids too, which made a clean 70-row restore print
    /// 68 "refused" lines that were really "already here". It now only carries
    /// rows that could not be stored at all (an empty id), so the UI can warn
    /// without crying wolf.
    pub fn merge_detailed(&self, incoming: Vec<Request>) -> ((usize, usize), Vec<String>) {
        let (mut added, mut skipped) = (0, 0);
        let mut refused = Vec::new();
        // `append` rewrites the whole file from `rows`, so the guard has to be
        // held across the loop or a concurrent add would be rolled back.
        let mut rows = self.rows.lock().expect("store lock");
        for r in incoming {
            if r.id.trim().is_empty() {
                // Nothing to key it on: it cannot be stored, and it cannot be
                // found again either, so the operator deserves to see it.
                refused.push(r.id);
                skipped += 1;
                continue;
            }
            if rows.iter().any(|x| x.id == r.id) {
                // Already ours — a replay, not a loss. Grumble, do not warn.
                skipped += 1;
                continue;
            }
            self.append(&r);
            rows.push(r);
            added += 1;
        }
        refused.sort();
        refused.dedup();
        ((added, skipped), refused)
    }

    pub fn get(&self, id: &str) -> Option<Request> {
        self.rows
            .lock()
            .expect("store lock")
            .iter()
            .rev()
            .find(|r| r.id == id)
            .cloned()
    }

    pub fn update(&self, id: &str, f: impl FnOnce(&mut Request)) -> Option<Request> {
        let mut rows = self.rows.lock().expect("store lock");
        let mut updated = None;
        for r in rows.iter_mut().rev() {
            if r.id == id {
                f(r);
                updated = Some(r.clone());
                break;
            }
        }
        drop(rows);
        if let Some(r) = &updated {
            self.append(r);
        }
        updated
    }

    pub fn pending(&self) -> Vec<Request> {
        let mut out: Vec<Request> = self
            .rows
            .lock()
            .expect("store lock")
            .iter()
            .filter(|r| r.status == "pending")
            .cloned()
            .collect();
        out.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        out
    }

    pub fn recent(&self, limit: usize) -> Vec<Request> {
        let mut out: Vec<Request> = self.rows.lock().expect("store lock").clone();
        out.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        out.truncate(limit);
        out
    }
}

pub fn new_id() -> String {
    use rand::Rng;
    const CH: &[u8] = b"0123456789abcdef";
    let mut rng = rand::thread_rng();
    (0..12).map(|_| CH[rng.gen_range(0..16)] as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "wg-store-{}-{}.jsonl",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0)
        ));
        std::fs::remove_file(&p).ok();
        p
    }

    fn req(id: &str, term: &str) -> Request {
        Request {
            id: id.to_string(),
            term: term.to_string(),
            reason: String::new(),
            item_id: "item-1".to_string(),
            item_name: term.to_string(),
            status: "pending".to_string(),
            decided_by: String::new(),
            created_at: 1,
            expires_at: 9_999_999_999,
            decided_at: 0,
            used_at: 0,
            agent: "test".to_string(),
            collection_id: "col-1".to_string(),
            collection_label: "team".to_string(),
        }
    }

    #[test]
    fn append_and_read_back() {
        let path = tmp();
        let store = Store::open(&path);
        store.add(req("a1", "term"));
        assert_eq!(store.get("a1").expect("row").term, "term");
        assert_eq!(store.pending().len(), 1);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn update_rewrites_state() {
        let path = tmp();
        let store = Store::open(&path);
        store.add(req("a2", "term"));
        let done = store
            .update("a2", |r| r.status = "used".to_string())
            .expect("update");
        assert_eq!(done.status, "used");
        assert_eq!(store.get("a2").expect("row").status, "used");
        assert!(store.pending().is_empty());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn merge_names_the_rows_it_refused() {
        let path = tmp();
        let store = Store::open(&path);
        store.add(req("live", "term"));
        let ((added, skipped), refused) =
            store.merge_detailed(vec![req("live", "dup"), req("fresh", "new")]);
        assert_eq!((added, skipped), (1, 1));
        // A row we already hold is a replay, not a refusal — no warning for it.
        assert!(refused.is_empty(), "{refused:?}");
        // A row with no id cannot be keyed, so it is the one that gets named.
        let ((added, skipped), refused) = store.merge_detailed(vec![req("  ", "noid")]);
        assert_eq!((added, skipped), (0, 1));
        assert_eq!(refused, vec!["  ".to_string()]);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn missing_id_is_none() {
        let path = tmp();
        let store = Store::open(&path);
        assert!(store.get("nope").is_none());
        std::fs::remove_file(&path).ok();
    }
}
