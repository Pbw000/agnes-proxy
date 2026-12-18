//! Content-addressed store for inline image payloads.
//!
//! A Responses turn keeps its whole item list so `previous_response_id` can be
//! resolved locally. Storing base64 data URLs inline means every turn rewrites
//! (and every cache entry holds) the same megabytes again: a five-turn
//! conversation with one 4 MiB image would occupy 20 MiB of SQLite rows and
//! re-serialise all of it on each turn.
//!
//! Instead each distinct data URL is written once, keyed by the SHA-256 of its
//! bytes, and the item list keeps `agnesproxy://blob/<sha>` in its place. The
//! blob is read back (and inlined into the outgoing chat request) only for the
//! turns that actually reference it.
//!
//! The write path never copies the payload: [`BlobStore::put_spans`] takes the
//! request buffer (`Bytes`, refcounted) plus byte ranges and hashes/writes the
//! ranges in place on the blocking pool.

use bytes::Bytes;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Marker used in stored item lists in place of an inline data URL.
pub const BLOB_PREFIX: &str = "agnesproxy://blob/";

pub struct BlobStore {
    dir: PathBuf,
    cache: Mutex<Cache>,
    max_bytes: usize,
}

#[derive(Default)]
struct Cache {
    map: HashMap<String, Arc<String>>,
    order: VecDeque<String>,
    bytes: usize,
}

impl BlobStore {
    pub fn new(dir: PathBuf, max_bytes: usize) -> Result<Self, String> {
        std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        Ok(Self {
            dir,
            cache: Mutex::new(Cache::default()),
            max_bytes,
        })
    }

    /// Store the given byte ranges of `buf` (each a complete data URL) and
    /// return their refs in order. Ranges must be inside `buf`.
    pub async fn put_spans(&self, buf: Bytes, spans: Vec<(usize, usize)>) -> Vec<String> {
        if spans.is_empty() {
            return Vec::new();
        }
        let dir = self.dir.clone();
        let res = tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(spans.len());
            for (off, len) in spans {
                let data = &buf[off..off + len];
                let sha = hex::encode(Sha256::digest(data));
                let path = dir.join(&sha);
                if !path.exists() {
                    std::fs::write(&path, data)?;
                }
                out.push(sha);
            }
            Ok::<_, std::io::Error>(out)
        })
        .await;
        match res {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "blob write failed");
                Vec::new()
            }
            Err(e) => {
                tracing::warn!(error = %e, "blob write task failed");
                Vec::new()
            }
        }
    }

    /// Load blobs by sha: hot cache first, then disk (one blocking round trip
    /// for the whole set).
    pub async fn load_many(&self, shas: &[&str]) -> HashMap<String, Arc<String>> {
        let mut out: HashMap<String, Arc<String>> = HashMap::with_capacity(shas.len());
        let mut missing: Vec<String> = Vec::new();
        {
            let cache = self.cache.lock();
            for sha in shas {
                if let Some(v) = cache.map.get(*sha) {
                    out.insert((*sha).to_string(), v.clone());
                } else {
                    missing.push((*sha).to_string());
                }
            }
        }
        if missing.is_empty() {
            return out;
        }
        let dir = self.dir.clone();
        let keys = missing.clone();
        let read = tokio::task::spawn_blocking(move || {
            let mut v = Vec::with_capacity(keys.len());
            for sha in keys {
                match std::fs::read(dir.join(&sha)) {
                    Ok(bytes) => v.push((sha, String::from_utf8_lossy(&bytes).into_owned())),
                    Err(_) => {}
                }
            }
            v
        })
        .await
        .unwrap_or_default();
        let mut cache = self.cache.lock();
        for (sha, text) in read {
            let arc = Arc::new(text);
            if self.max_bytes > 0 {
                cache.insert(sha.clone(), arc.clone(), self.max_bytes);
            }
            out.insert(sha, arc);
        }
        out
    }

    /// Drop blob files untouched for `older_than` seconds.
    pub fn gc(&self, older_than: Duration) {
        let dir = self.dir.clone();
        let _ = std::thread::Builder::new()
            .name("blob-gc".into())
            .spawn(move || {
                let Ok(rd) = std::fs::read_dir(&dir) else {
                    return;
                };
                let now = SystemTime::now();
                let mut removed = 0usize;
                for e in rd.flatten() {
                    let Ok(meta) = e.metadata() else { continue };
                    let old = meta
                        .modified()
                        .ok()
                        .and_then(|m| now.duration_since(m).ok())
                        .map(|age| age > older_than)
                        .unwrap_or(false);
                    if old && std::fs::remove_file(e.path()).is_ok() {
                        removed += 1;
                    }
                }
                if removed > 0 {
                    tracing::info!(removed, "blob gc");
                }
            });
    }
}

impl Cache {
    fn insert(&mut self, sha: String, value: Arc<String>, max_bytes: usize) {
        let size = value.len();
        if size > max_bytes {
            return; // a single blob bigger than the whole budget is not cached
        }
        if self.map.insert(sha.clone(), value).is_none() {
            self.order.push_back(sha);
            self.bytes += size;
        }
        while self.bytes > max_bytes {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            if let Some(v) = self.map.remove(&old) {
                self.bytes = self.bytes.saturating_sub(v.len());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "agnes-blob-test-{tag}-{}-{}",
            std::process::id(),
            crate::state::now_secs()
        ))
    }

    #[tokio::test]
    async fn put_load_roundtrip_and_dedupe() {
        let dir = tmp("rt");
        let store = BlobStore::new(dir.clone(), 1 << 20).unwrap();
        let a = "data:image/png;base64,AAAA";
        let buf = Bytes::from(format!("[{{\"u\":\"{a}\"}},{{\"u\":\"{a}\"}}]"));
        let off = buf
            .windows(a.len())
            .position(|w| w == a.as_bytes())
            .unwrap();
        let shas = store
            .put_spans(buf.clone(), vec![(off, a.len()), (off, a.len())])
            .await;
        assert_eq!(shas.len(), 2);
        assert_eq!(shas[0], shas[1], "identical payloads share one blob");
        assert!(dir.join(&shas[0]).exists());

        let loaded = store.load_many(&[shas[0].as_str()]).await;
        assert_eq!(loaded.get(&shas[0]).map(|s| s.as_str()), Some(a));

        // Second load comes from the cache.
        let loaded = store.load_many(&[shas[0].as_str()]).await;
        assert!(loaded.contains_key(&shas[0]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_blob_is_absent() {
        let dir = tmp("miss");
        let store = BlobStore::new(dir.clone(), 1 << 20).unwrap();
        let got = store.load_many(&["deadbeef"]).await;
        assert!(got.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_evicts_by_bytes() {
        let dir = tmp("evict");
        let store = BlobStore::new(dir.clone(), 10).unwrap();
        let mut c = store.cache.lock();
        c.insert("a".into(), Arc::new("0123456".to_string()), 10);
        c.insert("b".into(), Arc::new("0123456".to_string()), 10);
        assert_eq!(c.map.len(), 1, "oldest entry evicted");
        assert!(c.map.contains_key("b"));
        drop(c);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
