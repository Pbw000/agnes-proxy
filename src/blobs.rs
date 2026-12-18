//! Content-addressed store for inline image payloads.
//!
//! A Responses turn keeps its whole item list so `previous_response_id` can be
//! resolved locally. Storing base64 data URLs inline means every turn rewrites
//! — and every cache entry holds — the same megabytes again. Instead each
//! distinct data URL is written once, keyed by the SHA-256 of its bytes, and
//! the item list keeps `agnesproxy://blob/<sha>` in its place.
//!
//! The write path never copies the payload: [`BlobStore::put_spans`] takes the
//! request buffer (`Bytes`, refcounted) plus byte ranges and hashes/writes the
//! ranges in place on the blocking pool. The read cache is sharded so the hot
//! path never contends on one global mutex.

use bytes::Bytes;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Marker used in stored item lists in place of an inline data URL.
pub const BLOB_PREFIX: &str = "agnesproxy://blob/";

/// Number of cache shards; power of two so the index is a mask.
const SHARDS: usize = 16;

pub struct BlobStore {
    dir: PathBuf,
    shards: Box<[Mutex<Cache>]>,
    shard_bytes: usize,
}

#[derive(Default)]
struct Cache {
    map: HashMap<Box<str>, Arc<String>>,
    order: VecDeque<Box<str>>,
    bytes: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("create blob directory {path}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("write blob {sha}")]
    Write {
        sha: String,
        #[source]
        source: std::io::Error,
    },
    #[error("blob task failed")]
    Join,
}

impl BlobStore {
    pub fn new(dir: PathBuf, max_bytes: usize) -> Result<Self, BlobError> {
        std::fs::create_dir_all(&dir).map_err(|source| BlobError::CreateDir {
            path: dir.clone(),
            source,
        })?;
        let shards = (0..SHARDS)
            .map(|_| Mutex::new(Cache::default()))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Ok(Self {
            dir,
            shards,
            shard_bytes: if max_bytes == 0 {
                0
            } else {
                (max_bytes / SHARDS).max(1)
            },
        })
    }

    /// Store the given byte ranges of `buf` (each a complete data URL) and
    /// return their refs in order.
    pub async fn put_spans(
        &self,
        buf: Bytes,
        spans: Vec<(usize, usize)>,
    ) -> Result<Vec<String>, BlobError> {
        if spans.is_empty() {
            return Ok(Vec::new());
        }
        let dir = self.dir.clone();
        let res = tokio::task::spawn_blocking(move || {
            let mut out = Vec::with_capacity(spans.len());
            for (off, len) in spans {
                let data = &buf[off..off + len];
                let sha = hex::encode(Sha256::digest(data));
                let path = dir.join(&sha);
                if !path.exists() {
                    std::fs::write(&path, data).map_err(|source| BlobError::Write {
                        sha: sha.clone(),
                        source,
                    })?;
                }
                out.push(sha);
            }
            Ok::<_, BlobError>(out)
        })
        .await
        .map_err(|_| BlobError::Join)??;
        Ok(res)
    }

    /// Load blobs by sha: shard cache first, then one blocking read for the
    /// missing set. Absent files are simply not returned.
    pub async fn load_many(&self, shas: &[&str]) -> HashMap<String, Arc<String>> {
        let mut out: HashMap<String, Arc<String>> = HashMap::with_capacity(shas.len());
        let mut missing: Vec<String> = Vec::new();
        for sha in shas {
            if let Some(v) = self.cached(sha) {
                out.insert((*sha).to_string(), v);
            } else {
                missing.push((*sha).to_string());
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
                if let Ok(bytes) = std::fs::read(dir.join(&sha)) {
                    v.push((sha, String::from_utf8_lossy(&bytes).into_owned()));
                }
            }
            v
        })
        .await
        .unwrap_or_default();
        for (sha, text) in read {
            let arc = Arc::new(text);
            self.remember(&sha, arc.clone());
            out.insert(sha, arc);
        }
        out
    }

    /// Drop blob files untouched for `older_than`.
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
                        .is_some_and(|age| age > older_than);
                    if old && std::fs::remove_file(e.path()).is_ok() {
                        removed += 1;
                    }
                }
                if removed > 0 {
                    tracing::info!(removed, "blob gc");
                }
            });
    }

    #[inline]
    fn shard(&self, sha: &str) -> &Mutex<Cache> {
        let b = sha.as_bytes().first().copied().unwrap_or(0) as usize;
        &self.shards[b & (SHARDS - 1)]
    }

    fn cached(&self, sha: &str) -> Option<Arc<String>> {
        self.shard(sha).lock().map.get(sha).cloned()
    }

    fn remember(&self, sha: &str, value: Arc<String>) {
        if self.shard_bytes == 0 {
            return;
        }
        let mut c = self.shard(sha).lock();
        if c.map.insert(sha.into(), value.clone()).is_none() {
            c.order.push_back(sha.into());
            c.bytes += value.len();
        }
        while c.bytes > self.shard_bytes {
            let Some(old) = c.order.pop_front() else {
                break;
            };
            if let Some(v) = c.map.remove(&old) {
                c.bytes = c.bytes.saturating_sub(v.len());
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
            crate::time::now_secs()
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
            .await
            .unwrap();
        assert_eq!(shas.len(), 2);
        assert_eq!(shas[0], shas[1], "identical payloads share one blob");
        assert!(dir.join(&shas[0]).exists());

        let loaded = store.load_many(&[shas[0].as_str()]).await;
        assert_eq!(loaded.get(&shas[0]).map(|s| s.as_str()), Some(a));
        // Second load comes from the shard cache.
        assert!(
            store
                .load_many(&[shas[0].as_str()])
                .await
                .contains_key(&shas[0])
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn missing_blob_is_absent() {
        let dir = tmp("miss");
        let store = BlobStore::new(dir.clone(), 1 << 20).unwrap();
        assert!(store.load_many(&["deadbeef"]).await.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cache_evicts_by_bytes_within_a_shard() {
        let dir = tmp("evict");
        // 1 KiB per shard; both keys land in the same shard ('a' & 15).
        let store = BlobStore::new(dir.clone(), 1024 * SHARDS).unwrap();
        let first = "a1".repeat(32);
        let second = "a2".repeat(32);
        store.remember(&first, Arc::new("x".repeat(700)));
        assert!(store.cached(&first).is_some());
        store.remember(&second, Arc::new("y".repeat(700)));
        assert!(store.cached(&first).is_none(), "oldest entry evicted");
        assert!(store.cached(&second).is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
