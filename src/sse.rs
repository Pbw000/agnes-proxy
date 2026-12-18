// Vendored from llm_lib crates/llm-utils/src/sse_line_parser.rs
// Copyright (c) 2025-2026 pbw <https://github.com/Pbw000/llm_lib>
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-copy SSE line reader: yields the payload of each `data:` frame,
//! skipping comments, `event:` and `id:` lines, tolerating chunk
//! boundaries that split anywhere (even between CR and LF).
use bytes::Bytes;
use futures_util::Stream;
use futures_util::StreamExt;

const DATA_PREFIX: &[u8] = b"data:";

pub struct SseReader<S, E>
where
    S: Stream<Item = Result<Bytes, E>>,
{
    reader: S,
    buffer: Vec<u8>,
    pending: Bytes,
    state: SseState,
}

enum SseState {
    InDataFrame,
    Undefined,
    OutOfDataFrame,
    ChunkInBytes { end_pos: u32 },
}

impl<S, E> SseReader<S, E>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
{
    pub fn new(reader: S) -> Self {
        Self {
            reader,
            buffer: Vec::with_capacity(1024),
            pending: Bytes::new(),
            state: SseState::Undefined,
        }
    }

    fn reset_if_chunk_in_bytes(&mut self) {
        if let SseState::ChunkInBytes { end_pos } = self.state {
            self.state = SseState::Undefined;
            self.pending = self.pending.slice(end_pos as usize + 1..);
        }
    }

    #[inline]
    fn handle_pending(&mut self) -> bool {
        if let Some(pos) = memchr::memchr(b'\n', &self.pending) {
            // Fast path: buffer empty means no cross-chunk accumulation in progress.
            // Non-data lines are skipped without touching the buffer.
            // Data lines are returned directly from pending via ChunkInBytes (zero-copy).
            if self.buffer.is_empty() {
                // `pos < DATA_PREFIX.len()` lines cannot carry a payload; note
                // `data:` with an empty payload (pos == prefix len) is valid
                // and must reach the fast path, matching the slow path.
                if pos < DATA_PREFIX.len() || !self.pending.starts_with(DATA_PREFIX) {
                    self.pending = self.pending.slice(pos + 1..);
                    self.state = SseState::Undefined;
                    return false;
                }
                self.state = SseState::ChunkInBytes {
                    end_pos: pos as u32,
                };
                return true;
            }

            // Slow path: cross-chunk accumulation required.
            let is_data_line = match self.state {
                SseState::InDataFrame => {
                    self.buffer.extend_from_slice(&self.pending[..pos]);
                    true
                }
                SseState::Undefined => {
                    self.buffer.extend_from_slice(&self.pending[..pos]);
                    let is_data = self.buffer.starts_with(DATA_PREFIX);
                    if !is_data {
                        self.buffer.clear();
                    }
                    is_data
                }
                SseState::OutOfDataFrame => {
                    self.buffer.clear();
                    false
                }
                SseState::ChunkInBytes { .. } => unreachable!(),
            };
            self.pending = self.pending.slice(pos + 1..);
            self.state = SseState::Undefined;
            return is_data_line;
        } else {
            match self.state {
                SseState::InDataFrame => {
                    self.buffer.extend_from_slice(&self.pending);
                }
                SseState::Undefined => {
                    self.buffer.extend_from_slice(&self.pending);
                    if self.buffer.len() >= DATA_PREFIX.len() {
                        if self.buffer.starts_with(DATA_PREFIX) {
                            self.state = SseState::InDataFrame;
                        } else {
                            self.state = SseState::OutOfDataFrame;
                        }
                    }
                }
                SseState::ChunkInBytes { .. } => unreachable!(),
                _ => {}
            }
            self.pending = Bytes::new();
        }
        false
    }

    fn take_pending_line(&self) -> &[u8] {
        match self.state {
            SseState::OutOfDataFrame | SseState::InDataFrame => unreachable!(),
            SseState::Undefined => &self.buffer,
            SseState::ChunkInBytes { end_pos } => &self.pending[..end_pos as usize],
        }
    }

    pub async fn next_line(&mut self) -> Option<&str> {
        self.reset_if_chunk_in_bytes();
        self.buffer.clear();
        loop {
            while !self.pending.is_empty() {
                if self.handle_pending() {
                    return strip_line(&self.take_pending_line()[DATA_PREFIX.len()..]);
                }
            }

            match self.reader.next().await {
                Some(Ok(chunk)) => self.pending = chunk,
                _ => return strip_line_and_prefix(&self.buffer),
            }
        }
    }
}

#[inline]
pub(crate) fn strip_line(line: &[u8]) -> Option<&str> {
    // SSE spec: strip exactly one optional space after "data:".
    // Strip trailing \r for CRLF-terminated streams (serde_json rejects it as trailing char).
    // No .trim() — Unicode boundary scanning is wasted work on JSON payloads.
    let line = line.strip_prefix(b" ").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    std::str::from_utf8(line).ok()
}

#[inline]
fn strip_line_and_prefix(line: &[u8]) -> Option<&str> {
    let line = line.strip_prefix(DATA_PREFIX)?;
    strip_line(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream;

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime")
            .block_on(f)
    }
    use std::error::Error;

    fn reader(
        chunks: Vec<&'static [u8]>,
    ) -> SseReader<impl Stream<Item = Result<Bytes, Box<dyn Error + Send>>>, Box<dyn Error + Send>>
    {
        SseReader::new(stream::iter(
            chunks.into_iter().map(|c| Ok(Bytes::from_static(c))),
        ))
    }

    #[test]
    fn splits_and_strips_data_prefix() {
        block_on(async {
            let mut r = reader(vec![b"data: hello\n", b"data: world\n"]);
            assert_eq!(r.next_line().await, Some("hello"));
            assert_eq!(r.next_line().await, Some("world"));
            assert!(r.next_line().await.is_none());
        });
    }

    #[test]
    fn skips_non_data_event_lines() {
        block_on(async {
            let mut r = reader(vec![
                b"event: message\n",
                b"id: 42\n",
                b"retry: 1000\n",
                b": heartbeat\n",
                b"\n",
                b"data: first\n",
                b"event: ping\n",
                b"data: second\n",
                b"id: 43\n",
            ]);
            assert_eq!(r.next_line().await, Some("first"));
            assert_eq!(r.next_line().await, Some("second"));
            assert!(r.next_line().await.is_none());
        });
    }

    #[test]
    fn handles_mixed_events_split_across_chunks() {
        block_on(async {
            let mut r = reader(vec![
                b"event: meta\nid: 1\nda",
                b"ta: hel",
                b"lo\n",
                b"event: update\nda",
                b"ta: world\n",
            ]);
            assert_eq!(r.next_line().await, Some("hello"));
            assert_eq!(r.next_line().await, Some("world"));
            assert!(r.next_line().await.is_none());
        });
    }

    #[test]
    fn handles_chunk_split_across_newline() {
        block_on(async {
            let mut r = reader(vec![b"data: hel", b"lo\n", b"data: bye\n"]);
            assert_eq!(r.next_line().await, Some("hello"));
            assert_eq!(r.next_line().await, Some("bye"));
            assert!(r.next_line().await.is_none());
        });
    }

    #[test]
    fn handles_multiple_lines_in_one_chunk() {
        block_on(async {
            let mut r = reader(vec![b"data: a\ndata: b\n"]);
            assert_eq!(r.next_line().await, Some("a"));
            assert_eq!(r.next_line().await, Some("b"));
            assert!(r.next_line().await.is_none());
        });
    }

    #[test]
    fn returns_unterminated_final_line() {
        block_on(async {
            let mut r = reader(vec![b"data: tail"]);
            assert_eq!(r.next_line().await, Some("tail"));
            assert!(r.next_line().await.is_none());
        });
    }

    #[test]
    fn terminates_on_stream_error() {
        block_on(async {
            let mut r = SseReader::new(stream::iter(vec![
                Err(std::io::Error::other("boom")),
                Ok(Bytes::from_static(b"data: ok\n")),
            ]));
            assert!(r.next_line().await.is_none());
        });
    }

    #[test]
    fn data_without_space_after_colon() {
        block_on(async {
            let mut r = reader(vec![b"data:nospace\n"]);
            assert_eq!(r.next_line().await, Some("nospace"));
        });
    }

    #[test]
    fn empty_data_payload() {
        block_on(async {
            let mut r = reader(vec![b"data:\n", b"data: ok\n"]);
            assert_eq!(r.next_line().await, Some(""));
            assert_eq!(r.next_line().await, Some("ok"));
            assert!(r.next_line().await.is_none());
        });
    }

    #[test]
    fn strips_trailing_cr_from_crlf() {
        block_on(async {
            let mut r = reader(vec![b"data: hello\r\ndata: world\r\n"]);
            assert_eq!(r.next_line().await, Some("hello"));
            assert_eq!(r.next_line().await, Some("world"));
            assert!(r.next_line().await.is_none());
        });
    }

    #[test]
    fn crlf_split_across_chunks() {
        block_on(async {
            // Chunk boundary falls between \r and \n
            let mut r = reader(vec![b"data: hello\r", b"\ndata: world\r\n"]);
            assert_eq!(r.next_line().await, Some("hello"));
            assert_eq!(r.next_line().await, Some("world"));
            assert!(r.next_line().await.is_none());
        });
    }
}
