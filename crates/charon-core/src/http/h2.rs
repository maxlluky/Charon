//! HTTP/2 framing (RFC 9113) for one direction of a connection, read from
//! captured chunks that may have their ends missing.

use super::hpack::{Block, Decoder};

/// What a client sends first on a new connection.
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const HEADER_LEN: usize = 9;
/// Frame size every peer accepts; used to recognise a frame boundary.
const DEFAULT_MAX_FRAME: usize = 16_384;
const MAX_FRAME: usize = (1 << 24) - 1;
/// Captured bytes kept per header block or data frame.
const MAX_PAYLOAD: usize = 64 * 1024;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;
/// Highest frame type registered as an extension (`PRIORITY_UPDATE`).
const LAST_EXTENSION: u8 = 0x10;

const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const HAS_PRIORITY: u8 = 0x20;

#[derive(Debug, PartialEq, Eq)]
pub enum Item {
    Headers {
        stream: u32,
        block: Block,
        end_stream: bool,
    },
    Data {
        stream: u32,
        /// The captured part of the frame.
        data: Vec<u8>,
        /// The frame's real length.
        len: usize,
        end_stream: bool,
    },
    Reset {
        stream: u32,
    },
}

struct Frame {
    kind: u8,
    flags: u8,
    stream: u32,
    len: usize,
    /// Payload bytes still to come.
    remaining: usize,
    payload: Vec<u8>,
    /// Part of the payload was not captured.
    lost: bool,
}

/// A header block spread over `CONTINUATION` frames.
struct Pending {
    stream: u32,
    block: Vec<u8>,
    lost: bool,
    end_stream: bool,
    /// Decoded only to keep the table right (`PUSH_PROMISE`).
    discard: bool,
}

#[derive(Default)]
pub struct Side {
    hpack: Decoder,
    /// Whether the position of the next frame is known.
    synced: bool,
    header: Vec<u8>,
    frame: Option<Frame>,
    pending: Option<Pending>,
}

impl Side {
    pub fn synced(&self) -> bool {
        self.synced
    }

    /// Takes in one captured read or write of `total` bytes, of which `data`
    /// is the beginning.
    pub fn feed(&mut self, data: &[u8], total: usize, out: &mut Vec<Item>) {
        let mut rest = data;
        if let Some(after) = rest.strip_prefix(PREFACE) {
            // A new connection, possibly reusing the handle of an old one.
            *self = Self {
                synced: true,
                ..Self::default()
            };
            rest = after;
        } else if !self.synced {
            if !at_frame_boundary(data) {
                return;
            }
            self.synced = true;
        }

        loop {
            if self.frame.is_none() {
                if rest.is_empty() {
                    break;
                }
                let n = (HEADER_LEN - self.header.len()).min(rest.len());
                self.header.extend_from_slice(&rest[..n]);
                rest = &rest[n..];
                if self.header.len() < HEADER_LEN {
                    break;
                }
                let Some(frame) = parse_header(&self.header, MAX_FRAME, false) else {
                    return self.lose_sync();
                };
                self.header.clear();
                self.frame = Some(frame);
            }
            let Some(frame) = &mut self.frame else { break };
            let n = frame.remaining.min(rest.len());
            if keeps_payload(frame.kind) && frame.payload.len() < MAX_PAYLOAD {
                frame.payload.extend_from_slice(&rest[..n]);
            } else if keeps_payload(frame.kind) && n > 0 {
                frame.lost = true;
            }
            frame.remaining -= n;
            rest = &rest[n..];
            if frame.remaining > 0 {
                break;
            }
            if let Some(frame) = self.frame.take() {
                self.finish(frame, out);
            }
        }

        // The rest of the read or write was not captured. That is fine while
        // it lies within the current frame.
        let gap = total.saturating_sub(data.len());
        if gap == 0 {
            return;
        }
        match &mut self.frame {
            Some(frame) if frame.remaining >= gap => {
                frame.remaining -= gap;
                frame.lost = true;
                if frame.remaining == 0
                    && let Some(frame) = self.frame.take()
                {
                    self.finish(frame, out);
                }
            }
            _ => self.lose_sync(),
        }
    }

    fn lose_sync(&mut self) {
        *self = Self::default();
    }

    fn finish(&mut self, frame: Frame, out: &mut Vec<Item>) {
        let end_stream = frame.flags & END_STREAM != 0;
        match frame.kind {
            DATA => {
                let mut data = frame.payload;
                if frame.flags & PADDED != 0 && !data.is_empty() {
                    data.remove(0);
                }
                out.push(Item::Data {
                    stream: frame.stream,
                    data,
                    len: frame.len,
                    end_stream,
                });
            }
            HEADERS | PUSH_PROMISE => {
                let skip = if frame.kind == PUSH_PROMISE {
                    4
                } else if frame.flags & HAS_PRIORITY != 0 {
                    5
                } else {
                    0
                };
                let (block, lost) = strip(&frame, skip);
                self.pending = Some(Pending {
                    stream: frame.stream,
                    block,
                    lost,
                    end_stream: end_stream && frame.kind == HEADERS,
                    discard: frame.kind == PUSH_PROMISE,
                });
                if frame.flags & END_HEADERS != 0 {
                    self.finish_block(out);
                }
            }
            CONTINUATION => {
                let Some(pending) = &mut self.pending else {
                    // Its beginning was missed.
                    self.hpack.clear();
                    return;
                };
                pending.lost |= frame.lost || pending.block.len() > MAX_PAYLOAD;
                if !pending.lost {
                    pending.block.extend_from_slice(&frame.payload);
                }
                if frame.flags & END_HEADERS != 0 {
                    self.finish_block(out);
                }
            }
            RST_STREAM => out.push(Item::Reset {
                stream: frame.stream,
            }),
            _ => {}
        }
    }

    fn finish_block(&mut self, out: &mut Vec<Item>) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let block = self.hpack.decode(&pending.block, pending.lost);
        if !pending.discard {
            out.push(Item::Headers {
                stream: pending.stream,
                block,
                end_stream: pending.end_stream,
            });
        }
    }
}

/// The header block fragment of a frame, without padding and the `skip`
/// bytes in front of it, and whether its end is missing.
fn strip(frame: &Frame, skip: usize) -> (Vec<u8>, bool) {
    let mut payload = frame.payload.as_slice();
    let mut pad = 0;
    if frame.flags & PADDED != 0 {
        let Some((&first, rest)) = payload.split_first() else {
            return (Vec::new(), true);
        };
        pad = usize::from(first);
        payload = rest;
    }
    let Some(mut payload) = payload.get(skip..) else {
        return (Vec::new(), true);
    };
    if frame.lost {
        return (payload.to_vec(), true);
    }
    match payload.len().checked_sub(pad) {
        Some(len) => payload = &payload[..len],
        None => return (Vec::new(), true),
    }
    (payload.to_vec(), false)
}

fn keeps_payload(kind: u8) -> bool {
    matches!(kind, DATA | HEADERS | PUSH_PROMISE | CONTINUATION)
}

/// Parses a frame header. `strict` also rejects what the specification
/// allows but no implementation sends, to tell frames from arbitrary data.
fn parse_header(header: &[u8], max_len: usize, strict: bool) -> Option<Frame> {
    let header: &[u8; HEADER_LEN] = header.get(..HEADER_LEN)?.try_into().ok()?;
    let len = usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
    let (kind, flags) = (header[3], header[4]);
    let stream = u32::from_be_bytes([header[5], header[6], header[7], header[8]]);
    if stream & 0x8000_0000 != 0 || len > max_len {
        return None;
    }
    let on_stream = stream != 0;
    let (valid, known_flags) = match kind {
        DATA => (on_stream, END_STREAM | PADDED),
        HEADERS => (on_stream, END_STREAM | END_HEADERS | PADDED | HAS_PRIORITY),
        PRIORITY => (on_stream && len == 5, 0),
        RST_STREAM => (on_stream && len == 4, 0),
        SETTINGS => (
            !on_stream && len % 6 == 0 && (flags & 0x1 == 0 || len == 0),
            0x1,
        ),
        PUSH_PROMISE => (on_stream && len >= 4, END_HEADERS | PADDED),
        PING => (!on_stream && len == 8, 0x1),
        GOAWAY => (!on_stream && len >= 8, 0),
        WINDOW_UPDATE => (len == 4, 0),
        CONTINUATION => (on_stream, END_HEADERS),
        kind => (kind <= LAST_EXTENSION && !strict, 0xff),
    };
    if !valid || (strict && flags & !known_flags != 0) {
        return None;
    }
    Some(Frame {
        kind,
        flags,
        stream,
        len,
        remaining: len,
        payload: Vec::new(),
        lost: false,
    })
}

/// Whether captured data starts at a frame boundary: every frame header in
/// it must make sense. The last frame may continue in the next read or write.
pub fn at_frame_boundary(data: &[u8]) -> bool {
    let mut pos = 0;
    let mut frames = 0;
    while let Some(header) = data.get(pos..pos + HEADER_LEN) {
        let Some(frame) = parse_header(header, DEFAULT_MAX_FRAME, true) else {
            return false;
        };
        pos += HEADER_LEN + frame.len;
        frames += 1;
    }
    frames > 0
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut out = len.to_be_bytes()[1..].to_vec();
        out.extend([kind, flags]);
        out.extend(stream.to_be_bytes());
        out.extend(payload);
        out
    }

    /// RFC 7541 C.4.1: GET http://www.example.com/
    pub const GET: &[u8] = &[
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90,
        0xf4, 0xff,
    ];

    fn feed_all(side: &mut Side, chunks: &[&[u8]]) -> Vec<Item> {
        let mut out = Vec::new();
        for chunk in chunks {
            side.feed(chunk, chunk.len(), &mut out);
        }
        out
    }

    #[test]
    fn reads_frames_split_across_writes() {
        let mut bytes = PREFACE.to_vec();
        bytes.extend(frame(SETTINGS, 0, 0, &[0; 6]));
        bytes.extend(frame(HEADERS, END_HEADERS, 1, GET));
        bytes.extend(frame(DATA, END_STREAM, 1, b"hello"));
        for cut in [24, 30, 40, 45, 60, bytes.len() - 2] {
            let mut side = Side::default();
            let out = feed_all(&mut side, &[&bytes[..cut], &bytes[cut..]]);
            assert_eq!(out.len(), 2, "cut at {cut}");
            let Item::Headers {
                stream: 1, block, ..
            } = &out[0]
            else {
                panic!("cut at {cut}: {out:?}");
            };
            assert_eq!(block.headers.len(), 4);
            assert_eq!(
                out[1],
                Item::Data {
                    stream: 1,
                    data: b"hello".to_vec(),
                    len: 5,
                    end_stream: true
                }
            );
        }
    }

    #[test]
    fn skips_the_uncaptured_end_of_a_data_frame() {
        let mut side = Side::default();
        let mut out = Vec::new();
        let mut write = frame(HEADERS, END_HEADERS, 3, GET);
        let body = vec![b'x'; 9000];
        write.extend(frame(DATA, END_STREAM, 3, &body));
        // Only the first 4096 bytes of the write were captured.
        side.feed(&write[..4096], write.len(), &mut out);
        assert!(side.synced());
        let Some(Item::Data { len, data, .. }) = out.last() else {
            panic!("{out:?}");
        };
        assert_eq!(*len, 9000);
        assert!(data.len() < 4096);
        // The next write is understood.
        side.feed(&frame(RST_STREAM, 0, 3, &[0; 4]), 13, &mut out);
        assert_eq!(out.last(), Some(&Item::Reset { stream: 3 }));
    }

    #[test]
    fn joins_a_running_connection_at_a_frame_boundary() {
        let mut side = Side::default();
        let out = feed_all(
            &mut side,
            &[
                b"\x17\x03\x03 some unrelated bytes",
                &frame(HEADERS, END_HEADERS | END_STREAM, 5, GET),
            ],
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn loses_and_regains_sync() {
        let mut side = Side::default();
        let mut out = Vec::new();
        side.feed(&frame(PING, 0, 0, &[0; 8]), 17, &mut out);
        assert!(side.synced());
        // A gap that does not end within a frame.
        let data = frame(DATA, 0, 1, &[0; 10]);
        side.feed(&data, 5000, &mut out);
        assert!(!side.synced());
        side.feed(&[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7], 11, &mut out);
        assert!(!side.synced());
        side.feed(&frame(HEADERS, END_HEADERS, 7, GET), 26, &mut out);
        assert!(matches!(out.last(), Some(Item::Headers { stream: 7, .. })));
    }

    #[test]
    fn text_is_not_mistaken_for_frames() {
        assert!(!at_frame_boundary(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(!at_frame_boundary(b"HTTP/1.1 200 OK\r\n"));
        assert!(!at_frame_boundary(&[0; 32]));
        assert!(!at_frame_boundary(&[]));
    }
}
