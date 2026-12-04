//! Turns captured TLS plaintext into HTTP requests.
//!
//! Each TLS connection of a process is followed separately. HTTP/1 is text;
//! HTTP/2 is decoded from its binary frames, also on connections that were
//! already open when Charon started.

mod h1;
mod h2;
mod hpack;

use std::{
    collections::{BTreeMap, HashMap},
    io::Read as _,
    time::{Duration, Instant},
};

use charon_proto::HttpMsg;
use flate2::read::{GzDecoder, ZlibDecoder};

use crate::{events::TlsRecord, leaks::Scanner};

/// Bytes of request body kept per request.
const BODY_PREVIEW: usize = 16 * 1024;
/// Connections followed at once.
const MAX_FLOWS: usize = 4096;
const FLOW_IDLE: Duration = Duration::from_secs(600);
/// Unanswered requests remembered per HTTP/2 connection.
const MAX_STREAMS: usize = 512;

/// A request being followed.
struct Exchange {
    msg: HttpMsg,
    /// The beginning of the body as sent, possibly compressed.
    raw_body: Vec<u8>,
}

impl Exchange {
    /// Adds sent body bytes to the preview. Returns whether it grew.
    fn add_body(&mut self, data: &[u8]) -> bool {
        let room = BODY_PREVIEW.saturating_sub(self.raw_body.len());
        let part = &data[..data.len().min(room)];
        self.raw_body.extend_from_slice(part);
        !part.is_empty()
    }
}

/// Collects the requests that are new or changed while a record is taken in.
struct Updates<'a> {
    record: &'a TlsRecord,
    next_id: &'a mut u64,
    scanner: &'a Scanner,
    out: Vec<HttpMsg>,
}

impl Updates<'_> {
    /// A new request seen in the current record.
    fn begin(&mut self) -> Exchange {
        *self.next_id += 1;
        Exchange {
            msg: HttpMsg {
                id: *self.next_id,
                pid: self.record.tgid,
                comm: self.record.comm.clone(),
                time: self.record.time,
                ..HttpMsg::default()
            },
            raw_body: Vec::new(),
        }
    }

    /// Reports the current state of `exchange`.
    fn push(&mut self, exchange: &mut Exchange) {
        let encoding = h1::header(&exchange.msg.headers, "content-encoding");
        exchange.msg.body = decompress(&exchange.raw_body, encoding);
        exchange.msg.findings = self.scanner.scan(&exchange.msg);
        // Later states of the same request replace earlier ones.
        self.out.retain(|msg| msg.id != exchange.msg.id);
        self.out.push(exchange.msg.clone());
    }
}

/// The beginning of a body in readable form. Falls back to the bytes as sent
/// if they cannot be decompressed.
fn decompress(raw: &[u8], encoding: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let limit = 4 * BODY_PREVIEW as u64;
    // The end is usually missing, so an error after some output is expected.
    let _ = match encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => GzDecoder::new(raw).take(limit).read_to_end(&mut out),
        "deflate" => ZlibDecoder::new(raw).take(limit).read_to_end(&mut out),
        _ => return raw.to_vec(),
    };
    if out.is_empty() { raw.to_vec() } else { out }
}

#[derive(Default)]
struct H2 {
    sent: h2::Side,
    received: h2::Side,
    streams: BTreeMap<u32, Exchange>,
}

enum Proto {
    Unknown,
    H1(h1::Flow),
    H2(Box<H2>),
}

struct Flow {
    proto: Proto,
    last_seen: Instant,
}

/// Follows all TLS connections and reports the HTTP requests on them.
pub struct Inspector {
    flows: HashMap<(u32, u64), Flow>,
    next_id: u64,
    scanner: Scanner,
}

impl Inspector {
    pub fn new(scanner: Scanner) -> Self {
        Self {
            flows: HashMap::new(),
            next_id: 0,
            scanner,
        }
    }

    /// Takes in captured plaintext. Returns the requests that are new or
    /// about which more is known now.
    pub fn feed(&mut self, record: &TlsRecord) -> Vec<HttpMsg> {
        let now = Instant::now();
        if self.flows.len() >= MAX_FLOWS {
            self.flows
                .retain(|_, flow| now.duration_since(flow.last_seen) < FLOW_IDLE);
            if self.flows.len() >= MAX_FLOWS {
                self.flows.clear();
            }
        }
        let flow = self
            .flows
            .entry((record.tgid, record.conn))
            .or_insert(Flow {
                proto: Proto::Unknown,
                last_seen: now,
            });
        flow.last_seen = now;

        let mut updates = Updates {
            record,
            next_id: &mut self.next_id,
            scanner: &self.scanner,
            out: Vec::new(),
        };
        flow.feed(record, &mut updates);
        updates.out
    }
}

impl Flow {
    fn feed(&mut self, record: &TlsRecord, updates: &mut Updates) {
        let data = record.data.as_slice();
        let total = (record.total as usize).max(data.len());
        self.classify(record);
        match &mut self.proto {
            Proto::Unknown => {}
            Proto::H1(flow) => {
                if record.outgoing {
                    flow.sent(data, total, updates);
                } else {
                    flow.received(data, total, updates);
                }
                if flow.upgraded {
                    self.proto = Proto::Unknown;
                }
            }
            Proto::H2(conn) => conn.feed(record.outgoing, data, total, updates),
        }
    }

    /// Decides what the connection speaks. Looks again at every record,
    /// because a library may reuse a connection handle for a new connection.
    fn classify(&mut self, record: &TlsRecord) {
        let data = record.data.as_slice();
        let fresh_h2 = record.outgoing && data.starts_with(h2::PREFACE);
        let h1 = if record.outgoing {
            h1::looks_like_request(data) && !fresh_h2
        } else {
            h1::looks_like_response(data)
        };
        match &self.proto {
            _ if fresh_h2 => self.proto = Proto::H2(Box::default()),
            Proto::H1(_) => {}
            // Frames that make no sense any more: not this connection.
            Proto::H2(conn) if h1 && !conn.side(record.outgoing).synced() => {
                self.proto = Proto::H1(h1::Flow::default());
            }
            Proto::H2(_) => {}
            Proto::Unknown if h1 => self.proto = Proto::H1(h1::Flow::default()),
            Proto::Unknown if h2::at_frame_boundary(data) => {
                self.proto = Proto::H2(Box::default());
            }
            Proto::Unknown => {}
        }
    }
}

impl H2 {
    fn side(&self, outgoing: bool) -> &h2::Side {
        if outgoing { &self.sent } else { &self.received }
    }

    fn feed(&mut self, outgoing: bool, data: &[u8], total: usize, updates: &mut Updates) {
        let mut items = Vec::new();
        if outgoing {
            self.sent.feed(data, total, &mut items);
        } else {
            self.received.feed(data, total, &mut items);
        }
        for item in items {
            match (item, outgoing) {
                (h2::Item::Headers { stream, block, .. }, true) => {
                    self.request(stream, block, updates);
                }
                (
                    h2::Item::Data {
                        stream,
                        data,
                        len,
                        end_stream,
                    },
                    true,
                ) => {
                    if let Some(exchange) = self.streams.get_mut(&stream) {
                        exchange.msg.body_size += len as u64;
                        if exchange.add_body(&data) || end_stream {
                            updates.push(exchange);
                        }
                    }
                }
                (
                    h2::Item::Headers {
                        stream,
                        block,
                        end_stream,
                    },
                    false,
                ) => {
                    let Some(exchange) = self.streams.get_mut(&stream) else {
                        continue;
                    };
                    let status = h1::header(&block.headers, ":status").parse().ok();
                    // Not interim responses, and not trailers.
                    if status.is_some_and(|s: u16| s >= 200) {
                        exchange.msg.status = status;
                        exchange.msg.response_headers = regular(block.headers);
                        updates.push(exchange);
                    }
                    if end_stream {
                        self.streams.remove(&stream);
                    }
                }
                (
                    h2::Item::Data {
                        stream,
                        len,
                        end_stream,
                        ..
                    },
                    false,
                ) => {
                    if let Some(exchange) = self.streams.get_mut(&stream) {
                        exchange.msg.response_size += len as u64;
                        if end_stream {
                            updates.push(exchange);
                            self.streams.remove(&stream);
                        }
                    }
                }
                (h2::Item::Reset { stream }, _) => {
                    self.streams.remove(&stream);
                }
            }
        }
    }

    fn request(&mut self, stream: u32, block: hpack::Block, updates: &mut Updates) {
        if self.streams.contains_key(&stream) {
            return; // trailers
        }
        let pseudo = |name| h1::header(&block.headers, name).to_owned();
        let mut exchange = updates.begin();
        exchange.msg.version = "HTTP/2".to_owned();
        exchange.msg.method = pseudo(":method");
        exchange.msg.path = pseudo(":path");
        exchange.msg.host = match pseudo(":authority") {
            host if host.is_empty() => pseudo("host"),
            host => host,
        };
        exchange.msg.incomplete = block.incomplete;
        exchange.msg.headers = regular(block.headers);
        updates.push(&mut exchange);

        if self.streams.len() >= MAX_STREAMS {
            self.streams.pop_first();
        }
        self.streams.insert(stream, exchange);
    }
}

/// Headers without the pseudo-headers (`:method`, `:status`, ...).
fn regular(headers: Vec<(String, String)>) -> Vec<(String, String)> {
    headers
        .into_iter()
        .filter(|(name, _)| !name.starts_with(':'))
        .collect()
}

#[cfg(test)]
mod tests {
    use charon_proto::FindingKind;

    use super::{h2::tests::frame, *};

    fn inspector() -> Inspector {
        Inspector::new(Scanner::new([(
            FindingKind::Hostname,
            "laptop-ada".to_owned(),
        )]))
    }

    fn record(conn: u64, outgoing: bool, data: &[u8]) -> TlsRecord {
        TlsRecord {
            tgid: 42,
            conn,
            comm: "curl".to_owned(),
            outgoing,
            total: data.len() as u32,
            data: data.to_vec(),
            time: 0,
        }
    }

    #[test]
    fn follows_an_http1_request_and_response() {
        let mut inspector = inspector();
        let sent = inspector.feed(&record(
            1,
            true,
            b"POST /report?h=laptop-ada HTTP/1.1\r\nHost: example.org\r\nContent-Length: 5\r\n\r\nhello",
        ));
        assert_eq!(sent.len(), 1);
        let request = &sent[0];
        assert_eq!(
            (request.method.as_str(), request.host.as_str(), request.pid),
            ("POST", "example.org", 42)
        );
        assert_eq!(request.path, "/report?h=laptop-ada");
        assert_eq!(
            (request.body.as_slice(), request.body_size),
            (&b"hello"[..], 5)
        );
        assert_eq!(request.findings[0].kind, FindingKind::Hostname);
        assert_eq!(request.status, None);

        let answered = inspector.feed(&record(
            1,
            false,
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found",
        ));
        assert_eq!(answered.len(), 1);
        assert_eq!(answered[0].id, request.id);
        assert_eq!(
            (answered[0].status, answered[0].response_size),
            (Some(404), 9)
        );
    }

    #[test]
    fn a_request_head_may_span_writes() {
        let mut inspector = inspector();
        assert!(
            inspector
                .feed(&record(1, true, b"GET /a HTTP/1.1\r\nHo"))
                .is_empty()
        );
        let sent = inspector.feed(&record(1, true, b"st: example.org\r\n\r\n"));
        assert_eq!(sent[0].host, "example.org");
    }

    #[test]
    fn follows_http2_streams_per_connection() {
        let mut inspector = inspector();
        let get = super::h2::tests::GET;
        let mut hello = h2::PREFACE.to_vec();
        hello.extend(frame(4, 0, 0, &[]));
        assert!(inspector.feed(&record(7, true, &hello)).is_empty());

        // POST with a body, on stream 1. 0x83 is `:method: POST`.
        let mut block = vec![0x83];
        block.extend(&get[1..]);
        let mut write = frame(1, 0x4, 1, &block);
        write.extend(frame(0, 0x1, 1, b"name=laptop-ada"));
        let sent = inspector.feed(&record(7, true, &write));
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].method.as_str(), sent[0].host.as_str()),
            ("POST", "www.example.com")
        );
        assert_eq!(sent[0].version, "HTTP/2");
        assert_eq!(sent[0].body, b"name=laptop-ada");
        assert_eq!(sent[0].findings.len(), 1);
        assert!(!sent[0].incomplete);

        // Another connection of the same process does not interfere.
        let other = inspector.feed(&record(8, true, b"GET /x HTTP/1.1\r\nHost: b\r\n\r\n"));
        assert_eq!(other[0].version, "HTTP/1.1");

        // Response: `:status: 404` is index 13.
        let mut reply = frame(1, 0x4, 1, &[0x8d]);
        reply.extend(frame(0, 0x1, 1, &[0; 20]));
        let answered = inspector.feed(&record(7, false, &reply));
        assert_eq!(answered.len(), 1);
        assert_eq!(answered[0].id, sent[0].id);
        assert_eq!(
            (answered[0].status, answered[0].response_size),
            (Some(404), 20)
        );
    }

    #[test]
    fn decompresses_the_body_preview() {
        use std::io::Write as _;

        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(b"{\"client\":\"laptop-ada\"}").unwrap();
        let body = gz.finish().unwrap();
        let mut request = format!(
            "POST /t HTTP/1.1\r\nHost: t.example\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        // Without the last bytes, as when the capture is cut off.
        request.extend(&body[..body.len() - 4]);

        let sent = inspector().feed(&record(1, true, &request));
        assert_eq!(sent[0].body, b"{\"client\":\"laptop-ada\"}");
        assert_eq!(sent[0].findings.len(), 1);
    }

    #[test]
    fn other_protocols_yield_nothing() {
        let mut inspector = inspector();
        assert!(
            inspector
                .feed(&record(1, true, b"\x00\x01binary\xff\xfe"))
                .is_empty()
        );
        assert!(
            inspector
                .feed(&record(1, false, b"220 mail ready\r\n"))
                .is_empty()
        );
        assert!(inspector.feed(&record(1, true, &[])).is_empty());
    }
}
