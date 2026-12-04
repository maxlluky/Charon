//! HPACK header decoding (RFC 7541) that tolerates missing history.
//!
//! A normal decoder must see a connection from its first byte, because
//! headers refer to earlier ones through a table both ends keep. Charon often
//! joins late or misses data, so this decoder treats what it has not seen as
//! unknown instead of failing: every header it returns is correct, and
//! [`Block::incomplete`] tells whether some are missing.

use std::collections::VecDeque;

use httlib_huffman::DecoderSpeed;

/// Shown as the name of a header whose name is not known.
pub const UNKNOWN: &str = "?";

/// Upper bound for the table. The real limit is negotiated and smaller;
/// keeping more than the peer does is harmless, as it never refers to
/// entries it has dropped.
const MAX_TABLE_BYTES: usize = 256 * 1024;
/// Size the RFC adds per entry.
const ENTRY_OVERHEAD: usize = 32;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Block {
    pub headers: Vec<(String, String)>,
    /// Headers are missing or have an unknown name.
    pub incomplete: bool,
}

#[derive(Default)]
pub struct Decoder {
    /// Newest first. `None` is a name that was never seen.
    table: VecDeque<(Option<String>, String)>,
    bytes: usize,
}

impl Decoder {
    /// Forgets all history, after data was missed.
    pub fn clear(&mut self) {
        self.table.clear();
        self.bytes = 0;
    }

    /// Decodes one header block. `truncated` says that its end is missing.
    pub fn decode(&mut self, block: &[u8], truncated: bool) -> Block {
        let mut out = Block::default();
        let mut input = Input(block);
        let complete = self.fields(&mut input, &mut out).is_some();
        if truncated || !complete {
            // The missing part may have added entries, which shifts every
            // older one by an unknown amount.
            self.clear();
            out.incomplete = true;
        }
        out
    }

    fn fields(&mut self, input: &mut Input, out: &mut Block) -> Option<()> {
        while let Some(&first) = input.0.first() {
            if first & 0x80 != 0 {
                // Indexed header field.
                let index = input.int(7)?;
                match self.lookup(index) {
                    Some((Some(name), value)) => out.headers.push((name, value)),
                    Some((None, value)) => {
                        out.headers.push((UNKNOWN.to_owned(), value));
                        out.incomplete = true;
                    }
                    None => out.incomplete = true,
                }
            } else if first & 0xe0 == 0x20 {
                // Dynamic table size update.
                if input.int(5)? == 0 {
                    self.clear();
                }
            } else {
                // Literal header field, added to the table or not.
                let indexed = first & 0x40 != 0;
                let name_index = input.int(if indexed { 6 } else { 4 })?;
                let name = if name_index == 0 {
                    Some(input.string()?)
                } else {
                    self.lookup(name_index).and_then(|(name, _)| name)
                };
                let value = input.string()?;
                if indexed {
                    self.insert(name.clone(), value.clone());
                }
                out.incomplete |= name.is_none();
                out.headers
                    .push((name.unwrap_or_else(|| UNKNOWN.to_owned()), value));
            }
        }
        Some(())
    }

    fn lookup(&self, index: usize) -> Option<(Option<String>, String)> {
        match index.checked_sub(1)? {
            i if i < STATIC.len() => {
                let (name, value) = STATIC[i];
                Some((Some(name.to_owned()), value.to_owned()))
            }
            i => self.table.get(i - STATIC.len()).cloned(),
        }
    }

    fn insert(&mut self, name: Option<String>, value: String) {
        self.bytes += entry_size(&name, &value);
        self.table.push_front((name, value));
        while self.bytes > MAX_TABLE_BYTES {
            let Some((name, value)) = self.table.pop_back() else {
                break;
            };
            self.bytes -= entry_size(&name, &value);
        }
    }
}

fn entry_size(name: &Option<String>, value: &str) -> usize {
    name.as_ref().map_or(0, String::len) + value.len() + ENTRY_OVERHEAD
}

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    /// An integer with a prefix of `bits` bits (RFC 7541, section 5.1).
    fn int(&mut self, bits: u32) -> Option<usize> {
        let mask = (1usize << bits) - 1;
        let mut value = usize::from(self.byte()?) & mask;
        if value < mask {
            return Some(value);
        }
        let mut shift = 0;
        loop {
            let byte = self.byte()?;
            value = value.checked_add(usize::from(byte & 0x7f).checked_shl(shift)?)?;
            if byte & 0x80 == 0 {
                return Some(value);
            }
            shift += 7;
            if shift > 28 {
                return None;
            }
        }
    }

    fn string(&mut self) -> Option<String> {
        let huffman = self.0.first()? & 0x80 != 0;
        let len = self.int(7)?;
        let raw = self.0.get(..len)?;
        self.0 = &self.0[len..];
        if huffman {
            let mut decoded = Vec::with_capacity(len * 2);
            httlib_huffman::decode(raw, &mut decoded, DecoderSpeed::FourBits).ok()?;
            Some(String::from_utf8_lossy(&decoded).into_owned())
        } else {
            Some(String::from_utf8_lossy(raw).into_owned())
        }
    }
}

/// RFC 7541, appendix A.
const STATIC: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect()
    }

    // RFC 7541, appendix C.4: requests with Huffman coding.
    const FIRST: &[u8] = &[
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90,
        0xf4, 0xff,
    ];
    const SECOND: &[u8] = &[
        0x82, 0x86, 0x84, 0xbe, 0x58, 0x86, 0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf,
    ];

    #[test]
    fn decodes_the_rfc_examples() {
        let mut decoder = Decoder::default();
        let first = decoder.decode(FIRST, false);
        assert!(!first.incomplete);
        assert_eq!(
            first.headers,
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
            ])
        );
        let second = decoder.decode(SECOND, false);
        assert!(!second.incomplete);
        assert_eq!(
            second.headers,
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com"),
                ("cache-control", "no-cache"),
            ])
        );
    }

    #[test]
    fn missing_history_leaves_gaps_but_no_wrong_headers() {
        // Joined after the first request: its table entry is unknown.
        let mut decoder = Decoder::default();
        let second = decoder.decode(SECOND, false);
        assert!(second.incomplete);
        assert_eq!(
            second.headers,
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                ("cache-control", "no-cache"),
            ])
        );
        // The entry added by that block is found again at the newest position.
        let again = decoder.decode(&[0xbe], false);
        assert_eq!(again.headers, pairs(&[("cache-control", "no-cache")]));
        assert!(!again.incomplete);
    }

    #[test]
    fn a_cut_block_forgets_the_table() {
        let mut decoder = Decoder::default();
        decoder.decode(FIRST, false);
        let cut = decoder.decode(&SECOND[..6], false);
        assert!(cut.incomplete);
        assert_eq!(cut.headers.len(), 4);
        assert!(decoder.decode(&[0xbe], false).headers.is_empty());
    }

    #[test]
    fn garbage_does_not_panic() {
        let mut decoder = Decoder::default();
        for len in 0..64u8 {
            let block: Vec<u8> = (0..len).map(|i| i.wrapping_mul(37) ^ 0xa5).collect();
            decoder.decode(&block, false);
        }
        assert!(decoder.decode(&[0xff; 12], false).incomplete);
    }
}
