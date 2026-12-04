//! Extracts the queried name and the addresses it resolved to from DNS
//! responses.

use std::net::IpAddr;

use hickory_proto::{
    op::{Message, MessageType},
    rr::RData,
};

pub fn parse_response(packet: &[u8]) -> Vec<(IpAddr, String)> {
    let Ok(message) = Message::from_vec(packet) else {
        return Vec::new();
    };
    if message.metadata.message_type != MessageType::Response {
        return Vec::new();
    }
    // Name the address after what was asked for, not after the end of a
    // CNAME chain.
    let Some(query) = message.queries.first() else {
        return Vec::new();
    };
    let name = query.name().to_utf8().to_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);

    message
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
            _ => None,
        })
        .map(|addr| (addr, name.to_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn parses_a_and_aaaa() {
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        msg.extend(b"\x07Example\x03org\x00\x00\x01\x00\x01");
        // CNAME, skipped
        msg.extend(b"\xc0\x0c\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x02\xc0\x0c");
        msg.extend(b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x5d\xb8\xd8\x22");
        msg.extend(b"\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10");
        msg.extend(Ipv6Addr::LOCALHOST.octets());

        assert_eq!(
            parse_response(&msg),
            vec![
                ("93.184.216.34".parse().unwrap(), "example.org".to_owned()),
                ("::1".parse().unwrap(), "example.org".to_owned()),
            ]
        );
    }

    #[test]
    fn ignores_queries_and_garbage() {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend(b"\x07example\x03org\x00\x00\x01\x00\x01");
        assert!(parse_response(&query).is_empty());
        assert!(parse_response(&[0xff; 7]).is_empty());
        assert!(parse_response(&[]).is_empty());
    }
}
