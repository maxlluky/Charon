//! HTTP/1.x requests and responses, read from captured chunks.

use std::collections::VecDeque;

use httparse::Status;

use super::{Exchange, Updates};

const MAX_HEADERS: usize = 96;
/// A head larger than this is not waited for.
const MAX_HEAD: usize = 32 * 1024;
/// Requests remembered while their responses are outstanding.
const MAX_OPEN: usize = 16;

/// Whether data sent by a client begins like a request: a method in capital
/// letters, then a space.
pub fn looks_like_request(data: &[u8]) -> bool {
    let method = data.split(|b| *b == b' ').next().unwrap_or_default();
    (3..=10).contains(&method.len())
        && method.len() < data.len()
        && method.iter().all(u8::is_ascii_uppercase)
}

pub fn looks_like_response(data: &[u8]) -> bool {
    data.starts_with(b"HTTP/1.")
}

#[derive(Default)]
pub struct Flow {
    /// Requests in the order sent; the last one may still be sending its
    /// body.
    open: VecDeque<Exchange>,
    /// The beginning of a request head whose end has not been sent yet.
    request_head: Vec<u8>,
    response_head: Vec<u8>,
    /// The connection now carries something else, such as a WebSocket.
    pub upgraded: bool,
}

impl Flow {
    pub fn sent(&mut self, data: &[u8], total: usize, updates: &mut Updates) {
        let uncaptured = total.saturating_sub(data.len());
        if self.request_head.is_empty() && !looks_like_request(data) {
            // More of the last request's body.
            if let Some(exchange) = self.open.back_mut() {
                exchange.msg.body_size += total as u64;
                if exchange.add_body(data) {
                    updates.push(exchange);
                }
            }
            return;
        }

        self.request_head.extend_from_slice(data);
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut request = httparse::Request::new(&mut headers);
        match request.parse(&self.request_head) {
            Ok(Status::Complete(head_len)) => {
                let mut exchange = updates.begin();
                exchange.msg.version = format!("HTTP/1.{}", request.version.unwrap_or(1));
                exchange.msg.method = request.method.unwrap_or_default().to_owned();
                exchange.msg.path = request.path.unwrap_or_default().to_owned();
                exchange.msg.headers = pairs(request.headers);
                exchange.msg.host = header(&exchange.msg.headers, "host").to_owned();
                let body = &self.request_head[head_len..];
                exchange.msg.body_size = (body.len() + uncaptured) as u64;
                exchange.add_body(body);
                updates.push(&mut exchange);

                self.request_head.clear();
                if self.open.len() == MAX_OPEN {
                    self.open.pop_front();
                }
                self.open.push_back(exchange);
            }
            Ok(Status::Partial) if uncaptured == 0 && self.request_head.len() < MAX_HEAD => {}
            Ok(Status::Partial) | Err(_) => self.request_head.clear(),
        }
    }

    pub fn received(&mut self, data: &[u8], total: usize, updates: &mut Updates) {
        let uncaptured = total.saturating_sub(data.len());
        if self.response_head.is_empty() && !looks_like_response(data) {
            // More of the body of the response being received.
            if let Some(exchange) = self.open.front_mut().filter(|e| e.msg.status.is_some()) {
                exchange.msg.response_size += total as u64;
            }
            return;
        }

        self.response_head.extend_from_slice(data);
        let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
        let mut response = httparse::Response::new(&mut headers);
        match response.parse(&self.response_head) {
            Ok(Status::Complete(head_len)) => {
                let status = response.code.unwrap_or_default();
                let body = self.response_head.len() - head_len + uncaptured;
                let headers = pairs(response.headers);
                self.response_head.clear();
                if (100..200).contains(&status) && status != 101 {
                    return; // interim response; the real one follows
                }
                // The previous response is complete now.
                if self.open.front().is_some_and(|e| e.msg.status.is_some()) {
                    self.open.pop_front();
                }
                let Some(exchange) = self.open.front_mut() else {
                    return;
                };
                exchange.msg.status = Some(status);
                // The announced size, as the body may arrive unnoticed.
                exchange.msg.response_size = header(&headers, "content-length")
                    .parse()
                    .unwrap_or(body as u64);
                exchange.msg.response_headers = headers;
                updates.push(exchange);
                self.upgraded = status == 101;
            }
            Ok(Status::Partial) if uncaptured == 0 && self.response_head.len() < MAX_HEAD => {}
            Ok(Status::Partial) | Err(_) => self.response_head.clear(),
        }
    }
}

/// Headers with lower-case names, as HTTP/2 has them.
fn pairs(headers: &[httparse::Header]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|h| {
            (
                h.name.to_lowercase(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect()
}

pub(super) fn header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map_or("", |(_, v)| v.as_str())
}
