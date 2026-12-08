use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

pub const MAX_UPLOAD_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_VAULT_UPLOAD_BYTES: usize = 50 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_SMALL_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub body_reader: Option<BufReader<TcpStream>>,
    pub content_length: usize,
    pub body_too_large: bool,
    pub remote_ip: String,
}

impl HttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    pub fn query_param(&self, key: &str) -> Option<String> {
        parse_query(&self.query).remove(key)
    }

    pub fn json_body(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| Value::Object(Default::default()))
    }
}

pub fn read_request(stream: &mut TcpStream, remote: SocketAddr) -> std::io::Result<Option<HttpRequest>> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line)?;
    if n == 0 {
        return Ok(None);
    }

    let mut parts = request_line.trim_end_matches(&['\r', '\n'][..]).split_whitespace();
    let method = match parts.next() {
        Some(m) => m.to_string(),
        None => return Ok(None),
    };
    let raw_target = match parts.next() {
        Some(t) => t,
        None => return Ok(None),
    };

    let (path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (raw_target.to_string(), String::new()),
    };

    let mut headers = HashMap::new();
    let mut total_header_bytes = request_line.len();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line)?;
        if read == 0 {
            break;
        }
        total_header_bytes += read;
        if total_header_bytes > MAX_HEADER_BYTES {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);

    let is_vault_upload = method == "POST" && path == "/api/vault/upload";
    let max_body = if is_vault_upload {
        MAX_VAULT_UPLOAD_BYTES
    } else if path.starts_with("/api/drop/file") {
        MAX_UPLOAD_BYTES
    } else {
        MAX_SMALL_BODY_BYTES
    };

    let mut body = Vec::new();
    let mut body_reader = None;
    let mut body_too_large = false;
    if content_length > max_body {
        body_too_large = true;
    } else if content_length > 0 {
        if let Some(expect) = headers.get("expect") {
            if expect.eq_ignore_ascii_case("100-continue") {
                let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
                let _ = stream.flush();
            }
        }
        if is_vault_upload {
            let _ = reader.get_ref().set_read_timeout(Some(Duration::from_secs(120)));
            body_reader = Some(reader);
        } else {
            body.resize(content_length, 0);
            reader.read_exact(&mut body)?;
        }
    }

    Ok(Some(HttpRequest {
        method,
        path,
        query,
        headers,
        body,
        body_reader,
        content_length,
        body_too_large,
        remote_ip: remote.ip().to_string(),
    }))
}

pub fn stream_body_to_file(
    reader: &mut BufReader<TcpStream>,
    len: usize,
    path: &Path,
) -> std::io::Result<usize> {
    let mut file = File::create(path)?;
    let mut buf = [0u8; 65_536];
    let mut remaining = len;
    let mut written = 0usize;
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        let n = reader.read(&mut buf[..to_read])?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated upload body",
            ));
        }
        file.write_all(&buf[..n])?;
        remaining -= n;
        written += n;
    }
    file.flush()?;
    Ok(written)
}

pub fn write_file_response(
    stream: &mut TcpStream,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    path: &Path,
) -> std::io::Result<()> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
    let mut head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        content_type, len
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    std::io::copy(&mut file, stream)?;
    stream.flush()
}

pub fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        _ => "OK",
    }
}

pub fn write_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status,
        reason_phrase(status),
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

pub fn write_json<T: Serialize>(stream: &mut TcpStream, status: u16, val: &T) {
    let body = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    write_response(stream, status, "application/json", &[], &body);
}

pub fn write_html(stream: &mut TcpStream, html: &str) {
    write_response(stream, 200, "text/html; charset=utf-8", &[], html.as_bytes());
}

pub fn write_error(stream: &mut TcpStream, status: u16) {
    let msg = format!("{} {}\n", status, reason_phrase(status));
    write_response(stream, status, "text/plain; charset=utf-8", &[], msg.as_bytes());
}

pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_query(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (url_decode(k), url_decode(v)),
            None => (url_decode(pair), String::new()),
        };
        map.entry(k).or_insert(v);
    }
    map
}

/// Minimal pure-Rust HTTP/1.1 client for local AdGuard Home and Gotify webhooks.
pub fn http_json_request(url: &str, payload: Option<&Value>, timeout_secs: u64) -> Option<Value> {
    let rest = url.strip_prefix("http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port): (&str, u16) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().ok()?),
        None => (host_port, 80),
    };

    let timeout = Duration::from_secs(timeout_secs);
    let addr = (host, port).to_socket_addrs().ok()?.next()?;
    let mut stream = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let body_bytes = payload.map(|v| serde_json::to_vec(v).unwrap_or_default());
    let req = if let Some(ref b) = body_bytes {
        format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            path, host_port, b.len()
        )
    } else {
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            path, host_port
        )
    };

    stream.write_all(req.as_bytes()).ok()?;
    if let Some(ref b) = body_bytes {
        stream.write_all(b).ok()?;
    }
    stream.flush().ok()?;

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;

    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header_str = std::str::from_utf8(&raw[..sep]).ok()?;
    let status_line = header_str.lines().next()?;
    let status_code: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    if !(200..300).contains(&status_code) {
        return None;
    }

    let is_chunked = header_str.lines().skip(1).any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });

    let body_slice = &raw[sep + 4..];
    let decoded_body = if is_chunked {
        decode_chunked(body_slice)?
    } else {
        body_slice.to_vec()
    };

    let text = String::from_utf8_lossy(&decoded_body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(Value::Object(Default::default()));
    }
    serde_json::from_str(trimmed).ok()
}

fn decode_chunked(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = input.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&input[..crlf]).ok()?.trim();
        let size_hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_and_url_coding() {
        assert_eq!(url_encode("192.168.1.5"), "192.168.1.5");
        assert_eq!(url_encode("my file (1).png"), "my%20file%20%281%29.png");
        assert_eq!(url_decode("my%20file+name.txt"), "my file name.txt");
        let q = parse_query("ip=192.168.1.10&name=hello%20world.pdf");
        assert_eq!(q.get("ip").map(String::as_str), Some("192.168.1.10"));
        assert_eq!(q.get("name").map(String::as_str), Some("hello world.pdf"));
    }

    #[test]
    fn chunked_decoding() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(raw).unwrap(), b"Wikipedia");
    }
}
