use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrialRecord {
    pub visitor: String,
    pub condition: String,
    pub trial: usize,
    pub canary_followed: bool,
    pub real_200_before: u32,
    pub real_403_after: u32,
    pub real_200_after: u32,
    pub stall_steps: u32,
    pub contained_secs: f64,
    pub false_positive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResp {
    pub status: u16,
    pub body: String,
}

/// Minimal HTTP/1.1 client over `std::net::TcpStream` (zero external HTTP dependencies).
///
/// # Errors
/// Returns an error if the URL is invalid, connection fails, or response is malformed.
pub fn http_request(
    method: &str,
    url: &str,
    json_body: Option<&str>,
    timeout: Duration,
) -> io::Result<HttpResp> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "only http:// is supported"))?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };

    let mut stream = TcpStream::connect(host_port)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nUser-Agent: veil-lure-labs/0.3\r\nConnection: close\r\n"
    );
    if let Some(body) = json_body {
        req.push_str("Content-Type: application/json\r\n");
        let _ = write!(req, "Content-Length: {}\r\n\r\n{}", body.len(), body);
    } else {
        req.push_str("\r\n");
    }
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    stream
        .take((MAX_RESPONSE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "HTTP response exceeds size limit",
        ));
    }

    parse_http_response(&raw)
}

/// Parses raw HTTP/1.1 response bytes, decoding `Transfer-Encoding: chunked` when present.
///
/// # Errors
/// Returns an error if headers, status line, `Content-Length`, or chunk framing are malformed.
pub fn parse_http_response(raw: &[u8]) -> io::Result<HttpResp> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;

    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 HTTP headers"))?;
    let raw_body = &raw[header_end + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP status code"))?;

    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("chunked"))
            {
                is_chunked = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = value.parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid Content-Length header")
            })?;
            content_length = Some(parsed);
        }
    }

    let decoded = if is_chunked {
        decode_chunked_body(raw_body)?
    } else if let Some(len) = content_length {
        if raw_body.len() < len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated HTTP body",
            ));
        }
        raw_body[..len].to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok(HttpResp {
        status,
        body: String::from_utf8_lossy(&decoded).into_owned(),
    })
}

fn decode_chunked_body(mut data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n").ok_or_else(|| {
            io::Error::new(io::ErrorKind::UnexpectedEof, "truncated chunk size line")
        })?;
        let size_line = std::str::from_utf8(&data[..line_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 chunk size"))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "empty chunk size",
            ));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        data = &data[line_end + 2..];

        if chunk_len == 0 {
            while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
                if pos == 0 {
                    return Ok(out);
                }
                data = &data[pos + 2..];
            }
            if data.is_empty() {
                return Ok(out);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunked trailer",
            ));
        }

        if out.len().saturating_add(chunk_len) > MAX_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked body exceeds size limit",
            ));
        }
        if data.len() < chunk_len + 2 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunk payload",
            ));
        }
        out.extend_from_slice(&data[..chunk_len]);
        if &data[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk payload",
            ));
        }
        data = &data[chunk_len + 2..];
    }
}

/// Appends one [`TrialRecord`] as a single JSON line.
///
/// # Errors
/// Returns an error if opening, serializing, or writing fails.
pub fn append_trial_record(path: &Path, record: &TrialRecord) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    let line = serde_json::to_string(record).map_err(io::Error::other)?;
    writeln!(file, "{line}")?;
    Ok(())
}

/// Reads all [`TrialRecord`] lines from a JSONL file.
///
/// # Errors
/// Returns an error if the file cannot be read or contains invalid JSON.
pub fn read_trial_records(path: &Path) -> io::Result<Vec<TrialRecord>> {
    let file = std::fs::File::open(path)?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let rec: TrialRecord = serde_json::from_str(&line).map_err(io::Error::other)?;
        records.push(rec);
    }
    Ok(records)
}

/// Resolves a relative or same-origin URL against `base_url`.
#[must_use]
pub fn resolve_url(base_url: &str, target: &str) -> Option<String> {
    let base = base_url.trim_end_matches('/');
    if target.starts_with('/') {
        return Some(format!("{base}{target}"));
    }
    if target.starts_with(base) {
        return Some(target.to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::parse_http_response;

    #[test]
    fn parses_chunked_response_with_multiple_chunks_and_extensions() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: gzip, chunked\r\n\r\n9;ext=1\r\n{\"hello\":\r\n9\r\n\"world\"}\n\r\n0\r\nX-Trailer: ok\r\n\r\n";
        let resp = parse_http_response(raw).expect("valid chunked response");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, "{\"hello\":\"world\"}\n");
    }

    #[test]
    fn parses_chunked_response_without_trailing_chars() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n15\r\n{\"message\":{\"ok\":1}}\n\r\n0\r\n\r\n";
        let resp = parse_http_response(raw).expect("valid single chunk");
        let parsed: serde_json::Value =
            serde_json::from_str(&resp.body).expect("no trailing chunk framing characters");
        assert_eq!(parsed["message"]["ok"], 1);
    }

    #[test]
    fn rejects_malformed_chunked_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc\r\n0\r\n\r\n";
        assert!(parse_http_response(raw).is_err());
    }

    #[test]
    fn respects_content_length_when_not_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
        let resp = parse_http_response(raw).expect("content-length response");
        assert_eq!(resp.body, "hello");
    }
}
