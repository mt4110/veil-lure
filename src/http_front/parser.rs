//! `httparse`-backed HTTP/1.x request head parser producing [`RequestView`].

use crate::core::{PathError, RequestView, normalize_path};

use super::domain::{HttpLimits, HttpReadError};

const HEADER_ARRAY_CAP: usize = 65;

/// Parsed HTTP request metadata plus any declared `Content-Length`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRequest {
    /// Normalized request view forwarded to the visit usecase.
    pub view: RequestView,
    /// Declared `Content-Length` if present and valid.
    pub content_length: usize,
    /// Byte offset where the HTTP body begins (equals head length).
    pub body_offset: usize,
}

/// Parses raw HTTP/1.x head bytes using `httparse` and enforces method, version, and header bounds.
///
/// # Errors
/// Returns [`HttpReadError`] if syntax, method, version, or header counts violate limits.
pub fn parse_http_head(
    raw_head: &[u8],
    remote_addr: String,
    limits: &HttpLimits,
) -> Result<ParsedRequest, HttpReadError> {
    if raw_head.len() > limits.max_header_bytes {
        return Err(HttpReadError::TooLarge);
    }

    let mut headers = [httparse::EMPTY_HEADER; HEADER_ARRAY_CAP];
    let mut req = httparse::Request::new(&mut headers);
    let body_offset = match req.parse(raw_head) {
        Ok(httparse::Status::Complete(offset)) => offset,
        Err(httparse::Error::TooManyHeaders) => return Err(HttpReadError::TooManyHeaders),
        Ok(httparse::Status::Partial) | Err(_) => return Err(HttpReadError::BadRequest),
    };

    if req.headers.len() > limits.max_header_lines {
        return Err(HttpReadError::TooManyHeaders);
    }

    let version = req.version.ok_or(HttpReadError::BadRequest)?;
    if version > 1 {
        return Err(HttpReadError::BadRequest);
    }

    let method = req.method.ok_or(HttpReadError::BadRequest)?;
    if !matches!(method, "GET" | "HEAD" | "POST") {
        return Err(HttpReadError::MethodNotAllowed);
    }

    let raw_target = req.path.ok_or(HttpReadError::BadRequest)?;
    let (raw_path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (raw_target, None),
    };

    let path = match normalize_path(raw_path) {
        Ok(norm) => norm,
        Err(PathError::MissingLeadingSlash) => return Err(HttpReadError::BadRequest),
        // Traversal or unsafe segments resolve safely to an inert 404 path.
        Err(PathError::UnsafeSegment) => "/_invalid_path".to_string(),
    };

    let mut user_agent = None;
    let mut canary_header = None;
    let mut content_length = 0usize;

    for header in req.headers {
        if header.name.eq_ignore_ascii_case("user-agent") {
            user_agent = Some(String::from_utf8_lossy(header.value).into_owned());
        } else if header.name.eq_ignore_ascii_case("x-canary-token") {
            canary_header = Some(String::from_utf8_lossy(header.value).into_owned());
        } else if header.name.eq_ignore_ascii_case("content-length") {
            let val_str = std::str::from_utf8(header.value)
                .map_err(|_| HttpReadError::BadRequest)?
                .trim();
            content_length = val_str
                .parse::<usize>()
                .map_err(|_| HttpReadError::BadRequest)?;
        }
    }

    Ok(ParsedRequest {
        view: RequestView::new(method, path, query, user_agent, remote_addr, canary_header),
        content_length,
        body_offset,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_arbitrary_method_and_supports_non_utf8_headers() {
        let limits = HttpLimits::default();
        let bad_method = b"DELETE / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        assert_eq!(
            parse_http_head(bad_method, "127.0.0.1:1".to_string(), &limits),
            Err(HttpReadError::MethodNotAllowed)
        );

        let non_utf8_ua = b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: bot\xff\r\n\r\n";
        let parsed = parse_http_head(non_utf8_ua, "127.0.0.1:1".to_string(), &limits).unwrap();
        assert!(
            parsed
                .view
                .user_agent
                .as_deref()
                .unwrap()
                .starts_with("bot")
        );
    }

    #[test]
    fn rejects_more_than_64_headers_with_too_many_headers() {
        let limits = HttpLimits::default();
        let mut req = Vec::from(&b"GET / HTTP/1.1\r\nHost: localhost\r\n"[..]);
        for i in 0..64 {
            req.extend_from_slice(format!("X-H-{i}: 1\r\n").as_bytes());
        }
        req.extend_from_slice(b"\r\n");
        assert_eq!(
            parse_http_head(&req, "127.0.0.1:1".to_string(), &limits),
            Err(HttpReadError::TooManyHeaders)
        );
    }
}
