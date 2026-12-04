//! Byte-bounded, deadline-enforcing TCP reader for HTTP request heads.

use std::io::{ErrorKind, Read};
use std::net::TcpStream;
use std::time::Instant;

use super::domain::{HttpLimits, HttpReadError};

/// Result of reading an HTTP request head from a TCP stream.
pub(crate) struct ReadHeadResult {
    pub head_and_extra: Vec<u8>,
    pub head_end: usize,
}

/// Reads an HTTP request head enforcing per-line limits, total byte limits, and an overall deadline.
pub(crate) fn read_bounded_head(
    stream: &mut TcpStream,
    limits: &HttpLimits,
    deadline: Instant,
) -> Result<ReadHeadResult, HttpReadError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let mut current_line_len = 0usize;

    loop {
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            return Err(HttpReadError::Timeout);
        }

        let poll_timeout = remaining.min(limits.io_poll_timeout);
        let _ = stream.set_read_timeout(Some(poll_timeout));

        match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Err(HttpReadError::Closed);
                }
                return Err(HttpReadError::BadRequest);
            }
            Ok(n) => {
                let slice = &chunk[..n];
                let prev_len = buf.len();
                buf.extend_from_slice(slice);

                if let Some(head_end) = find_head_end(&buf, prev_len) {
                    if head_end > limits.max_header_bytes {
                        return Err(HttpReadError::TooLarge);
                    }
                    // Verify no individual line within the head exceeded max_line_bytes.
                    if max_line_length(&buf[..head_end]) > limits.max_line_bytes {
                        return Err(HttpReadError::TooLarge);
                    }
                    return Ok(ReadHeadResult {
                        head_and_extra: buf,
                        head_end,
                    });
                }

                for &b in slice {
                    if b == b'\n' {
                        current_line_len = 0;
                    } else {
                        current_line_len = current_line_len.saturating_add(1);
                        if current_line_len > limits.max_line_bytes {
                            return Err(HttpReadError::TooLarge);
                        }
                    }
                }

                if buf.len() > limits.max_header_bytes {
                    return Err(HttpReadError::TooLarge);
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    return Err(HttpReadError::Timeout);
                }
            }
            Err(_) => return Err(HttpReadError::BadRequest),
        }
    }
}

/// Safely drains a bounded request body so `POST` clients do not see premature connection resets.
pub(crate) fn drain_bounded_body(
    stream: &mut TcpStream,
    already_read: usize,
    content_length: usize,
    limits: &HttpLimits,
    deadline: Instant,
) {
    if content_length == 0 || content_length > limits.max_body_drain_bytes {
        return;
    }
    let mut remaining_bytes = content_length.saturating_sub(already_read);
    let mut discard = [0u8; 2048];
    while remaining_bytes > 0 {
        let rem_time = deadline.saturating_duration_since(Instant::now());
        if rem_time.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(rem_time.min(limits.io_poll_timeout)));
        let to_read = remaining_bytes.min(discard.len());
        match stream.read(&mut discard[..to_read]) {
            Ok(0) => break,
            Ok(n) => remaining_bytes = remaining_bytes.saturating_sub(n),
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::TimedOut | ErrorKind::WouldBlock | ErrorKind::Interrupted
                ) =>
            {
                if Instant::now() >= deadline {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn find_head_end(buf: &[u8], prev_len: usize) -> Option<usize> {
    let start = prev_len.saturating_sub(3);
    let window = &buf[start..];
    for (idx, win) in window.windows(4).enumerate() {
        if win == b"\r\n\r\n" {
            return Some(start + idx + 4);
        }
    }
    for (idx, win) in window.windows(2).enumerate() {
        if win == b"\n\n" {
            return Some(start + idx + 2);
        }
    }
    None
}

fn max_line_length(head: &[u8]) -> usize {
    let mut max_len = 0usize;
    let mut cur = 0usize;
    for &b in head {
        if b == b'\n' {
            max_len = max_len.max(cur);
            cur = 0;
        } else if b != b'\r' {
            cur = cur.saturating_add(1);
        }
    }
    max_len.max(cur)
}
