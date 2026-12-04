//! Fixed-header HTTP/1.1 response writer (CRLF-injection safe).

use std::io::{self, Write};
use std::net::TcpStream;

use crate::core::LureResponse;

const fn status_reason(status: u16) -> &'static str {
    match status {
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

pub(crate) fn write_http_response(
    stream: &mut TcpStream,
    response: &LureResponse,
) -> io::Result<()> {
    let safe_ct = if response
        .content_type
        .chars()
        .any(|c| c == '\r' || c == '\n' || c.is_control())
    {
        "text/plain; charset=utf-8"
    } else {
        response.content_type.as_str()
    };

    let header = format!(
        "HTTP/1.1 {} {}\r\n\
         Content-Type: {safe_ct}\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\r\n",
        response.status,
        status_reason(response.status),
        response.body.len()
    );

    stream.write_all(header.as_bytes())?;
    if !response.omit_body {
        stream.write_all(response.body.as_bytes())?;
    }
    stream.flush()
}
