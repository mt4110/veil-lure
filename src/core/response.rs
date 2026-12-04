//! Response value object produced by decoy and visit usecases.

/// HTTP response payload produced by a decoy or continuation handler.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LureResponse {
    /// HTTP status code.
    pub status: u16,
    /// `Content-Type` header value.
    pub content_type: String,
    /// Response body text.
    pub body: String,
    /// When `true`, headers (including `Content-Length`) are sent without body bytes (`HEAD`).
    pub omit_body: bool,
}

impl LureResponse {
    /// Creates a standard response with a body.
    #[must_use]
    pub fn new(status: u16, content_type: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            status,
            content_type: content_type.into(),
            body: body.into(),
            omit_body: false,
        }
    }

    /// Returns a copy of this response configured to omit body bytes on write (`HEAD`).
    #[must_use]
    pub fn into_head_only(mut self) -> Self {
        self.omit_body = true;
        self
    }

    /// Creates a plain-text `404 Not Found` response.
    #[must_use]
    pub fn not_found() -> Self {
        Self::new(404, "text/plain; charset=utf-8", "Not Found\n")
    }

    /// Creates a plain-text `403 Forbidden` response.
    #[must_use]
    pub fn forbidden() -> Self {
        Self::new(403, "text/plain; charset=utf-8", "Forbidden\n")
    }
}
