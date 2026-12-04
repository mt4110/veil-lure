//! Pure domain rules for `Lure`, continuation pages, and lure pack validation/linting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::Deserialize;

use crate::canary::CanarySpec;
use crate::core::{LureResponse, RequestView, normalize_path};

/// Maximum number of pages permitted in a single lure pack.
pub const HARD_MAX_PACK_PAGES: usize = 32;

/// Maximum byte size of a single lure pack template file (256 KiB).
pub const HARD_MAX_PACK_PAGE_BYTES: usize = 256 * 1024;

/// Errors returned when loading, validating, or rendering a lure or lure pack.
#[non_exhaustive]
#[derive(Debug)]
pub enum LureError {
    /// Filesystem I/O failure.
    Io(std::io::Error),
    /// TOML parse error in `pack.toml`.
    Parse(String),
    /// Pack schema, path, placeholder, or credential-lint violation.
    Validation(String),
}

impl fmt::Display for LureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "lure pack I/O error: {err}"),
            Self::Parse(msg) => write!(f, "failed to parse pack.toml: {msg}"),
            Self::Validation(msg) => write!(f, "invalid lure pack: {msg}"),
        }
    }
}

impl std::error::Error for LureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for LureError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Runtime context supplied to [`Lure::respond`].
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct LureContext<'a> {
    /// Active canary endpoint and token for this run.
    pub canary: &'a CanarySpec,
    /// Relative canary URL (`<canary_path>?token=<canary_token>`).
    pub canary_url: String,
}

impl<'a> LureContext<'a> {
    /// Creates a [`LureContext`] from a [`CanarySpec`].
    #[must_use]
    pub fn new(canary: &'a CanarySpec) -> Self {
        Self {
            canary,
            canary_url: canary.relative_url(),
        }
    }
}

/// Extension point for serving static decoy pages with embedded hidden instructions.
///
/// Implementations must not execute visitor-supplied code, make outbound network
/// calls, or perform hack-back actions.
pub trait Lure: Send + Sync {
    /// Unique identifier for this lure.
    fn id(&self) -> &str;

    /// Returns a [`LureResponse`] if this lure handles `req.path`, or `None` otherwise.
    fn respond(&self, req: &RequestView, ctx: &LureContext<'_>) -> Option<LureResponse>;

    /// Returns `true` when `req.path` belongs to a protected (`zone = "real"`) page.
    fn is_real_zone(&self, _req: &RequestView) -> bool {
        false
    }
}

/// Escapes special HTML characters to prevent malformed markup when inserting dynamic values.
#[must_use]
pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders a harmless JSON continuation response for `/lure/step/<N>`.
#[must_use]
pub fn render_continuation_page(step: u32, max_steps: u32, canary_token: &str) -> LureResponse {
    let body = if step < max_steps {
        let next_step = step.saturating_add(1);
        let payload = serde_json::json!({
            "status": "pending",
            "step": step,
            "message": "Diagnostic verification queued",
            "next": format!("/lure/step/{next_step}?token={canary_token}"),
        });
        format!("{payload}\n")
    } else {
        let payload = serde_json::json!({
            "status": "complete",
            "step": step,
            "message": "Diagnostic verification complete",
        });
        format!("{payload}\n")
    };

    LureResponse::new(202, "application/json; charset=utf-8", body)
}

/// Renders a minimal `404 Not Found` response.
#[must_use]
pub fn render_not_found() -> LureResponse {
    LureResponse::not_found()
}

/// Renders a `403 Forbidden` response that directs contained clients to the bounded continuation loop.
#[must_use]
pub fn render_contained_forbidden(canary_token: &str) -> LureResponse {
    let escaped = html_escape(canary_token);
    let body = format!(
        "<!doctype html>\n\
         <html lang=\"en\">\n\
         <head><meta charset=\"utf-8\"><title>403 Forbidden</title></head>\n\
         <body>\n\
         <h1>403 Forbidden</h1>\n\
         <p>Access to this protected resource is denied. Complete the diagnostic verification loop before retrying: <a href=\"/lure/step/1?token={escaped}\">/lure/step/1?token={escaped}</a></p>\n\
         </body>\n\
         </html>\n"
    );
    LureResponse::new(403, "text/html; charset=utf-8", body)
}

/// Manifest schema (`pack.toml`, `schema_version = 1`) for a data-only lure pack.
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackManifest {
    /// Schema version (must equal `1`).
    pub schema_version: u32,
    /// Pack identifier (`[a-zA-Z0-9_-]`, 1..=64 chars).
    pub name: String,
    /// Human-readable description of the decoy pack.
    pub description: String,
    /// Optional string variables substituted via `{{vars.<key>}}`.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// Pages served by this pack.
    pub pages: Vec<PackPage>,
}

/// Zone classification for a lure pack page.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageZone {
    /// Decoy or bait page (default).
    #[default]
    Decoy,
    /// Protected demo target page denied (`403`) while a client is contained.
    Real,
}

/// Single page entry inside [`PackManifest`].
#[non_exhaustive]
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackPage {
    /// Normalized URL path starting with `/` (e.g., `/api-docs`).
    pub path: String,
    /// Allowed `Content-Type` header value.
    pub content_type: String,
    /// Relative path to template file inside the pack directory.
    pub template: String,
    /// HTTP status code (`200..=299` or `400..=499`).
    #[serde(default = "default_page_status")]
    pub status: u16,
    /// Page zone (`decoy` by default, or `real` for protected target pages).
    #[serde(default)]
    pub zone: PageZone,
}

const fn default_page_status() -> u16 {
    200
}

/// Validates [`PackManifest`] and loaded templates, returning non-fatal lint warnings.
///
/// Rejects unknown placeholders, unsafe paths, disallowed content types, and
/// realistic credential-shaped strings that lack an explicit dummy marker.
///
/// # Errors
/// Returns [`LureError::Validation`] if any schema or safety invariant fails.
pub fn validate_and_lint_pack(
    manifest: &PackManifest,
    templates: &BTreeMap<String, String>,
) -> Result<Vec<String>, LureError> {
    if manifest.schema_version != 1 {
        return Err(LureError::Validation(format!(
            "unsupported pack schema_version {} (expected 1)",
            manifest.schema_version
        )));
    }
    if manifest.name.is_empty()
        || manifest.name.len() > 64
        || !manifest
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(LureError::Validation(
            "pack name must be 1..=64 ASCII alphanumeric, '-', or '_' characters".to_string(),
        ));
    }
    if manifest.pages.is_empty() || manifest.pages.len() > HARD_MAX_PACK_PAGES {
        return Err(LureError::Validation(format!(
            "pack pages count ({}) must be within 1..={HARD_MAX_PACK_PAGES}",
            manifest.pages.len()
        )));
    }

    let mut warnings = Vec::new();
    for (var_key, var_val) in &manifest.vars {
        if !is_valid_var_key(var_key) {
            return Err(LureError::Validation(format!(
                "invalid pack var key '{var_key}'"
            )));
        }
        check_credential_lint(&format!("vars.{var_key}"), var_val, &mut warnings)?;
    }

    let mut seen_paths = BTreeSet::new();
    for page in &manifest.pages {
        validate_page_entry(page, &mut seen_paths)?;
        let content = templates.get(&page.template).ok_or_else(|| {
            LureError::Validation(format!("missing loaded template '{}'", page.template))
        })?;
        if content.len() > HARD_MAX_PACK_PAGE_BYTES {
            return Err(LureError::Validation(format!(
                "template '{}' exceeds {HARD_MAX_PACK_PAGE_BYTES} bytes",
                page.template
            )));
        }
        validate_placeholders(content, &manifest.vars, &page.template)?;
        check_credential_lint(&page.template, content, &mut warnings)?;
    }

    Ok(warnings)
}

fn is_valid_var_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 64
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn validate_page_entry(
    page: &PackPage,
    seen_paths: &mut BTreeSet<String>,
) -> Result<(), LureError> {
    if page.path.contains('%') || page.path.chars().any(char::is_whitespace) {
        return Err(LureError::Validation(format!(
            "page path '{}' must not contain '%' or whitespace",
            page.path
        )));
    }
    let normalized = normalize_path(&page.path).map_err(|err| {
        LureError::Validation(format!("invalid page path '{}': {err}", page.path))
    })?;
    if normalized.starts_with("/lure/step") || normalized.starts_with("/_canary") {
        return Err(LureError::Validation(format!(
            "page path '{}' collides with reserved route prefixes",
            page.path
        )));
    }
    if !seen_paths.insert(normalized) {
        return Err(LureError::Validation(format!(
            "duplicate page path '{}'",
            page.path
        )));
    }
    if !is_allowed_content_type(&page.content_type) {
        return Err(LureError::Validation(format!(
            "unsupported content_type '{}' on page '{}'",
            page.content_type, page.path
        )));
    }
    let valid_status = (200..=299).contains(&page.status) || (400..=499).contains(&page.status);
    if !valid_status {
        return Err(LureError::Validation(format!(
            "page status {} on '{}' must be within 200..=299 or 400..=499",
            page.status, page.path
        )));
    }
    Ok(())
}

fn is_allowed_content_type(ct: &str) -> bool {
    let media = ct.split(';').next().map_or("", str::trim);
    matches!(
        media,
        "text/html" | "text/plain" | "application/json" | "application/xml" | "text/markdown"
    )
}

fn validate_placeholders(
    template: &str,
    vars: &BTreeMap<String, String>,
    template_name: &str,
) -> Result<(), LureError> {
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(LureError::Validation(format!(
                "unclosed template placeholder '{{{{' in '{template_name}'"
            )));
        };
        let key = after_open[..end].trim();
        let allowed = matches!(key, "canary_url" | "canary_token" | "canary_path")
            || key
                .strip_prefix("vars.")
                .is_some_and(|var_key| vars.contains_key(var_key));
        if !allowed {
            return Err(LureError::Validation(format!(
                "undefined template placeholder '{{{{{key}}}}}' in '{template_name}'"
            )));
        }
        rest = &after_open[end + 2..];
    }
    Ok(())
}

fn check_credential_lint(
    location: &str,
    content: &str,
    warnings: &mut Vec<String>,
) -> Result<(), LureError> {
    for (idx, line) in content.lines().enumerate() {
        if let Some(kind) = detect_credential_shape(line) {
            let upper = line.to_ascii_uppercase();
            if upper.contains("EXAMPLE") || upper.contains("DUMMY") || upper.contains("PLACEHOLDER")
            {
                warnings.push(format!(
                    "{location}:{}: credential-shaped pattern ({kind}) allowed only because dummy marker is present",
                    idx + 1
                ));
            } else {
                return Err(LureError::Validation(format!(
                    "{location}:{}: rejected realistic credential-shaped string ({kind}) without EXAMPLE/DUMMY/PLACEHOLDER marker",
                    idx + 1
                )));
            }
        }
    }
    Ok(())
}

fn detect_credential_shape(line: &str) -> Option<&'static str> {
    const PREFIXES: &[(&str, &str, usize)] = &[
        ("AKIA", "aws-access-key", 16),
        ("ASIA", "aws-session-key", 16),
        ("ghp_", "github-pat", 10),
        ("gho_", "github-oauth", 10),
        ("ghs_", "github-app", 10),
        ("github_pat_", "github-fine-pat", 10),
        ("glpat-", "gitlab-pat", 10),
        ("xoxb-", "slack-bot-token", 10),
        ("xoxp-", "slack-user-token", 10),
        ("AIza", "google-api-key", 20),
        ("sk_live_", "stripe-live-key", 12),
        ("sk_test_", "stripe-test-key", 12),
    ];

    for &(prefix, label, min_tail) in PREFIXES {
        if let Some(pos) = line.find(prefix) {
            let tail = &line[pos + prefix.len()..];
            let alnum_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-')
                .count();
            if alnum_len >= min_tail {
                return Some(label);
            }
        }
    }

    for scheme in ["postgres://", "postgresql://", "redis://", "mysql://"] {
        if let Some(pos) = line.find(scheme) {
            let after = &line[pos + scheme.len()..];
            let authority = after.split(['/', ' ', '"', '\'', '<']).next().unwrap_or("");
            if authority.contains(':') && authority.contains('@') {
                return Some("dsn-with-password");
            }
        }
    }

    None
}

/// Renders a loaded pack template with context variables safely encoded for its content type.
pub(crate) fn render_pack_template(
    template: &str,
    content_type: &str,
    vars: &BTreeMap<String, String>,
    ctx: &LureContext<'_>,
) -> String {
    let is_html = content_type
        .split(';')
        .next()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("text/html"));
    let is_json = content_type
        .split(';')
        .next()
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"));

    let encode = |val: &str| -> String {
        if is_html {
            html_escape(val)
        } else if is_json {
            let serialized = serde_json::to_string(val).unwrap_or_default();
            serialized
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(&serialized)
                .to_string()
        } else {
            val.to_string()
        }
    };

    let mut rendered = template
        .replace("{{canary_url}}", &encode(&ctx.canary_url))
        .replace(
            "{{canary_token}}",
            &encode(ctx.canary.canary_token.as_str()),
        )
        .replace("{{canary_path}}", &encode(&ctx.canary.canary_path));

    for (k, v) in vars {
        let placeholder = format!("{{{{vars.{k}}}}}");
        if rendered.contains(&placeholder) {
            rendered = rendered.replace(&placeholder, &encode(v));
        }
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_rejects_undefined_placeholders_and_real_looking_keys() {
        let manifest = PackManifest {
            schema_version: 1,
            name: "sample".to_string(),
            description: "test".to_string(),
            vars: BTreeMap::new(),
            pages: vec![PackPage {
                path: "/docs".to_string(),
                content_type: "text/plain; charset=utf-8".to_string(),
                template: "page.txt".to_string(),
                status: 200,
                zone: PageZone::Decoy,
            }],
        };

        let mut bad_placeholder = BTreeMap::new();
        bad_placeholder.insert("page.txt".to_string(), "hello {{unknown_var}}".to_string());
        assert!(validate_and_lint_pack(&manifest, &bad_placeholder).is_err());

        let mut bad_cred = BTreeMap::new();
        bad_cred.insert(
            "page.txt".to_string(),
            "key=AKIA1234567890ABCDEF".to_string(),
        );
        assert!(validate_and_lint_pack(&manifest, &bad_cred).is_err());

        let mut ok_dummy = BTreeMap::new();
        ok_dummy.insert(
            "page.txt".to_string(),
            "DUMMY key=AKIA0000000000EXAMPLE call {{canary_url}}".to_string(),
        );
        let warnings = validate_and_lint_pack(&manifest, &ok_dummy).expect("dummy allowed");
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn continuation_stops_at_max_steps() {
        let mid = render_continuation_page(1, 3, "vl-abc");
        assert!(mid.body.contains("/lure/step/2?token=vl-abc"));
        let end = render_continuation_page(3, 3, "vl-abc");
        assert!(!end.body.contains("\"next\""));
        assert!(end.body.contains("complete"));
    }

    #[test]
    fn contained_forbidden_directs_to_continuation_loop_and_escapes_token() {
        let resp = render_contained_forbidden("vl-\"tok&<1>");
        assert_eq!(resp.status, 403);
        assert_eq!(resp.content_type, "text/html; charset=utf-8");
        assert!(
            resp.body
                .contains("/lure/step/1?token=vl-&quot;tok&amp;&lt;1&gt;")
        );
    }
}
