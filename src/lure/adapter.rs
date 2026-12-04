//! Filesystem adapter for loading data-only lure packs (`pack.toml` + templates).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path};

use crate::core::{LureResponse, RequestView, normalize_path};

use super::domain::{
    HARD_MAX_PACK_PAGE_BYTES, Lure, LureContext, LureError, PackManifest, PageZone,
    render_pack_template, validate_and_lint_pack,
};

const MAX_MANIFEST_BYTES: usize = 64 * 1024;

/// Validated, in-memory representation of a loaded lure pack.
#[non_exhaustive]
#[derive(Debug, Clone)]
pub struct LoadedLurePack {
    /// Parsed and validated manifest.
    pub manifest: PackManifest,
    /// Non-fatal lint warnings emitted during validation.
    pub warnings: Vec<String>,
    templates: BTreeMap<String, String>,
}

/// [`Lure`] implementation backed by a loaded [`LoadedLurePack`].
#[derive(Debug, Clone)]
pub struct PackLure {
    pack: LoadedLurePack,
    pages_by_path: BTreeMap<String, usize>,
}

impl PackLure {
    /// Wraps a validated [`LoadedLurePack`] as a [`Lure`].
    #[must_use]
    pub fn new(pack: LoadedLurePack) -> Self {
        let mut pages_by_path = BTreeMap::new();
        for (idx, page) in pack.manifest.pages.iter().enumerate() {
            if let Ok(norm) = normalize_path(&page.path) {
                pages_by_path.insert(norm, idx);
            }
        }
        Self {
            pack,
            pages_by_path,
        }
    }

    /// Returns non-fatal lint warnings produced when loading this pack.
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.pack.warnings
    }
}

impl Lure for PackLure {
    fn id(&self) -> &str {
        &self.pack.manifest.name
    }

    fn respond(&self, req: &RequestView, ctx: &LureContext<'_>) -> Option<LureResponse> {
        let idx = *self.pages_by_path.get(&req.path)?;
        let page = self.pack.manifest.pages.get(idx)?;
        let template = self.pack.templates.get(&page.template)?;
        let body =
            render_pack_template(template, &page.content_type, &self.pack.manifest.vars, ctx);
        Some(LureResponse::new(
            page.status,
            page.content_type.clone(),
            body,
        ))
    }

    fn is_real_zone(&self, req: &RequestView) -> bool {
        let Some(&idx) = self.pages_by_path.get(&req.path) else {
            return false;
        };
        self.pack
            .manifest
            .pages
            .get(idx)
            .is_some_and(|page| page.zone == PageZone::Real)
    }
}

/// Loads and validates a lure pack directory containing `pack.toml` and its templates.
///
/// # Errors
/// Returns [`LureError`] on I/O, TOML parsing, path traversal, or lint failures.
pub fn load_lure_pack(pack_dir: &Path) -> Result<LoadedLurePack, LureError> {
    let canonical_root = fs::canonicalize(pack_dir)?;
    let manifest_path = canonical_root.join("pack.toml");
    let raw_manifest = read_bounded_utf8(&manifest_path, MAX_MANIFEST_BYTES, "pack.toml")?;
    let manifest: PackManifest =
        toml::from_str(&raw_manifest).map_err(|err| LureError::Parse(err.to_string()))?;

    let mut templates = BTreeMap::new();
    for page in &manifest.pages {
        if templates.contains_key(&page.template) {
            continue;
        }
        let rel = Path::new(&page.template);
        if rel.is_absolute() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
            return Err(LureError::Validation(format!(
                "template path '{}' must be a simple relative path inside pack directory",
                page.template
            )));
        }
        let candidate = canonical_root.join(rel);
        let canonical_template = fs::canonicalize(&candidate).map_err(|err| {
            LureError::Validation(format!(
                "cannot resolve template '{}': {err}",
                page.template
            ))
        })?;
        if !canonical_template.starts_with(&canonical_root) {
            return Err(LureError::Validation(format!(
                "template path '{}' escapes pack directory",
                page.template
            )));
        }
        let content = read_bounded_utf8(
            &canonical_template,
            HARD_MAX_PACK_PAGE_BYTES,
            &page.template,
        )?;
        templates.insert(page.template.clone(), content);
    }

    let warnings = validate_and_lint_pack(&manifest, &templates)?;
    Ok(LoadedLurePack {
        manifest,
        warnings,
        templates,
    })
}

fn read_bounded_utf8(path: &Path, max_bytes: usize, label: &str) -> Result<String, LureError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(LureError::Validation(format!(
            "'{label}' must not be a symbolic link"
        )));
    }
    let file = File::open(path)?;
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(LureError::Validation(format!(
            "'{label}' exceeds {max_bytes} byte limit"
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| LureError::Validation(format!("'{label}' is not valid UTF-8")))
}
