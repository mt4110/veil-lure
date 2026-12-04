//! Decoy content extension point, built-in diagnostic portal, and data-only lure packs.

pub(crate) mod adapter;
pub(crate) mod builtin;
pub(crate) mod domain;

pub use adapter::{LoadedLurePack, PackLure, load_lure_pack};
pub use builtin::DiagnosticPortalLure;
pub use domain::{
    HARD_MAX_PACK_PAGE_BYTES, HARD_MAX_PACK_PAGES, Lure, LureContext, LureError, PackManifest,
    PackPage, PageZone, html_escape, render_contained_forbidden, render_continuation_page,
    render_not_found, validate_and_lint_pack,
};
