//! `veil-lure` is a local-first HTTP decoy server that records canary triggers
//! and safely stalls responses within hard bounds.
//!
//! # Stability Notice
//! Extension traits ([`lure::Lure`], [`detect::Detector`], [`evidence::EvidenceSink`])
//! and exported types are unstable until `1.0.0` and marked `#[non_exhaustive]`.
//!
//! # Architecture
//! Dependencies flow strictly inward (`adapter -> usecase -> domain -> core`),
//! keeping domain rules free of network and filesystem I/O.

pub mod canary;
pub mod cli;
pub mod config;
pub mod contain;
pub mod core;
pub mod detect;
pub mod evidence;
pub mod http_front;
pub mod lure;
pub mod stall;
pub mod visit;
