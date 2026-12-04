//! `serve` subcommand composition and startup.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

use crate::config::{TomlConfigLoader, is_loopback_addr, load_and_resolve_config};
use crate::detect::{CanaryDetector, Detector};
use crate::evidence::{EvidenceDispatcher, EvidenceSink, JsonlFileSink, StdoutSink};
use crate::http_front::{HttpServer, ServerConfig};
use crate::lure::{DiagnosticPortalLure, Lure, PackLure, load_lure_pack};
use crate::stall::StallBudget;
use crate::visit::{VisitEngine, VisitParams};

pub(crate) fn execute(config_path: Option<&Path>, allow_non_local: bool) -> ExitCode {
    let loader = TomlConfigLoader;
    let resolved = match load_and_resolve_config(&loader, config_path, allow_non_local) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("configuration error: {err}");
            return ExitCode::from(1);
        }
    };

    if !is_loopback_addr(&resolved.settings.bind_addr) {
        eprintln!(
            "WARNING: non-loopback bind requested ({}). Ensure this decoy is isolated and authorized.",
            resolved.settings.socket_addr()
        );
    }

    let mut lures: Vec<Box<dyn Lure>> = Vec::new();
    for dir in &resolved.settings.pack_dirs {
        match load_lure_pack(dir) {
            Ok(pack) => {
                for warning in &pack.warnings {
                    eprintln!("pack warning ({}): {warning}", dir.display());
                }
                lures.push(Box::new(PackLure::new(pack)));
            }
            Err(err) => {
                eprintln!("lure pack error ({}): {err}", dir.display());
                return ExitCode::from(1);
            }
        }
    }
    lures.push(Box::new(DiagnosticPortalLure));

    let mut sinks: Vec<Arc<dyn EvidenceSink>> = Vec::new();
    if let Some(log_path) = &resolved.settings.evidence_log_path {
        match JsonlFileSink::open(
            log_path,
            resolved.settings.evidence_max_bytes,
            resolved.settings.evidence_rate_limit_per_min,
        ) {
            Ok(sink) => sinks.push(Arc::new(sink)),
            Err(err) => {
                eprintln!("evidence file error: {err}");
                return ExitCode::from(1);
            }
        }
    }
    if resolved.settings.evidence_stdout {
        sinks.push(Arc::new(StdoutSink::default()));
    }

    let evidence = Arc::new(EvidenceDispatcher::new(sinks));
    let detectors: Vec<Box<dyn Detector>> = vec![Box::new(CanaryDetector)];
    let stall_budget = StallBudget::new(
        resolved.settings.stall_delay_ms,
        resolved.settings.max_stall_ms,
        resolved.settings.max_stall_steps,
        resolved.settings.max_stalled_connections,
    );
    let params = VisitParams::new(
        resolved.canary.clone(),
        resolved.instance_id.clone(),
        stall_budget,
    )
    .with_contain(resolved.settings.contain);
    let engine = Arc::new(VisitEngine::new(params, lures, detectors, evidence));

    let server_cfg = ServerConfig::new(
        resolved.settings.socket_addr(),
        resolved.settings.max_connections,
    );
    let server = match HttpServer::bind(server_cfg, engine) {
        Ok(srv) => srv,
        Err(err) => {
            eprintln!("startup error: {err}");
            return ExitCode::from(1);
        }
    };

    println!(
        "veil-lure listening on http://{} (instance={}, canary_path={})",
        server.local_addr(),
        resolved.instance_id,
        resolved.canary.canary_path,
    );
    server.serve_forever();
    ExitCode::SUCCESS
}
