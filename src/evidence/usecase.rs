//! Clock port, multi-sink dispatcher, and read-only log verification usecase.

use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use super::domain::{
    EvidenceEvent, EvidenceSink, SCHEMA_VERSION_V1, SinkError, VerifyLogReport,
    verify_json_line_with_warning,
};

/// Internal port abstracting wall-clock timestamps for deterministic tests.
pub(crate) trait Clock: Send + Sync {
    fn now_epoch_millis(&self) -> u128;
}

/// Production [`Clock`] using `std::time::SystemTime`.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SystemClock;

impl Clock for SystemClock {
    fn now_epoch_millis(&self) -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis())
    }
}

/// Dispatches evidence events to one or more local [`EvidenceSink`] targets
/// without aborting the server on sink errors.
pub struct EvidenceDispatcher {
    sinks: Vec<Arc<dyn EvidenceSink>>,
    failure_count: AtomicU64,
    dropped_rate_limit_count: AtomicU64,
}

impl EvidenceDispatcher {
    /// Creates an [`EvidenceDispatcher`] targeting the given local sinks.
    #[must_use]
    pub fn new(sinks: Vec<Arc<dyn EvidenceSink>>) -> Self {
        Self {
            sinks,
            failure_count: AtomicU64::new(0),
            dropped_rate_limit_count: AtomicU64::new(0),
        }
    }

    /// Dispatches `event` to all configured sinks, counting failures safely.
    pub fn record_all(&self, event: &EvidenceEvent) {
        for sink in &self.sinks {
            match sink.record(event) {
                Ok(()) => {}
                Err(SinkError::RateLimited) => {
                    self.dropped_rate_limit_count
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(_) => {
                    let count = self.failure_count.fetch_add(1, Ordering::Relaxed) + 1;
                    // Never print attacker-controlled fields to stderr.
                    if count == 1 || count.is_multiple_of(100) {
                        eprintln!(
                            "warning: local evidence sink failed ({count} total failures); server continues"
                        );
                    }
                }
            }
        }
    }

    /// Returns total non-rate-limit sink failures observed.
    #[must_use]
    pub fn failure_count(&self) -> u64 {
        self.failure_count.load(Ordering::Relaxed)
    }

    /// Returns total events skipped due to per-source rate limiting.
    #[must_use]
    pub fn dropped_rate_limit_count(&self) -> u64 {
        self.dropped_rate_limit_count.load(Ordering::Relaxed)
    }
}

/// Verifies an evidence JSONL file in read-only mode.
///
/// Checks that every line is valid UTF-8, free of unescaped control or Unicode
/// line-breaking characters, parses as JSON, and satisfies schema v1.
///
/// # Errors
/// Returns [`SinkError`] with line numbers on any I/O or validation failure.
pub fn verify_log_file(path: &Path) -> Result<VerifyLogReport, SinkError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(SinkError::Verification(
            "refusing to verify symbolic link log path".to_string(),
        ));
    }
    let file = File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut raw_line = Vec::new();
    let mut line_no = 0usize;
    let mut record_count = 0usize;
    let mut warnings = Vec::new();

    loop {
        raw_line.clear();
        let bytes = reader.read_until(b'\n', &mut raw_line)?;
        if bytes == 0 {
            break;
        }
        line_no += 1;

        while matches!(raw_line.last(), Some(b'\n' | b'\r')) {
            raw_line.pop();
        }
        let line_str = std::str::from_utf8(&raw_line).map_err(|_| {
            SinkError::Verification(format!("line {line_no}: invalid UTF-8 sequence"))
        })?;

        if let Some(warning) = verify_json_line_with_warning(line_str)
            .map_err(|err| SinkError::Verification(format!("line {line_no}: {err}")))?
        {
            warnings.push(format!("line {line_no}: {warning}"));
        }
        record_count += 1;
    }

    let mut report = VerifyLogReport::new(record_count, SCHEMA_VERSION_V1);
    report.warnings = warnings;
    Ok(report)
}
