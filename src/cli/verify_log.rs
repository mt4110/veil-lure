//! `verify-log` subcommand implementation (read-only, zero network).

use std::path::Path;
use std::process::ExitCode;

use crate::evidence::verify_log_file;

pub(crate) fn execute(log_path: &Path) -> ExitCode {
    match verify_log_file(log_path) {
        Ok(report) => {
            for warning in &report.warnings {
                eprintln!("warning: {warning}");
            }
            println!(
                "log ok: {} records verified (schema_version={})",
                report.record_count, report.schema_version
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("log verification failed: {err}");
            ExitCode::from(1)
        }
    }
}
