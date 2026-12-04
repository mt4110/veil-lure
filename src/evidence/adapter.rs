//! Local-only [`EvidenceSink`] implementations: `0600` JSONL file and stdout.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::domain::{EventKind, EvidenceEvent, EvidenceSink, SinkError};

const RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_RATE_TABLE_ENTRIES: usize = 4096;

struct FileState {
    file: File,
    current_bytes: u64,
    halted_at_limit: bool,
    rate_windows: HashMap<String, (Instant, u32)>,
}

/// Append-only local JSON Lines file sink opened once at startup with `0600` permissions.
#[derive(Debug)]
pub struct JsonlFileSink {
    max_bytes: u64,
    rate_limit_per_min: u32,
    state: Mutex<FileState>,
}

impl std::fmt::Debug for FileState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileState")
            .field("current_bytes", &self.current_bytes)
            .field("halted_at_limit", &self.halted_at_limit)
            .finish_non_exhaustive()
    }
}

impl JsonlFileSink {
    /// Opens (or creates with `0600` permissions on Unix) the target evidence file once.
    ///
    /// # Errors
    /// Returns [`SinkError`] if the path is a symlink or cannot be opened for append.
    pub fn open(path: &Path, max_bytes: u64, rate_limit_per_min: u32) -> Result<Self, SinkError> {
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(SinkError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "evidence_log_path must not be a symbolic link",
            )));
        }

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let mut opts = OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let file = opts.open(path)?;
        let current_bytes = file.metadata()?.len();

        Ok(Self {
            max_bytes,
            rate_limit_per_min: rate_limit_per_min.max(1),
            state: Mutex::new(FileState {
                file,
                current_bytes,
                halted_at_limit: false,
                rate_windows: HashMap::new(),
            }),
        })
    }
}

impl EvidenceSink for JsonlFileSink {
    fn record(&self, event: &EvidenceEvent) -> Result<(), SinkError> {
        let line = event.to_safe_json_line()?;
        let write_len = u64::try_from(line.len().saturating_add(1)).unwrap_or(u64::MAX);

        let mut guard = self
            .state
            .lock()
            .map_err(|_| io::Error::other("evidence sink lock poisoned"))?;

        let source_key = extract_source_ip(&event.remote_addr);
        let limit = match event.kind {
            EventKind::CanaryFollowed
            | EventKind::Contained
            | EventKind::Released
            | EventKind::DeniedReal => self.rate_limit_per_min,
            EventKind::CanaryMismatch => (self.rate_limit_per_min / 4).max(1),
        };
        if !allow_rate(&mut guard.rate_windows, &source_key, limit) {
            return Err(SinkError::RateLimited);
        }

        if guard.halted_at_limit || guard.current_bytes.saturating_add(write_len) > self.max_bytes {
            guard.halted_at_limit = true;
            return Err(SinkError::SizeLimitReached {
                max_bytes: self.max_bytes,
            });
        }

        writeln!(guard.file, "{line}")?;
        guard.file.flush()?;
        guard.current_bytes = guard.current_bytes.saturating_add(write_len);
        Ok(())
    }
}

fn extract_source_ip(remote_addr: &str) -> String {
    if let Ok(sock) = remote_addr.parse::<std::net::SocketAddr>() {
        return sock.ip().to_string();
    }
    remote_addr.to_string()
}

fn allow_rate(table: &mut HashMap<String, (Instant, u32)>, key: &str, limit: u32) -> bool {
    let now = Instant::now();
    if table.len() >= MAX_RATE_TABLE_ENTRIES {
        table.retain(|_, (started, _)| now.duration_since(*started) < RATE_WINDOW);
        if table.len() >= MAX_RATE_TABLE_ENTRIES {
            table.clear();
        }
    }

    match table.get_mut(key) {
        Some((started, count)) if now.duration_since(*started) < RATE_WINDOW => {
            if *count >= limit {
                return false;
            }
            *count += 1;
            true
        }
        _ => {
            table.insert(key.to_string(), (now, 1));
            true
        }
    }
}

/// Local [`EvidenceSink`] writing JSON Lines records to standard output.
#[derive(Debug, Default)]
pub struct StdoutSink {
    lock: Mutex<()>,
}

impl EvidenceSink for StdoutSink {
    fn record(&self, event: &EvidenceEvent) -> Result<(), SinkError> {
        let line = event.to_safe_json_line()?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| io::Error::other("stdout sink lock poisoned"))?;
        let mut out = io::stdout().lock();
        writeln!(out, "{line}")?;
        out.flush()?;
        Ok(())
    }
}
