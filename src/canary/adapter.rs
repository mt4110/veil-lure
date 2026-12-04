//! OS entropy adapter for [`TokenSource`] and `0600` token file persistence.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use super::domain::{CanaryError, CanaryToken, TokenSource};

/// Cryptographically secure [`TokenSource`] backed by OS entropy via `getrandom`.
#[derive(Debug, Default, Clone, Copy)]
pub struct OsTokenSource;

impl TokenSource for OsTokenSource {
    fn random_hex(&self, num_bytes: usize) -> Result<String, CanaryError> {
        let mut buf = vec![0u8; num_bytes];
        getrandom::fill(&mut buf).map_err(|err| CanaryError::RandomSource(err.to_string()))?;
        let mut out = String::with_capacity(num_bytes * 2);
        for byte in buf {
            let _ = write!(out, "{byte:02x}");
        }
        Ok(out)
    }
}

/// Loads a canary token from `path` if it exists, or creates one with `0600` permissions.
///
/// # Errors
/// Returns [`CanaryError`] on I/O errors or if an existing token file holds an invalid token.
pub fn load_or_create_token_file(path: &Path) -> Result<CanaryToken, CanaryError> {
    load_or_create_token_file_with(path, &OsTokenSource)
}

pub(crate) fn load_or_create_token_file_with(
    path: &Path,
    rng: &dyn TokenSource,
) -> Result<CanaryToken, CanaryError> {
    if path.exists() {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(CanaryError::InvalidToken(
                "token_file must not be a symbolic link".to_string(),
            ));
        }
        let raw = fs::read_to_string(path)?;
        return CanaryToken::new(raw.trim().to_string());
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let token = rng.new_canary_token()?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    writeln!(file, "{}", token.as_str())?;
    file.flush()?;
    Ok(token)
}
