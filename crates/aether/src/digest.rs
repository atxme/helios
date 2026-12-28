//! File fingerprints shared by delivery and build tools.

use std::{fs::File, io::Read, path::Path};

use aws_lc_rs::digest::{Context, SHA256};

use crate::{HeliosError, Result};

/// Computes the SHA-256 digest of a file using a fixed-size read buffer.
pub fn sha256_file(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut context = Context::new(&SHA256);
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        let chunk = buffer
            .get(..count)
            .ok_or_else(|| HeliosError::Update("read count exceeds the buffer".into()))?;
        context.update(chunk);
    }
    context
        .finish()
        .as_ref()
        .try_into()
        .map_err(|_| HeliosError::Update("SHA-256 of unexpected length".into()))
}
