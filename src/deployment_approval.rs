//! Content-addressed consent for a single deploy configuration. Every input is
//! length-delimited; the caller rechecks the protected files before activation.
use super::*;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Default)]
pub(super) struct Approval {
    hash: Sha256,
    files: BTreeSet<PathBuf>,
}

impl Approval {
    pub fn field(&mut self, name: &str, value: &[u8]) {
        for bytes in [name.as_bytes(), value] {
            self.hash.update((bytes.len() as u64).to_le_bytes());
            self.hash.update(bytes);
        }
    }

    pub fn path(&mut self, role: &str, path: &Path) {
        self.field(role, path.as_os_str().as_encoded_bytes());
    }

    pub fn pin(&mut self, role: &str, path: PathBuf) {
        self.path(role, &path);
        self.files.insert(path);
    }

    pub fn digest(&self) -> Result<String> {
        let mut hash = self.hash.clone();
        for path in &self.files {
            let path = crate::verification::protected_path(path, false)?;
            let bytes = path.as_os_str().as_encoded_bytes();
            hash.update((bytes.len() as u64).to_le_bytes());
            hash.update(bytes);
            let file =
                File::open(&path).map_err(|e| format!("open approval input {path:?}: {e}"))?;
            let (digest, _, _) = sha256_file_fd(&file, Some(512 * 1024 * 1024))?;
            hash.update(digest.as_bytes());
        }
        Ok(format!("{:x}", hash.finalize()))
    }
}
