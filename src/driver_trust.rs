//! Verify separately authorized provenance and two-person review for unsigned drivers.
use crate::manifest::Result;
use crate::verification::{protected, protected_path};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const LIMIT: u64 = 16384;

fn read(path: &Path, bundle: Option<&Path>, limit: u64) -> Result<Vec<u8>> {
    let path = if let Some(bundle) = bundle { protected(path, bundle, false)? } else { protected_path(path, false)? };
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > limit { return Err("invalid driver trust file size".into()); }
    let mut bytes = Vec::new();
    file.by_ref().take(limit + 1).read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if bytes.len() as u64 != metadata.len() { return Err("driver trust file changed".into()); }
    Ok(bytes)
}

fn hash(bytes: &[u8]) -> String { format!("{:x}", Sha256::digest(bytes)) }
fn hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn decode(value: &str) -> Result<Vec<u8>> {
    if value.len() % 2 != 0 || !hex(value, value.len()) { return Err("noncanonical hex".into()); }
    (0..value.len()).step_by(2).map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|e| e.to_string())).collect()
}
fn uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 || [8, 13, 18, 23].iter().any(|&i| bytes[i] != b'-') ||
        bytes.iter().enumerate().any(|(i, &b)| ![8, 13, 18, 23].contains(&i) && !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b))) { return false; }
    value == "00000000-0000-0000-0000-000000000000" || value == "ffffffff-ffff-ffff-ffff-ffffffffffff" ||
        ((b'1'..=b'8').contains(&bytes[14]) && b"89ab".contains(&bytes[19]))
}
fn number(value: &str, max: u64) -> Result<u64> {
    if value.is_empty() || value.len() > 1 && value.starts_with('0') || !value.bytes().all(|c| c.is_ascii_digit()) {
        return Err("invalid driver trust integer".into());
    }
    let value: u64 = value.parse().map_err(|_| "invalid driver trust integer")?;
    if value > max { return Err("driver trust integer out of range".into()); }
    Ok(value)
}
fn field<'a>(line: &'a str, name: &str) -> Result<&'a str> {
    let value = line.strip_prefix(name).and_then(|s| s.strip_prefix('=')).ok_or("invalid driver trust field order")?;
    if value.is_empty() { return Err("empty driver trust field".into()); }
    Ok(value)
}

#[derive(Clone)]
pub struct DriverTrust {
    policy: PathBuf,
    bundle: Option<PathBuf>,
    policy_sha256: String,
    driver_sha256: String,
}

impl DriverTrust {
    /// The policy is an administrator-owned input, never a field supplied by a driver bundle.
    pub fn load(policy: &Path, bundle: Option<&Path>, driver_sha256: &str) -> Result<Self> {
        if !hex(driver_sha256, 64) { return Err("invalid driver digest".into()); }
        let bytes = read(policy, bundle, LIMIT)?;
        let result = Self { policy: policy.into(), bundle: bundle.map(Path::to_owned), policy_sha256: hash(&bytes), driver_sha256: driver_sha256.into() };
        result.verify()?;
        Ok(result)
    }

    /// Reopen policy, evidence and both trust keys at the point of use.
    pub fn verify(&self) -> Result<()> {
        let policy = read(&self.policy, self.bundle.as_deref(), LIMIT)?;
        if hash(&policy) != self.policy_sha256 { return Err("driver trust policy changed".into()); }
        let text = std::str::from_utf8(&policy).map_err(|_| "invalid driver trust policy")?;
        if !text.ends_with('\n') || text.contains('\r') { return Err("invalid driver trust policy encoding".into()); }
        let lines: Vec<_> = text.lines().collect();
        if lines.len() != 14 || lines[0] != "WROS-DRIVER-TRUST-POLICY-1" { return Err("invalid driver trust policy".into()); }
        let names = ["document", "document_sha256", "operator_key", "issuer_key", "workspace_id", "project_id", "resource_id",
            "release_id", "operation_id", "policy_revision", "manifest_sha256", "driver_file_id", "driver_sha256"];
        let values: Vec<_> = names.iter().enumerate().map(|(i, name)| field(lines[i + 1], name)).collect::<Result<_>>()?;
        if !hex(values[1], 64) || !hex(values[10], 64) || !hex(values[12], 64) || values[12] != self.driver_sha256 ||
            [4, 5, 6, 7, 8, 11].iter().any(|&i| !uuid(values[i])) { return Err("invalid driver trust scope".into()); }
        number(values[9], 9_007_199_254_740_991)?;
        let document = read(Path::new(values[0]), self.bundle.as_deref(), LIMIT)?;
        if hash(&document) != values[1] { return Err("driver trust document changed".into()); }
        let operator = read(Path::new(values[2]), self.bundle.as_deref(), 32)?;
        let issuer = read(Path::new(values[3]), self.bundle.as_deref(), 32)?;
        let expected = [values[4], values[5], values[6], values[7], values[8], values[9], values[10], values[11], values[12]];
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "invalid system clock")?.as_secs();
        verify_document(&document, &operator, &issuer, &expected, now)
    }
}

fn verify_signature(key: &[u8], signature: &str, message: &[u8]) -> Result<()> {
    let key: [u8; 32] = key.try_into().map_err(|_| "invalid Ed25519 public key")?;
    let key = VerifyingKey::from_bytes(&key).map_err(|_| "invalid Ed25519 public key")?;
    let signature = Signature::from_slice(&decode(signature)?).map_err(|_| "invalid Ed25519 signature")?;
    key.verify_strict(message, &signature).map_err(|_| "driver trust signature rejected".into())
}

/// `expected` is the fixed local scope, not data supplied by the attestation.
pub fn verify_document(document: &[u8], operator: &[u8], issuer: &[u8], expected: &[&str; 9], now: u64) -> Result<()> {
    if document.len() > LIMIT as usize { return Err("driver trust document exceeds limit".into()); }
    let text = std::str::from_utf8(document).map_err(|_| "invalid driver trust document")?;
    if !text.ends_with('\n') || text.contains('\r') { return Err("invalid driver trust document encoding".into()); }
    let lines: Vec<_> = text.lines().collect();
    if lines.len() != 26 || lines[0] != "WROS-DRIVER-TRUST-1" || lines[1] != "WROS-DRIVER-SOURCE-1" {
        return Err("invalid driver trust document".into());
    }
    let names = ["workspace_id", "project_id", "resource_id", "release_id", "operation_id", "policy_revision", "manifest_sha256",
        "driver_file_id", "driver_sha256", "media_file_id", "media_sha256", "delivery_file_id", "delivery_sha256", "license_utf8_hex",
        "operator_key_sha256", "issued_at", "expires_at"];
    let values: Vec<_> = names.iter().enumerate().map(|(i, name)| field(lines[i + 2], name)).collect::<Result<_>>()?;
    if values[..9] != expected[..] || [0, 1, 2, 3, 4, 7, 9, 11].iter().any(|&i| !uuid(values[i])) ||
        [6, 8, 10, 12, 14].iter().any(|&i| !hex(values[i], 64)) || hash(operator) != values[14] ||
        values[7] == values[9] || values[7] == values[11] || values[9] == values[11] ||
        values[8] == values[10] || values[8] == values[12] || values[10] == values[12] { return Err("driver source scope differs".into()); }
    number(values[5], 9_007_199_254_740_991)?;
    let license = decode(values[13])?;
    let license = std::str::from_utf8(&license).map_err(|_| "invalid license")?;
    if license.is_empty() || license.chars().count() > 256 || license.chars().any(|c| (c as u32) < 32 || c == '\u{7f}') ||
        matches!(license.trim().to_ascii_uppercase().as_str(), "NOASSERTION" | "NONE") {
        return Err("invalid license".into());
    }
    let start = number(values[15], 4_102_444_800)?;
    let end = number(values[16], 4_102_444_800)?;
    let operator_signature = field(lines[19], "operator_signature")?;
    if !hex(operator_signature, 128) { return Err("invalid operator signature".into()); }
    let source = format!("{}\n", lines[1..19].join("\n"));
    verify_signature(operator, operator_signature, source.as_bytes())?;
    let mut actors = Vec::new();
    let mut operations = Vec::new();
    let mut times = Vec::new();
    for line in &lines[20..22] {
        let parts: Vec<_> = field(line, "approval")?.split('|').collect();
        if parts.len() != 3 || !uuid(parts[0]) || !uuid(parts[1]) { return Err("invalid driver approval".into()); }
        actors.push(parts[0]); operations.push(parts[1]); times.push(number(parts[2], 4_102_444_800)?);
    }
    let issuer_id = field(lines[22], "issuer_key_sha256")?;
    let issued = number(field(lines[23], "issued_at")?, 4_102_444_800)?;
    let expires = number(field(lines[24], "expires_at")?, 4_102_444_800)?;
    let signature = field(lines[25], "signature")?;
    if actors[0] >= actors[1] || operations[0] == operations[1] || start > issued || end <= start || expires <= issued || expires > end ||
        times.iter().any(|&time| time < start || time > issued) || now < issued || now >= expires ||
        !hex(issuer_id, 64) || hash(issuer) != issuer_id || !hex(signature, 128) {
        return Err("invalid or expired driver trust approval".into());
    }
    let signed = format!("{}\n", lines[..25].join("\n"));
    verify_signature(issuer, signature, signed.as_bytes())
}
