//! Per-attempt, harness-authorized SROS identity for an isolated simulation.
use crate::{manifest::Result, verification};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const ROOT: &str = "/run/wros/dds/app";
const AUTH: &str = "/run/wros/dds/authorization.json";
const KEY: &str = "/opt/wasmros/trust/scenario-harness.pub";
const DOMAIN: &str = "wros.scenario-dds-authorization.v1";
const FILES: [&str; 6] = ["cert.pem", "governance.p7s", "identity_ca.cert.pem", "key.pem", "permissions.p7s", "permissions_ca.cert.pem"];

#[derive(Clone)]
pub struct Context { pub run: String, pub attempt: String, pub generation: u64, pub job: String, pub candidate: String }
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Evidence {
    pub domain: u8,
    pub environment_sha256: String,
    pub authorization_sha256: String,
    pub policy_sha256: String,
    pub application_spki_sha256: String,
    pub application_certificate_sha256: String,
    pub identity_ca_spki_sha256: String,
    pub permissions_ca_spki_sha256: String,
    pub governance_sha256: String,
    pub permissions_sha256: String,
}
#[derive(Clone)]
pub struct Dds { context: Context, gid: u32, bundle: PathBuf, root: PathBuf, authorization: PathBuf, key: PathBuf,
    pub evidence: Evidence }
/// Exactly the authorized application's credentials, sealed before a worker
/// starts. The private key and its digest are never included in evidence.
pub(crate) struct CredentialSnapshot { pub files: Vec<(&'static str, verification::FrozenFile)> }
impl Dds {
    pub fn authorize(context: Context, gid: u32, bundle: &Path) -> Result<Self> {
        let candidate = Self { context, gid, bundle: bundle.into(), root: ROOT.into(), authorization: AUTH.into(), key: KEY.into(), evidence: Evidence::default() };
        let evidence = candidate.check()?;
        Ok(Self { evidence, ..candidate })
    }
    pub fn revalidate(&self) -> Result<()> {
        if self.check()? != self.evidence { return Err("simulation DDS authorization changed".into()); }
        Ok(())
    }
    pub(crate) fn snapshot(&self) -> Result<CredentialSnapshot> {
        self.revalidate()?;
        let base = self.root.join("enclaves/wros/application");
        let mut files = Vec::with_capacity(FILES.len());
        for name in FILES {
            let source = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(base.join(name)).map_err(|_| "simulation DDS credential unavailable")?;
            let info = source.metadata().map_err(|_| "simulation DDS credential unavailable")?;
            if !info.is_file() || info.uid() != 0 || info.gid() != self.gid || info.mode() & 0o7777 != 0o640 ||
                info.nlink() != 1 || info.len() == 0 || info.len() > 1_048_576 {
                return Err("invalid simulation DDS credential".into());
            }
            let frozen = verification::FrozenFile::copy(source, 1_048_576, None)?;
            let frozen = verification::FrozenFile(crate::supervisor::retained(frozen.0)?);
            let size = frozen.0.metadata().map_err(|_| "simulation DDS snapshot unavailable")?.len();
            if size == 0 || size > 1_048_576 { return Err("invalid simulation DDS snapshot".into()); }
            if name != "key.pem" {
                let mut bytes = vec![0; size as usize];
                frozen.0.read_exact_at(&mut bytes, 0).map_err(|_| "simulation DDS snapshot unavailable")?;
                let correct = match name {
                    "cert.pem" => spki_digest(&bytes)? == self.evidence.application_spki_sha256 &&
                        format!("{:x}", Sha256::digest(&bytes)) == self.evidence.application_certificate_sha256,
                    "identity_ca.cert.pem" => spki_digest(&bytes)? == self.evidence.identity_ca_spki_sha256,
                    "permissions_ca.cert.pem" => spki_digest(&bytes)? == self.evidence.permissions_ca_spki_sha256,
                    "governance.p7s" => format!("{:x}", Sha256::digest(&bytes)) == self.evidence.governance_sha256,
                    "permissions.p7s" => format!("{:x}", Sha256::digest(&bytes)) == self.evidence.permissions_sha256,
                    _ => false,
                };
                if !correct { return Err("simulation DDS snapshot differs from authorization".into()); }
            }
            files.push((name, frozen));
        }
        // Detect replacement of the signed authorization and tree during the
        // copy. TLS/RMW additionally must reject a private key that does not
        // match the admitted certificate before reporting a working session.
        self.revalidate()?;
        Ok(CredentialSnapshot { files })
    }
    fn check(&self) -> Result<Evidence> {
        let auth_path = verification::protected(&self.authorization, &self.bundle, false)?;
        let info = fs::symlink_metadata(&auth_path).map_err(|_| "simulation DDS authorization unavailable")?;
        if info.uid() != 0 || info.mode() & 0o7777 != 0o400 || info.len() == 0 || info.len() > 16384 {
            return Err("invalid simulation DDS authorization file".into());
        }
        let bytes = fs::read(auth_path).map_err(|_| "simulation DDS authorization unavailable")?;
        let fields = parse_canonical(&bytes)?;
        let get = |name: &str| fields.get(name).map(String::as_str).ok_or_else(|| format!("missing simulation DDS field {name}"));
        let names = ["applicationSpkiSha256", "attemptId", "candidateSha256", "domainId", "enclave", "expiresAt", "governanceSha256",
            "identityCaSpkiSha256", "jobSha256", "leaseGeneration", "permissionsCaSpkiSha256", "permissionsSha256", "policySha256", "runId", "schema", "signature"];
        if fields.len() != names.len() || names.iter().any(|name| !fields.contains_key(*name)) { return Err("invalid simulation DDS fields".into()); }
        let expected_domain = u8::from_str_radix(&self.context.attempt[..2], 16).map_err(|_| "invalid simulation attempt")? % 100 + 1;
        if get("schema")? != DOMAIN || get("runId")? != self.context.run || get("attemptId")? != self.context.attempt ||
            get("jobSha256")? != self.context.job || get("candidateSha256")? != self.context.candidate ||
            get("leaseGeneration")? != self.context.generation.to_string() || get("domainId")? != expected_domain.to_string() ||
            get("enclave")? != "/wros/application" { return Err("simulation DDS scope differs".into()); }
        for name in ["applicationSpkiSha256", "candidateSha256", "governanceSha256", "identityCaSpkiSha256", "jobSha256",
            "permissionsCaSpkiSha256", "permissionsSha256", "policySha256"] {
            if !hex(get(name)?, 64) { return Err("invalid simulation DDS digest".into()); }
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "invalid system clock")?.as_secs();
        let expires = expiration(get("expiresAt")?)?;
        if expires <= now || expires > now.saturating_add(1800) { return Err("simulation DDS authorization expired or exceeds its time limit".into()); }
        let key_path = verification::protected(&self.key, &self.bundle, false)?;
        let key = fs::read(key_path).map_err(|_| "simulation DDS trust unavailable")?;
        let key: [u8;32] = key.as_slice().try_into().map_err(|_| "invalid simulation harness key")?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| "invalid simulation harness key")?;
        let sig = decode_hex(get("signature")?, 128)?;
        let signature = Signature::from_slice(&sig).map_err(|_| "invalid simulation DDS signature")?;
        let mut body = fields.clone(); body.remove("signature");
        let signed = format!("{DOMAIN}\n{}", encode(&body));
        key.verify_strict(signed.as_bytes(), &signature).map_err(|_| "simulation DDS signature rejected")?;
        validate_tree(self.gid, &self.bundle, &self.root)?;
        let base = self.root.join("enclaves/wros/application");
        let mut certificate_sha256 = String::new();
        for (file, field) in [("cert.pem", "applicationSpkiSha256"), ("identity_ca.cert.pem", "identityCaSpkiSha256"),
            ("permissions_ca.cert.pem", "permissionsCaSpkiSha256")] {
            let bytes = read_bounded(&base.join(file), 65536)?;
            if spki_digest(&bytes)? != get(field)? { return Err("simulation DDS certificate differs from authorization".into()); }
            if file == "cert.pem" { certificate_sha256 = format!("{:x}", Sha256::digest(&bytes)); }
        }
        for (file, field) in [("governance.p7s", "governanceSha256"), ("permissions.p7s", "permissionsSha256")] {
            if format!("{:x}", Sha256::digest(read_bounded(&base.join(file), 1_048_576)?)) != get(field)? {
                return Err("simulation DDS policy differs from authorization".into());
            }
        }
        let environment = format!("{{\"domainId\":{},\"enabled\":true,\"enclave\":\"/wros/application\",\"keystore\":\"/run/wros/dds/app\",\"policySha256\":\"{}\",\"securityEnable\":\"true\",\"strategy\":\"Enforce\"}}", expected_domain, get("policySha256")?);
        Ok(Evidence { domain: expected_domain, environment_sha256: format!("{:x}", Sha256::digest(environment.as_bytes())),
            authorization_sha256: format!("{:x}", Sha256::digest(&bytes)), policy_sha256: get("policySha256")?.into(),
            application_spki_sha256: get("applicationSpkiSha256")?.into(), application_certificate_sha256: certificate_sha256,
            identity_ca_spki_sha256: get("identityCaSpkiSha256")?.into(), permissions_ca_spki_sha256: get("permissionsCaSpkiSha256")?.into(),
            governance_sha256: get("governanceSha256")?.into(), permissions_sha256: get("permissionsSha256")?.into() })
    }
}
fn hex(value: &str, length: usize) -> bool { value.len() == length && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) }
fn decode_hex(value: &str, length: usize) -> Result<Vec<u8>> {
    if !hex(value, length) { return Err("invalid simulation DDS signature".into()); }
    (0..length).step_by(2).map(|i| u8::from_str_radix(&value[i..i+2], 16).map_err(|_| "invalid simulation DDS signature".into())).collect()
}
fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let info = fs::symlink_metadata(path).map_err(|_| "simulation DDS file unavailable")?;
    if !info.is_file() || info.len() == 0 || info.len() > max { return Err("invalid simulation DDS file".into()); }
    fs::read(path).map_err(|_| "simulation DDS file unavailable".into())
}
fn validate_tree(gid: u32, bundle: &Path, path: &Path) -> Result<()> {
    let root = verification::protected(path, bundle, true)?;
    let mut path = root;
    for component in ["enclaves", "wros", "application"] {
        let info = fs::symlink_metadata(&path).map_err(|_| "simulation DDS directory unavailable")?;
        if !info.is_dir() || info.uid() != 0 || info.gid() != gid || info.mode() & 0o7777 != 0o750 { return Err("invalid simulation DDS directory ownership".into()); }
        let names = fs::read_dir(&path).map_err(|_| "simulation DDS directory unavailable")?
            .map(|item| item.map(|entry| entry.file_name())).collect::<std::result::Result<Vec<_>, _>>().map_err(|_| "simulation DDS directory unavailable")?;
        if names.len() != 1 || names[0] != component { return Err("simulation DDS tree has unexpected identities".into()); }
        path.push(component);
    }
    let info = fs::symlink_metadata(&path).map_err(|_| "simulation DDS enclave unavailable")?;
    if !info.is_dir() || info.uid() != 0 || info.gid() != gid || info.mode() & 0o7777 != 0o750 { return Err("invalid simulation DDS enclave ownership".into()); }
    let names: BTreeSet<_> = fs::read_dir(&path).map_err(|_| "simulation DDS enclave unavailable")?
        .map(|item| item.map(|entry| entry.file_name())).collect::<std::result::Result<_, _>>().map_err(|_| "simulation DDS enclave unavailable")?;
    if names != FILES.iter().map(std::ffi::OsString::from).collect() { return Err("simulation DDS enclave must contain exactly its six files".into()); }
    for file in FILES {
        let info = fs::symlink_metadata(path.join(file)).map_err(|_| "simulation DDS file unavailable")?;
        if !info.is_file() || info.uid() != 0 || info.gid() != gid || info.mode() & 0o7777 != 0o640 || info.nlink() != 1 || info.len() == 0 || info.len() > 1_048_576 {
            return Err("invalid simulation DDS file ownership".into());
        }
    }
    Ok(())
}
fn parse_canonical(bytes: &[u8]) -> Result<BTreeMap<String, String>> {
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid simulation DDS JSON")?;
    let body = text.strip_prefix('{').and_then(|v| v.strip_suffix('}')).ok_or("invalid simulation DDS JSON")?;
    let mut fields = BTreeMap::new();
    for field in body.split(',') {
        let (name, value) = field.split_once(':').ok_or("invalid simulation DDS JSON")?;
        let name = name.strip_prefix('"').and_then(|v| v.strip_suffix('"')).ok_or("invalid simulation DDS JSON")?;
        let value = if name == "domainId" || name == "leaseGeneration" { value } else {
            value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).ok_or("invalid simulation DDS JSON")?
        };
        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric()) || value.is_empty() ||
            !value.bytes().all(|c| c.is_ascii_alphanumeric() || b"-:./".contains(&c)) || fields.insert(name.into(), value.into()).is_some() {
            return Err("invalid simulation DDS JSON".into());
        }
    }
    if encode(&fields).as_bytes() != bytes { return Err("simulation DDS JSON is not canonical".into()); }
    Ok(fields)
}
fn encode(fields: &BTreeMap<String, String>) -> String {
    let parts = fields.iter().map(|(key, value)| if key == "domainId" || key == "leaseGeneration" {
        format!("\"{key}\":{value}")
    } else { format!("\"{key}\":\"{value}\"") }).collect::<Vec<_>>();
    format!("{{{}}}", parts.join(","))
}
fn expiration(value: &str) -> Result<u64> {
    let b = value.as_bytes();
    if !(b.len() == 20 || b.len() == 24 && b[19] == b'.' && b[20..23].iter().all(u8::is_ascii_digit)) ||
        b.last() != Some(&b'Z') || [4, 7].iter().any(|&i| b[i] != b'-') || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return Err("invalid simulation DDS expiry".into());
    }
    let number = |a: usize, end: usize| -> Result<i32> { value[a..end].parse().map_err(|_| "invalid simulation DDS expiry".into()) };
    let year = number(0,4)?; let month = number(5,7)?; let day = number(8,10)?;
    let hour = number(11,13)?; let minute = number(14,16)?; let second = number(17,19)?;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = year - 1900; tm.tm_mon = month - 1; tm.tm_mday = day; tm.tm_hour = hour; tm.tm_min = minute; tm.tm_sec = second;
    let seconds = unsafe { libc::timegm(&mut tm) };
    if seconds < 0 || tm.tm_year != year - 1900 || tm.tm_mon != month - 1 || tm.tm_mday != day || tm.tm_hour != hour || tm.tm_min != minute || tm.tm_sec != second {
        return Err("invalid simulation DDS expiry".into());
    }
    Ok(seconds as u64)
}
fn spki_digest(pem: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(pem).map_err(|_| "invalid simulation DDS certificate")?;
    let body = text.strip_prefix("-----BEGIN CERTIFICATE-----").and_then(|v| v.split_once("-----END CERTIFICATE-----"))
        .ok_or("invalid simulation DDS certificate")?;
    if !body.1.trim().is_empty() { return Err("invalid simulation DDS certificate".into()); }
    let encoded: Vec<u8> = body.0.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    if encoded.is_empty() || encoded.len() % 4 != 0 { return Err("invalid simulation DDS certificate".into()); }
    let digit = |c: u8| -> Result<u8> { match c { b'A'..=b'Z' => Ok(c-b'A'), b'a'..=b'z' => Ok(c-b'a'+26), b'0'..=b'9' => Ok(c-b'0'+52), b'+' => Ok(62), b'/' => Ok(63), _ => Err("invalid certificate base64".into()) } };
    let mut der = Vec::new();
    for (i, chunk) in encoded.chunks_exact(4).enumerate() {
        let last = i + 1 == encoded.len()/4;
        let a = digit(chunk[0])?; let b = digit(chunk[1])?;
        let c = if chunk[2] == b'=' { if !last || chunk[3] != b'=' || b & 15 != 0 { return Err("invalid certificate base64".into()); } 0 } else { digit(chunk[2])? };
        let d = if chunk[3] == b'=' { if !last || chunk[2] != b'=' && c & 3 != 0 { return Err("invalid certificate base64".into()); } 0 } else { if chunk[2] == b'=' { return Err("invalid certificate base64".into()); } digit(chunk[3])? };
        der.push((a << 2) | (b >> 4)); if chunk[2] != b'=' { der.push((b << 4) | (c >> 2)); } if chunk[3] != b'=' { der.push((c << 6) | d); }
    }
    let (_, outer_start, outer_end, next) = tlv(&der, 0)?;
    if next != der.len() || der[0] != 0x30 { return Err("invalid simulation DDS certificate DER".into()); }
    let (tag, tbs_start, tbs_end, _) = tlv(&der, outer_start)?;
    if tag != 0x30 || tbs_end > outer_end { return Err("invalid simulation DDS certificate DER".into()); }
    let mut pos = tbs_start;
    if der.get(pos) == Some(&0xa0) { pos = tlv(&der, pos)?.3; }
    for _ in 0..5 { pos = tlv(&der, pos)?.3; if pos > tbs_end { return Err("invalid simulation DDS certificate DER".into()); } }
    let start = pos; let (tag, _, _, end) = tlv(&der, pos)?;
    if tag != 0x30 || end > tbs_end { return Err("invalid simulation DDS public key".into()); }
    Ok(format!("{:x}", Sha256::digest(&der[start..end])))
}
fn tlv(bytes: &[u8], start: usize) -> Result<(u8, usize, usize, usize)> {
    let tag = *bytes.get(start).ok_or("invalid DER")?;
    let first = *bytes.get(start+1).ok_or("invalid DER")?; let mut pos = start+2;
    let len = if first & 0x80 == 0 { usize::from(first) } else {
        let count = usize::from(first & 0x7f); if count == 0 || count > 4 || bytes.get(pos) == Some(&0) { return Err("invalid DER length".into()); }
        let mut n = 0usize; for _ in 0..count { n = n.checked_mul(256).and_then(|v| v.checked_add(usize::from(*bytes.get(pos)?))).ok_or("invalid DER length")?; pos += 1; }
        if n < 128 { return Err("noncanonical DER length".into()); } n
    };
    let end = pos.checked_add(len).ok_or("invalid DER length")?;
    if end > bytes.len() { return Err("truncated DER".into()); }
    Ok((tag, pos, end, end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn certificate_public_key_identity_uses_the_exact_spki_der() {
        let pem = b"-----BEGIN CERTIFICATE-----\nMBYwFAIBAQIBAQIBAQIBAQIBATADAgEH\n-----END CERTIFICATE-----\n";
        assert_eq!(spki_digest(pem).unwrap(), "eceda61045db145d209debf0d245e44b5b1cc52e3c04266aa2a486fdb6a2b285");
        assert!(spki_digest(b"-----BEGIN CERTIFICATE-----\nMBYwFAIBAQIBAQIBAQIBAQIBATADAgE!\n-----END CERTIFICATE-----\n").is_err());
        assert!(spki_digest(b"-----BEGIN CERTIFICATE-----\nMA==\n-----END CERTIFICATE-----\n").is_err());
    }
    #[test]
    fn authorization_requires_unique_canonical_fields_and_valid_calendar_dates() {
        assert!(parse_canonical(br#"{"domainId":2,"leaseGeneration":1,"schema":"wros.scenario-dds-authorization.v1"}"#).is_ok());
        assert!(parse_canonical(br#"{"schema":"x","domainId":2}"#).is_err());
        assert!(parse_canonical(br#"{"schema":"x","schema":"x"}"#).is_err());
        assert!(parse_canonical(br#"{"schema":"x\ny"}"#).is_err());
        assert!(expiration("2026-02-29T00:00:00.000Z").is_err());
        assert!(expiration("2028-02-29T00:00:00.000Z").is_ok());
    }
    #[test]
    #[ignore = "requires a root-owned isolated fixture"]
    fn harness_scope_and_each_authorized_file_are_rechecked() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let dir = std::env::temp_dir().join(format!("wros-dds-authorization-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup { fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); } }
        let _cleanup = Cleanup(dir.clone());
        let root = dir.join("app"); let enclave = root.join("enclaves/wros/application");
        fs::create_dir_all(&enclave).unwrap();
        for path in [&root, &root.join("enclaves"), &root.join("enclaves/wros"), &enclave] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o750)).unwrap();
        }
        let cert = b"-----BEGIN CERTIFICATE-----\nMBYwFAIBAQIBAQIBAQIBAQIBATADAgEH\n-----END CERTIFICATE-----\n";
        for name in FILES {
            let bytes: &[u8] = if name.ends_with(".cert.pem") || name == "cert.pem" { cert } else { b"fixture" };
            fs::write(enclave.join(name), bytes).unwrap(); fs::set_permissions(enclave.join(name), fs::Permissions::from_mode(0o640)).unwrap();
        }
        let key = SigningKey::from_bytes(&[7;32]); let key_path = dir.join("harness.pub");
        fs::write(&key_path, key.verifying_key().to_bytes()).unwrap(); fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400)).unwrap();
        let context = Context { run: "4f5e3d2c-1234-4def-89ab-001122334455".into(), attempt: "12345678-1234-4def-89ab-001122334455".into(),
            generation: 1, job: "a".repeat(64), candidate: "b".repeat(64) };
        let when = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() + 60).try_into().unwrap();
        let mut time: libc::tm = unsafe { std::mem::zeroed() };
        assert!(!unsafe { libc::gmtime_r(&when, &mut time) }.is_null());
        let expires = format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z", time.tm_year+1900,time.tm_mon+1,time.tm_mday,time.tm_hour,time.tm_min,time.tm_sec);
        let cert_sha = spki_digest(cert).unwrap(); let cms_sha = format!("{:x}", Sha256::digest(b"fixture"));
        let mut fields: BTreeMap<String, String> = [
            ("schema", DOMAIN.to_string()), ("runId", context.run.clone()), ("attemptId", context.attempt.clone()),
            ("leaseGeneration", "1".into()), ("jobSha256", context.job.clone()), ("candidateSha256", context.candidate.clone()),
            ("policySha256", "c".repeat(64)), ("domainId", "19".into()), ("enclave", "/wros/application".into()),
            ("identityCaSpkiSha256", cert_sha.clone()), ("permissionsCaSpkiSha256", cert_sha.clone()), ("applicationSpkiSha256", cert_sha),
            ("permissionsSha256", cms_sha.clone()), ("governanceSha256", cms_sha), ("expiresAt", expires),
        ].into_iter().map(|(k,v)| (k.into(),v)).collect();
        let signed = format!("{DOMAIN}\n{}", encode(&fields));
        let signature = key.sign(signed.as_bytes()).to_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
        fields.insert("signature".into(), signature);
        let authorization = dir.join("authorization.json"); fs::write(&authorization, encode(&fields)).unwrap();
        fs::set_permissions(&authorization, fs::Permissions::from_mode(0o400)).unwrap();
        let candidate = Dds { context: context.clone(), gid: unsafe { libc::getegid() }, bundle: dir.join("unrelated-bundle"),
            root: root.clone(), authorization, key: key_path, evidence: Evidence::default() };
        let evidence = candidate.check().unwrap();
        assert_eq!(evidence.authorization_sha256, format!("{:x}", Sha256::digest(encode(&fields).as_bytes())));
        assert_eq!(evidence.application_certificate_sha256, format!("{:x}", Sha256::digest(cert)));
        let pinned = Dds { evidence, ..candidate.clone() }; assert!(pinned.revalidate().is_ok());
        let snapshot = pinned.snapshot().unwrap();
        assert_eq!(snapshot.files.len(), 6);
        let frozen = &snapshot.files.iter().find(|(name, _)| *name == "permissions.p7s").unwrap().1.0;
        fs::write(enclave.join("permissions.p7s"), b"tamper!").unwrap();
        assert_eq!(crate::receipt::hash_frozen(frozen).unwrap(), format!("{:x}", Sha256::digest(b"fixture")));
        assert!(pinned.snapshot().is_err());
        fs::write(enclave.join("permissions.p7s"), b"fixture").unwrap();
        fields.remove("signature");
        fields.insert("expiresAt".into(), fields["expiresAt"].replace(".000Z", "Z"));
        let signature = key.sign(format!("{DOMAIN}\n{}", encode(&fields)).as_bytes()).to_bytes().iter().map(|byte| format!("{byte:02x}")).collect();
        fields.insert("signature".into(), signature);
        fs::write(&candidate.authorization, encode(&fields)).unwrap();
        assert!(candidate.check().is_ok());
        assert!(pinned.revalidate().is_err(), "a newly signed replacement must not change the active authorization");
        fs::write(enclave.join("permissions.p7s"), b"tamper!").unwrap();
        assert!(candidate.check().is_err());
        fs::write(enclave.join("permissions.p7s"), b"fixture").unwrap();
        fs::write(enclave.join("observer.key"), b"unexpected").unwrap();
        assert!(candidate.check().is_err());
        fs::remove_file(enclave.join("observer.key")).unwrap();
        let mut wrong = candidate.clone(); wrong.context.job = "d".repeat(64);
        assert!(wrong.check().is_err());
    }
}
