//! First-stage offline WSEA admission on the exact reviewed Wasm bytes.
use crate::manifest::{local_file, DriverArtifact, Result};
use crate::verdict::Signature;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use crate::manifest::libraries::MAX_IMAGE_BYTES as MAX_MODULE;

/// Check the operator-supplied roots and the binary before executing any code.
/// Paths of submitted modules are never accepted as the verifier or policy store.
pub fn protected(path: &Path, bundle: &Path, directory: bool) -> Result<PathBuf> {
    let real = protected_path(path, directory)?;
    if real.starts_with(bundle) {
        return Err(format!("expected a protected path outside the bundle: {path:?}"));
    }
    Ok(real)
}

/// Detect unmapped host-root ownership (`overflowuid`) inside an unprivileged
/// user namespace when neither `0` nor `overflowuid` is mapped and the caller
/// has no write permission on the ancestor directory.
fn unmapped_host_root_uid(euid: u32) -> Option<u32> {
    let overflow: u32 = fs::read_to_string("/proc/sys/kernel/overflowuid")
        .ok()?
        .trim()
        .parse()
        .ok()?;
    if overflow == 0 || overflow == euid {
        return None;
    }
    let map = fs::read_to_string("/proc/self/uid_map").ok()?;
    let mut lines = 0usize;
    for line in map.lines() {
        let mut cols = line.split_whitespace();
        let Some(inside_raw) = cols.next() else {
            continue;
        };
        let inside: u32 = inside_raw.parse().ok()?;
        let _outside: u32 = cols.next()?.parse().ok()?;
        let count: u32 = cols.next()?.parse().ok()?;
        let end = inside.saturating_add(count);
        if (inside..end).contains(&0) || (inside..end).contains(&overflow) {
            return None;
        }
        lines += 1;
    }
    (lines > 0).then_some(overflow)
}

/// Check a locally configured path whose caller does not consume a bundle.
pub(crate) fn protected_path(path: &Path, directory: bool) -> Result<PathBuf> {
    let real = path.canonicalize().map_err(|e| e.to_string())?;
    if !path.is_absolute() || real != path {
        return Err(format!("expected a protected absolute path: {path:?}"));
    }
    let uid = unsafe { libc::geteuid() };
    let unmapped_root = unmapped_host_root_uid(uid);
    for ancestor in real.ancestors() {
        let info = fs::symlink_metadata(ancestor).map_err(|e| e.to_string())?;
        let sticky =
            ancestor != real && info.is_dir() && info.uid() == 0 && info.mode() & 0o1000 != 0;
        let unmapped_ok = if unmapped_root == Some(info.uid()) && (info.mode() & 0o1022) == 0 {
            let c_path =
                std::ffi::CString::new(ancestor.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
            unsafe { libc::faccessat(libc::AT_FDCWD, c_path.as_ptr(), libc::W_OK, libc::AT_EACCESS) != 0 }
        } else {
            false
        };
        if !(info.uid() == 0 || info.uid() == uid || unmapped_ok)
            || (info.mode() & 0o022 != 0 && !sticky)
        {
            return Err(format!("untrusted permissions or owner: {ancestor:?}"));
        }
    }
    let info = fs::metadata(&real).map_err(|e| e.to_string())?;
    if directory && !info.is_dir() || !directory && (!info.is_file() || info.nlink() != 1) {
        return Err(format!("unexpected protected file type: {real:?}"));
    }
    Ok(real)
}

pub fn policy(root: &Path, relative: &Path, bundle: &Path) -> Result<PathBuf> {
    let root = protected(root, bundle, true)?;
    let file = root.join(relative);
    if !file.starts_with(&root) {
        return Err("policy escaped its protected root".into());
    }
    protected(&file, bundle, false)
}

/// Resolve the protected CA file independently of the writable rollback store.
pub fn policy_trust_root(policy: &Path, bundle: &Path) -> Result<PathBuf> {
    let text = crate::manifest::xml_contents(crate::manifest::open_regular(policy, crate::manifest::MAX_XML)?)?;
    let mut fields = text.lines().filter_map(|line| line.strip_prefix("trust_root="));
    let path = fields.next().ok_or("missing WSEA trust root")?;
    if fields.next().is_some() { return Err("duplicate WSEA trust root".into()); }
    protected(Path::new(path), bundle, false)
}

/// Privileged admission and the unprivileged VM keep independent anti-rollback
/// stores. Only state_dir may differ; signature algorithms, trust and all module
/// authorization rules must be byte-for-byte identical. VM's protected-path
/// verifier continues to reopen this administrator-owned policy itself.
pub fn equivalent_vm_policy(primary: &Path, secondary: &Path) -> Result<()> {
    fn rules(path: &Path) -> Result<(Vec<String>, String)> {
        let text = crate::manifest::xml_contents(File::open(path).map_err(|e| e.to_string())?)?;
        let mut rules = Vec::new();
        let mut state = None;
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("state_dir=") {
                if !value.starts_with('/') || state.replace(value.to_owned()).is_some() {
                    return Err("invalid policy state directory".into());
                }
            } else {
                rules.push(line.to_owned());
            }
        }
        Ok((rules, state.ok_or("missing policy state directory")?))
    }
    let (a, sa) = rules(primary)?;
    let (b, sb) = rules(secondary)?;
    if a != b || sa == sb {
        return Err(
            "VM policy must preserve all trust rules and use a separate state directory".into(),
        );
    }
    Ok(())
}

struct Snapshot(PathBuf);
impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn create_snapshot(scratch: &Path, mut input: File, digest: &str, suffix: &str) -> Result<Snapshot> {
    let mut random = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|e| e.to_string())?;
    let path = scratch.join(format!("image-{:032x}.{suffix}", u128::from_le_bytes(random)));
    let mut copy = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| e.to_string())?;
    let snapshot = Snapshot(path);
    let info = input.metadata().map_err(|e| e.to_string())?;
    if !info.is_file() || info.len() > MAX_MODULE {
        return Err("invalid module type or size".into());
    }
    let mut total = 0u64;
    let mut hash = crate::fast_sha256::FastSha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = input.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > MAX_MODULE {
            return Err("module exceeds the verification limit".into());
        }
        hash.update(&buf[..n]);
        copy.write_all(&buf[..n]).map_err(|e| e.to_string())?;
    }
    if hash.finalize_hex() != digest {
        return Err("module snapshot digest mismatch".into());
    }
    Ok(snapshot)
}

/// Verify the bytes copied into a private directory, with bounded size and time.
/// Success is an observation during preflight. Execution still requires VM verification.
pub fn verify(
    verifier: &Path,
    scratch: &Path,
    bundle: &Path,
    module: File,
    digest: &str,
    trust: &Path,
) -> Result<Signature> {
    Ok(admit(verifier, scratch, bundle, module, digest, trust)?.signature)
}

/// Sealed bytes are inherited by the VM. Neither source replacement after review
/// nor a writable input descriptor can change the image between admission and exec.
pub struct FrozenFile(pub File);
impl FrozenFile {
    pub fn copy(mut source: File, limit: u64, expected: Option<&str>) -> Result<Self> {
        Self::copy_with(&mut source, limit, expected, false)
    }

    #[cfg(feature = "scenario-isolated")]
    pub(crate) fn executable(source: File, limit: u64, expected: &str) -> Result<Self> {
        Self::copy_with(source, limit, Some(expected), true)
    }

    fn copy_with(mut source: impl Read, limit: u64, expected: Option<&str>, elf: bool) -> Result<Self> {
        let name = std::ffi::CString::new("wros-admitted").unwrap();
        let mut flags = libc::MFD_ALLOW_SEALING | libc::MFD_CLOEXEC;
        if elf {
            flags |= libc::MFD_EXEC;
        }
        let fd = unsafe {
            libc::memfd_create(name.as_ptr(), flags)
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut target = unsafe { File::from_raw_fd(fd) };
        let mut hash = crate::fast_sha256::FastSha256::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = source.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .ok_or("snapshot size overflow")?;
            if total > limit {
                return Err("snapshot exceeds byte budget".into());
            }
            hash.update(&buf[..n]);
            target.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        }
        if expected.is_some_and(|e| e != hash.finalize_hex()) {
            return Err("immutable snapshot digest mismatch".into());
        }
        let mut seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        if elf {
            if unsafe { libc::fchmod(fd, 0o555) } != 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            seals |= libc::F_SEAL_EXEC;
        }
        if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        if elf {
            target = File::open(format!("/proc/self/fd/{fd}")).map_err(|e| e.to_string())?;
            target = crate::supervisor::retained(target)?;
        }
        Ok(Self(target))
    }
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }
}

/// Read the exact declared module for a non-executing review without granting
/// authority. The signature verifier remains required for deployment.
pub fn snapshot_for_review(file: File, expected: &str) -> Result<FrozenFile> {
    FrozenFile::copy(file, MAX_MODULE, Some(expected))
}
pub struct Admission {
    pub module: FrozenFile,
    pub signature: Signature,
}

pub fn admit(
    verifier: &Path,
    scratch: &Path,
    bundle: &Path,
    module: File,
    digest: &str,
    trust: &Path,
) -> Result<Admission> {
    admit_image(verifier, scratch, bundle, module, digest, trust, None)
}

/// The named form additionally requires the trusted CLI's authenticated WSEA
/// identity receipt. Exit success alone can describe a different authorized
/// publisher/module pair when a policy contains multiple rules.
pub fn admit_image(
    verifier: &Path,
    scratch: &Path,
    bundle: &Path,
    module: File,
    digest: &str,
    trust: &Path,
    expected_id: Option<&str>,
) -> Result<Admission> {
    let verifier = protected(verifier, bundle, false)?;
    let trust = protected(trust, bundle, false)?;
    let scratch = private_scratch(scratch, bundle)?;
    let snapshot = create_snapshot(&scratch, module, digest, "wasm")?;
    let signature = check_signature(&verifier, &snapshot.0, &trust, bundle, expected_id)?;
    let module = FrozenFile::copy(
        File::open(&snapshot.0).map_err(|e| e.to_string())?,
        MAX_MODULE,
        Some(digest),
    )?;
    Ok(Admission { module, signature })
}

fn private_scratch(scratch: &Path, bundle: &Path) -> Result<PathBuf> {
    let scratch = protected(scratch, bundle, true)?;
    let info = fs::metadata(&scratch).map_err(|e| e.to_string())?;
    if info.mode() & 0o777 != 0o700 || info.uid() != unsafe { libc::geteuid() } {
        return Err(
            "verification scratch must be a private directory owned by the operator".into(),
        );
    }
    Ok(scratch)
}

/// Check the same appended CMS envelope used by the VM's native verifier,
/// using its offline command. This path does not load or execute the ELF.
pub fn verify_driver(
    verifier: &Path,
    scratch: &Path,
    bundle: &Path,
    directory: &File,
    policies: &Path,
    driver: &DriverArtifact,
) -> Result<Signature> {
    let verifier = protected(verifier, bundle, false)?;
    let signer = driver.elf_signer.as_ref().ok_or("missing ELF signer policy")?;
    let signer = policy(policies, signer, bundle)?;
    let scratch = private_scratch(scratch, bundle)?;
    let snapshot = create_snapshot(
        &scratch,
        local_file(directory, &driver.file)?,
        &driver.digest,
        "elf",
    )?;
    let mut cmd = Command::new(verifier);
    cmd.arg("--verify-elf-driver")
        .arg(&driver.kind)
        .arg(&snapshot.0)
        .arg(signer);
    verify_with(cmd, elf_outcome, true)
}

fn elf_outcome(status: ExitStatus, reason: &[u8]) -> Option<Signature> {
    match (status.code(), reason) {
        (Some(2), b"ELF verification: driver has no Linux appended module signature\n") => Some(Signature::Unsigned),
        (Some(3), b"ELF verification: driver signature invalid or signer is not the host-pinned certificate\n") => Some(Signature::Invalid),
        _ => None,
    }
}

pub fn verify_elf_path(
    verifier: &Path,
    signer: &Path,
    kind: &str,
    elf_path: &Path,
) -> Result<Signature> {
    let mut cmd = Command::new(verifier);
    cmd.arg("--verify-elf-driver")
        .arg(kind)
        .arg(elf_path)
        .arg(signer);
    verify_with(cmd, elf_outcome, false)
}

pub fn verify_elf_stream(
    verifier: &Path,
    signer: &Path,
    kind: &str,
    file: File,
    expected_digest: Option<&str>,
) -> Result<Signature> {
    let image = FrozenFile::copy_with(file, 512 * 1024 * 1024, expected_digest, false)?;
    let image = FrozenFile(crate::supervisor::retained(image.0)?);
    let image_fd = image.0.as_raw_fd();
    let mut cmd = Command::new(verifier);
    cmd.arg("--verify-elf-driver")
        .arg(kind)
        .arg(image.path())
        .arg(signer);
    unsafe {
        cmd.pre_exec(move || {
            if libc::fcntl(image_fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    verify_with(cmd, elf_outcome, false)
}

/// Exact launch bytes and the trusted verifier selected during initial admission.
pub struct NativeAdmission {
    pub(crate) image: FrozenFile,
    verifier: File,
    signer: PathBuf,
    signer_digest: String,
    bundle: PathBuf,
    verdict: Signature,
    trust: Option<crate::driver_trust::DriverTrust>,
}

impl NativeAdmission {
    pub fn prepare(
        verifier: &Path,
        bundle: &Path,
        directory: &File,
        policies: &Path,
        driver: &DriverArtifact,
        exception: Option<Signature>,
        trust: Option<crate::driver_trust::DriverTrust>,
    ) -> Result<Self> {
        if driver.kind != "executable" {
            return Err("native launch requires an ELF executable".into());
        }
        let path = protected(verifier, bundle, false)?;
        let verifier = crate::supervisor::retained(File::open(path).map_err(|e| e.to_string())?)?;
        let signer = policy(policies, driver.elf_signer.as_ref().ok_or("missing ELF signer policy")?, bundle)?;
        let signer_digest = crate::manifest::sha256(crate::manifest::open_regular(&signer, crate::manifest::MAX_XML)?)?;
        let image = FrozenFile::copy_with(local_file(directory, &driver.file)?, MAX_MODULE, Some(&driver.digest), true)?;
        if trust.is_some() && exception.is_some() { return Err("driver trust and signature waiver cannot be combined".into()); }
        let mut admitted = Self { image, verifier, signer, signer_digest, bundle: bundle.into(), verdict: Signature::Verified, trust };
        let verdict = admitted.verify(true)?;
        if admitted.trust.is_some() && verdict != Signature::Unsigned {
            return Err("driver trust applies only to a confirmed unsigned image".into());
        }
        if verdict != Signature::Verified && exception != Some(verdict) && !(verdict == Signature::Unsigned && admitted.trust.is_some()) {
            return Err(format!("{verdict:?} ELF signature rejected for {:?}", driver.id));
        }
        if let Some(trust) = &admitted.trust { trust.verify()?; }
        admitted.verdict = verdict;
        Ok(admitted)
    }

    pub fn verdict(&self) -> Signature {
        self.verdict
    }

    #[cfg(feature = "scenario-isolated")]
    pub fn signer_sha256(&self) -> &str { &self.signer_digest }

    pub(crate) fn reverify(&self) -> Result<()> {
        if let Some(trust) = &self.trust { trust.verify()?; }
        if self.verify(false)? != self.verdict {
            return Err("ELF verification outcome changed after review".into());
        }
        Ok(())
    }

    fn verify(&self, audit: bool) -> Result<Signature> {
        let signer = protected(&self.signer, &self.bundle, false)?;
        let signer = FrozenFile::copy(
            crate::manifest::open_regular(&signer, crate::manifest::MAX_XML)?,
            crate::manifest::MAX_XML,
            Some(&self.signer_digest),
        )?;
        let signer = FrozenFile(crate::supervisor::retained(signer.0)?);
        let verifier = self.verifier.as_raw_fd();
        let image = self.image.0.as_raw_fd();
        let certificate = signer.0.as_raw_fd();
        let mut cmd = Command::new(format!("/proc/self/fd/{verifier}"));
        cmd.arg("--verify-elf-driver").arg("executable").arg(self.image.path()).arg(signer.path());
        // The verifier opens the sealed image and PEM through inherited handles.
        unsafe {
            cmd.pre_exec(move || {
                for fd in [image, certificate] {
                    if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        verify_with(cmd, elf_outcome, audit)
    }
}

fn check_signature(verifier: &Path, snapshot: &Path, trust: &Path, bundle: &Path, expected_id: Option<&str>) -> Result<Signature> {
    let mut cmd = Command::new(verifier);
    cmd.args(["wasm", "secure", "verify"])
        .arg(snapshot)
        .arg("--policy")
        .arg(trust);
    let detached = detached_policy_paths(trust, expected_id)?;
    if !detached.is_empty() {
        cmd.arg("--module-id").arg(expected_id.ok_or("detached verification needs a module identity")?);
        for path in detached { cmd.arg("--detached").arg(protected(&path, bundle, false)?); }
    }
    verify_with_receipt(cmd, |status, reason| {
        if status.code() == Some(1) {
            Signature::rejected(reason)
        } else {
            None
        }
    }, true, expected_id)
}

/// Detached paths come only from the operator's protected native policy. The
/// verifier and VM independently check the policy's exact attachment hashes.
pub(crate) fn detached_policy_paths(trust: &Path, expected_id: Option<&str>) -> Result<Vec<PathBuf>> {
    Ok(detached_policy_bindings(trust, expected_id)?.into_iter().map(|(path, _)| path).collect())
}

pub(crate) fn detached_policy_bindings(trust: &Path, expected_id: Option<&str>) -> Result<Vec<(PathBuf, String)>> {
    let text = crate::manifest::xml_contents(crate::manifest::open_regular(trust, crate::manifest::MAX_XML)?)?;
    let mut result = Vec::new();
    for line in text.lines().filter_map(|line| line.strip_prefix("module_detached=")) {
        let fields: Vec<_> = line.split('|').collect();
        if fields.len() != 3 || !crate::manifest::libraries::identifier(fields[0]) || fields[1].len() != 64 ||
            !fields[1].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err("invalid protected detached attachment binding".into());
        }
        let id = expected_id.ok_or("detached policy requires an explicit module identity")?;
        if fields[0] != id { continue; }
        if result.len() == 8 { return Err("too many detached attachments".into()); }
        let path = Path::new(fields[2]);
        if !path.is_absolute() { return Err("detached attachment path must be absolute".into()); }
        let path = protected_path(path, false)?;
        if result.iter().any(|(prior, _)| prior == &path) { return Err("duplicate detached attachment path".into()); }
        result.push((path, fields[1].into()));
    }
    Ok(result)
}

fn verify_with(
    cmd: Command,
    classify: impl Fn(ExitStatus, &[u8]) -> Option<Signature>,
    audit: bool,
) -> Result<Signature> {
    verify_with_receipt(cmd, classify, audit, None)
}

// This is the canonical stdout record of cosign's wasm secure verify command
// (Go json.Encoder over its fixed output and wasmsecure.Manifest structs).
// Match complete fields at the known position. A changed wire format closes
// admission; arbitrary strings elsewhere in the manifest cannot select an ID.
fn named_receipt(record: &[u8], id: &str) -> bool {
    if !crate::manifest::libraries::identifier(id) || !record.ends_with(b"}}\n") { return false; }
    let Some(record) = record.strip_prefix(br#"{"status":"VERIFIED","manifest":{"embedded":true,"algorithm":""#) else { return false; };
    let Some(end) = record.iter().position(|&c| c == b'"') else { return false; };
    if end == 0 || !record[..end].iter().all(u8::is_ascii_alphanumeric) { return false; }
    let Some(record) = record[end..].strip_prefix(br#"","module_id":""#) else { return false; };
    record.strip_prefix(id.as_bytes()).is_some_and(|rest| rest.starts_with(br#"","version":"#))
}

// Drain both pipes while the process is alive. Waiting for exit first can
// deadlock on a full pipe. A descendant holding the writer must not stall us.
fn drain_pipe(
    pipe: &mut Option<impl Read + AsRawFd>,
    data: &mut Vec<u8>,
    description: &str,
    exited: bool,
) -> Result<()> {
    let Some(stream) = pipe else { return Ok(()) };
    let fd = stream.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(format!("could not bound {description}"));
    }
    match stream.take((4097 - data.len()) as u64).read_to_end(data) {
        Ok(_) if data.len() > 4096 => Err(format!("{description} exceeds limit")),
        Ok(_) => { *pipe = None; Ok(()) }
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && !exited => Ok(()),
        Err(e) => Err(format!("incomplete {description}: {e}")),
    }
}

pub(crate) fn wait_child(child: &mut std::process::Child) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let result = (|| {
        let mut receipt = Vec::new();
        let mut diagnostic = Vec::new();
        #[cfg(target_os = "linux")]
        let pidfd = {
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id() as libc::pid_t, 0u32) };
            (fd >= 0).then(|| unsafe { File::from_raw_fd(fd as i32) })
        };
        #[cfg(not(target_os = "linux"))]
        let pidfd: Option<File> = None;
        loop {
            if crate::supervisor::stopping() { return Err("cancelled".into()); }
            let status = child.try_wait().map_err(|e| e.to_string())?;
            drain_pipe(&mut child.stdout, &mut receipt, "named WSEA receipt", status.is_some())?;
            drain_pipe(&mut child.stderr, &mut diagnostic, "verifier diagnostic", status.is_some())?;
            if let Some(status) = status {
                return Ok((status, receipt, diagnostic));
            }
            // Periodic wakeups observe operator cancellation, never expire a run.
            let mut poll = [
                pidfd.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                child.stdout.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                child.stderr.as_ref().map_or(-1, AsRawFd::as_raw_fd),
            ].map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
            let interval = if pidfd.is_some() { 50 } else { 1 };
            if unsafe { libc::poll(poll.as_mut_ptr(), poll.len() as _, interval) } < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted { return Err(err.to_string()); }
            }
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn verify_with_receipt(
    mut cmd: Command,
    classify: impl Fn(ExitStatus, &[u8]) -> Option<Signature>,
    audit: bool,
    expected_id: Option<&str>,
) -> Result<Signature> {
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(if expected_id.is_some() { Stdio::piped() } else { Stdio::null() })
        .stderr(Stdio::piped());
    if audit { println!(
        "INFO Executing verifier {:?} {:?}",
        cmd.get_program(),
        cmd.get_args().collect::<Vec<_>>()
    ); }
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let (status, receipt, reason) = wait_child(&mut child)
        .map_err(|e| format!("verifier {e}"))?;
    if status.success() {
        if let Some(id) = expected_id {
            if !named_receipt(&receipt, id) {
                return Err(format!("verified WSEA identity does not match declared module-id {id:?}"));
            }
        }
        Ok(Signature::Verified)
    } else {
        if audit {
            eprintln!("Verifier rejection: {:?}", String::from_utf8_lossy(&reason));
        }
        classify(status, &reason)
            .ok_or_else(|| format!("unclassified verification, trust or policy failure: {:?}", String::from_utf8_lossy(&reason)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verifier_drains_both_pipes_and_reaps_excess_output() {
        let spawn = |script: &str| {
            Command::new("/bin/sh").args(["-c", script])
                .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()
        };
        let mut child = spawn("printf receipt; printf diagnostic >&2");
        let (status, receipt, diagnostic) = wait_child(&mut child).unwrap();
        assert!(status.success());
        assert_eq!(receipt, b"receipt");
        assert_eq!(diagnostic, b"diagnostic");
        let mut child = spawn("while :; do printf '0123456789abcdef' >&2; done");
        assert!(wait_child(&mut child).unwrap_err().contains("diagnostic exceeds limit"));
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn detached_attachments_are_selected_only_from_protected_scoped_policy() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("wros-detached-policy-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let bundle = root.join("bundle");
        fs::create_dir(&bundle).unwrap();
        fs::set_permissions(&bundle, fs::Permissions::from_mode(0o700)).unwrap();
        let attachment = root.join("signature.wsea");
        fs::write(&attachment, b"evidence").unwrap();
        fs::set_permissions(&attachment, fs::Permissions::from_mode(0o600)).unwrap();
        let policy = root.join("policy");
        let line = format!("module_detached=app|{}|{}\n", "a".repeat(64), attachment.display());
        fs::write(&policy, &line).unwrap();
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(detached_policy_paths(&policy, Some("app")).unwrap(), vec![attachment.clone()]);
        assert!(detached_policy_paths(&policy, Some("other")).unwrap().is_empty());
        assert!(detached_policy_paths(&policy, None).is_err());
        fs::write(&policy, format!("{line}{line}")).unwrap();
        assert!(detached_policy_paths(&policy, Some("app")).is_err());
        fs::write(&policy, "module_detached=app|bad|/tmp/file\n").unwrap();
        assert!(detached_policy_paths(&policy, Some("app")).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn native_image_descriptor_is_read_only_with_sealed_executable_mode() {
        let image = FrozenFile::copy_with(&b"fixture"[..], 64, None, true).unwrap();
        let fd = image.0.as_raw_fd();
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        assert!(seals >= 0 && seals & libc::F_SEAL_EXEC != 0 && seals & libc::F_SEAL_WRITE != 0);
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFL) } & libc::O_ACCMODE, libc::O_RDONLY);
        assert_eq!(image.0.metadata().unwrap().mode() & 0o777, 0o555);
        assert_ne!(unsafe { libc::fchmod(fd, 0o544) }, 0);
        assert_eq!(image.0.metadata().unwrap().mode() & 0o777, 0o555);
    }

    #[test]
    fn admitted_memory_cannot_be_mutated_or_resized() {
        let source = File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
        let frozen = FrozenFile::copy(source, 65536, None).unwrap();
        let fd = frozen.0.as_raw_fd();
        assert_eq!(unsafe { libc::pwrite(fd, b"x".as_ptr().cast(), 1, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        assert_eq!(unsafe { libc::ftruncate(fd, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
        assert!(FrozenFile::copy(
            File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap(),
            1,
            None
        )
        .is_err());
        assert!(FrozenFile::copy(
            File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap(),
            65536,
            Some(&"0".repeat(64))
        )
        .is_err());
    }
}
