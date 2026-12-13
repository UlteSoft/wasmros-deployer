//! Compile one root-image-approved scene template to sealed per-attempt bytes.
//! The compiler receives no submitted paths, environment, or mutable input.
use crate::{manifest::Result, verification::{self, FrozenFile}};
use std::fs::{self, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const ROOT: &str = "/opt/wasmros/libexec/sros-profile";
const PYTHON: &str = "/usr/bin/python3.12";
const FILES: &[&str] = &["bounded_message_definition.py", "make_bounded_ros2_schema.py", "make_communication_definition.py",
    "make_communication_worker_definition.py", "make_sros_worker_profile.py"];
const TYPES: &[&str] = &["/opt/ros/jazzy/share/std_msgs/msg/UInt64.json",
    "/opt/ros/jazzy/share/geometry_msgs/msg/Point.json", "/opt/ros/jazzy/share/geometry_msgs/msg/Twist.json"];

pub(crate) struct Profile { pub image: FrozenFile, pub bytes: u64, pub sha256: String }
struct Scratch(PathBuf);
impl Scratch {
    fn cleanup(&self) -> Result<()> {
        if !self.0.exists() { return Ok(()); }
        for name in ["worker.bin", "worker.json"] {
            match fs::remove_file(self.0.join(name)) {
                Ok(()) => {}, Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
                Err(_) => return Err("simulation profile temporary file cleanup failed".into()),
            }
        }
        fs::remove_dir(&self.0).map_err(|_| "simulation profile temporary directory cleanup failed".into())
    }
}
impl Drop for Scratch { fn drop(&mut self) { let _ = self.cleanup(); } }

fn protected_regular(path: &Path, bundle: &Path, maximum: u64) -> Result<()> {
    let path = verification::protected(path, bundle, false)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| "simulation profile tool unavailable")?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.nlink() != 1 || metadata.mode() & 0o6022 != 0 ||
        metadata.len() == 0 || metadata.len() > maximum { return Err("invalid simulation profile tool input".into()); }
    Ok(())
}

impl Profile {
    pub(crate) fn compile(template: &FrozenFile, expected: &str, domain: u8, generation: u64, bundle: &Path) -> Result<Self> {
        if !(1..=100).contains(&domain) || generation == 0 || generation > 9_007_199_254_740_991 ||
            expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err("invalid simulation profile scope".into());
        }
        let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        let seals = unsafe { libc::fcntl(template.0.as_raw_fd(), libc::F_GET_SEALS) };
        if seals < 0 || seals & required != required || template.0.metadata().map_err(|_| "simulation template unavailable")?.len() > 65_536 ||
            crate::receipt::hash_frozen(&template.0)? != expected { return Err("simulation template is not sealed or changed".into()); }
        let root = verification::protected(Path::new(ROOT), bundle, true)?;
        let names = fs::read_dir(&root).map_err(|_| "simulation profile tool unavailable")?
            .map(|entry| entry.map(|entry| entry.file_name())).collect::<std::result::Result<std::collections::BTreeSet<_>, _>>()
            .map_err(|_| "simulation profile tool unavailable")?;
        if names != FILES.iter().map(std::ffi::OsString::from).collect() { return Err("unexpected simulation profile tool closure".into()); }
        for name in FILES { protected_regular(&root.join(name), bundle, 1_048_576)?; }
        for name in TYPES { protected_regular(Path::new(name), bundle, 4 * 1024 * 1024)?; }
        protected_regular(Path::new(PYTHON), bundle, 64 * 1024 * 1024)?;
        let base = verification::protected(Path::new("/run/wros"), bundle, true)?;
        let id = crate::attachment::identifier()?.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let scratch = Scratch(base.join(format!("sros-profile-{id}")));
        if scratch.0.exists() { return Err("simulation profile workspace already exists".into()); }
        let fd = template.0.as_raw_fd();
        let parent = unsafe { libc::getpid() };
        let mut command = Command::new(PYTHON);
        command.env_clear().current_dir("/").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .args(["-I", "-B", "/opt/wasmros/libexec/sros-profile/make_sros_worker_profile.py", "--template"])
            .arg(format!("/proc/self/fd/{fd}")).arg("--domain").arg(domain.to_string())
            .arg("--generation").arg(generation.to_string()).arg("--output").arg(&scratch.0);
        unsafe { command.pre_exec(move || {
            libc::umask(0o077);
            let core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            if libc::setrlimit(libc::RLIMIT_CORE, &core) != 0 || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 ||
                libc::getppid() != parent || libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) != 0 ||
                libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }); }
        let mut child = command.spawn().map_err(|_| "simulation profile compiler failed to start")?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            match child.try_wait().map_err(|_| "simulation profile compiler status unavailable")? {
                Some(status) => break status,
                None if Instant::now() < deadline && !crate::supervisor::stopping() => std::thread::sleep(Duration::from_millis(5)),
                None => { let _ = child.kill(); let _ = child.wait(); return Err("simulation profile compiler timed out or was stopped".into()); }
            }
        };
        if !status.success() { return Err("simulation profile compiler rejected its fixed inputs".into()); }
        let path = scratch.0.join("worker.bin");
        let source = OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW).open(path)
            .map_err(|_| "simulation worker profile missing")?;
        let info = source.metadata().map_err(|_| "simulation worker profile unavailable")?;
        if !info.is_file() || info.uid() != 0 || info.nlink() != 1 || info.mode() & 0o077 != 0 || info.len() == 0 || info.len() > 16 * 1024 * 1024 {
            return Err("invalid generated simulation worker profile".into());
        }
        let image = FrozenFile::copy(source, 16 * 1024 * 1024, None)?;
        let image = FrozenFile(crate::supervisor::retained(image.0)?);
        let bytes = image.0.metadata().map_err(|_| "sealed simulation profile unavailable")?.len();
        let sha256 = crate::receipt::hash_frozen(&image.0)?;
        scratch.cleanup()?;
        Ok(Self { image, bytes, sha256 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    #[test]
    #[ignore = "requires a disposable Jazzy guest with the pinned compiler and type descriptions"]
    fn official_template_compiles_deterministically_to_sealed_private_bytes() {
        let path = Path::new("/tmp/fixture/deployment.json");
        let source = File::open(path).unwrap();
        let template = FrozenFile::copy(source, 65_536, None).unwrap();
        let expected = "f05d14f6c2aecb058739cba7cd6cd82b012c7838596bb17e4564798d4f1e4282";
        assert_eq!(crate::receipt::hash_frozen(&template.0).unwrap(), expected);
        let first = Profile::compile(&template, expected, 19, 3, Path::new("/tmp/unrelated-bundle")).unwrap();
        let again = Profile::compile(&template, expected, 19, 3, Path::new("/tmp/unrelated-bundle")).unwrap();
        let other = Profile::compile(&template, expected, 20, 3, Path::new("/tmp/unrelated-bundle")).unwrap();
        assert!(first.bytes > 0); assert_eq!((first.bytes, &first.sha256), (again.bytes, &again.sha256));
        assert_ne!(first.sha256, other.sha256);
        assert!(Profile::compile(&template, &"0".repeat(64), 19, 3, Path::new("/tmp/unrelated-bundle")).is_err());
        assert!(Profile::compile(&template, expected, 0, 3, Path::new("/tmp/unrelated-bundle")).is_err());
        let seals = unsafe { libc::fcntl(first.image.0.as_raw_fd(), libc::F_GET_SEALS) };
        assert_eq!(seals & (libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL),
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL);
    }
}
