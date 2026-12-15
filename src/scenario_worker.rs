//! Fixed-image admission for the isolated simulation SROS worker.
use crate::{manifest::Result, verification::{self, FrozenFile}};
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::fs::File;

const EXECUTABLE: &str = "/opt/wasmros/bin/scenario-sros-worker";
const PIN: &str = "/opt/wasmros/trust/scenario-sros-worker.sha256";
const MAX_EXECUTABLE: u64 = 256 * 1024 * 1024;
pub(crate) const UID: u32 = 10009;
pub(crate) const GID: u32 = 10009;

pub(crate) struct Worker { pub image: FrozenFile, pub sha256: String, pub bytes: u64 }
impl Worker {
    pub(crate) fn admit(bundle: &Path) -> Result<Self> { Self::admit_at(bundle, Path::new(EXECUTABLE), Path::new(PIN)) }
    fn admit_at(bundle: &Path, executable: &Path, pin: &Path) -> Result<Self> {
        let pin = verification::protected(pin, bundle, false)?;
        let pin = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(pin).map_err(|_| "simulation worker pin unavailable")?;
        let info = pin.metadata().map_err(|_| "simulation worker pin unavailable")?;
        if !info.is_file() || info.uid() != 0 || info.mode() & 0o022 != 0 || info.nlink() != 1 || !(64..=65).contains(&info.len()) {
            return Err("invalid simulation worker pin".into());
        }
        let mut content = String::new(); pin.take(66).read_to_string(&mut content).map_err(|_| "invalid simulation worker pin")?;
        let digest = content.strip_suffix('\n').unwrap_or(&content);
        if digest.len() != 64 || !digest.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            return Err("invalid simulation worker digest".into());
        }
        let executable = verification::protected(executable, bundle, false)?;
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(executable).map_err(|_| "simulation worker executable unavailable")?;
        let info = file.metadata().map_err(|_| "simulation worker executable unavailable")?;
        if !info.is_file() || info.uid() != 0 || info.nlink() != 1 || info.mode() & 0o6022 != 0 ||
            info.mode() & 0o111 == 0 || info.len() < 64 || info.len() > MAX_EXECUTABLE {
            return Err("invalid simulation worker executable".into());
        }
        let mut magic = [0u8; 4]; file.read_exact_at(&mut magic, 0).map_err(|_| "invalid simulation worker executable")?;
        if magic != *b"\x7fELF" { return Err("simulation worker must be an ELF executable".into()); }
        let image = FrozenFile::executable(file, MAX_EXECUTABLE, digest)?;
        Ok(Self { image, sha256: digest.into(), bytes: info.len() })
    }
}

/// All descriptors and identities below are provisioned by the supervisor;
/// no candidate-provided executable, configuration path or environment is used.
pub(crate) struct Launch<'a> {
    pub worker: &'a Worker,
    pub root: Arc<crate::workload_fs::Root>,
    pub credentials: &'a crate::simulation_dds::CredentialSnapshot,
    pub network: &'a crate::scenario_network::Namespace,
    pub endpoint: &'a crate::scenario_scene::Endpoint,
    pub ready: &'a File,
    pub runtime_pid: &'a File,
    pub profile: &'a FrozenFile,
    pub time: &'a crate::scenario_scene::TimeNamespace,
    pub initial_network: &'a crate::scenario_scene::InitialNetwork,
    pub audit: &'a File,
    pub binding: crate::attachment::Binding,
}
impl Launch<'_> {
    pub(crate) fn spawn(&self, enrollment: File) -> Result<(Child, File)> {
        let enrollment = crate::supervisor::retained(enrollment)?;
        if self.worker.image.0.metadata().map_err(|_| "simulation worker image unavailable")?.len() != self.worker.bytes {
            return Err("simulation worker image length changed".into());
        }
        let profile_bytes = self.profile.0.metadata().map_err(|_| "simulation scene profile unavailable")?.len();
        if profile_bytes == 0 || profile_bytes > 16 * 1024 * 1024 { return Err("invalid simulation scene profile size".into()); }
        let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        let seals = unsafe { libc::fcntl(self.profile.0.as_raw_fd(), libc::F_GET_SEALS) };
        if seals < 0 || seals & required != required { return Err("simulation scene profile is not sealed".into()); }
        let profile_sha = crate::receipt::hash_frozen(&self.profile.0)?;
        let binding = self.binding;
        if [binding.deployment, binding.vm, binding.scope, binding.provider, binding.session].contains(&[0; 16]) || binding.contract == [0; 32] {
            return Err("invalid simulation scene binding".into());
        }
        let mut inherited = vec![self.endpoint.control.as_raw_fd(), self.ready.as_raw_fd(), self.runtime_pid.as_raw_fd()];
        inherited.extend(self.endpoint.data.iter().map(AsRawFd::as_raw_fd));
        inherited.extend([self.profile.0.as_raw_fd(), self.time.fd(), self.audit.as_raw_fd(), self.initial_network.fd()]);
        let distinct = inherited.iter().copied().collect::<std::collections::BTreeSet<_>>();
        if inherited.iter().any(|&fd| fd < 3) || distinct.len() != inherited.len() { return Err("invalid simulation worker descriptor set".into()); }
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let mut args = vec!["scenario-sros-worker".to_string()];
        args.extend(inherited[..10].iter().map(i32::to_string));
        args.extend([self.profile.0.as_raw_fd().to_string(), profile_bytes.to_string(), profile_sha,
            "scenario-sros".into(), "8192".into(), self.network.device.to_string(), self.network.inode.to_string(),
            self.time.fd().to_string(), self.audit.as_raw_fd().to_string(), hex(&binding.deployment), hex(&binding.vm),
            hex(&binding.scope), hex(&binding.provider), hex(&binding.session), hex(&binding.contract), self.initial_network.fd().to_string()]);
        if args.len() != 27 || (self.initial_network.device, self.initial_network.inode) == (self.network.device, self.network.inode) {
            return Err("invalid simulation worker arguments or network separation".into());
        }
        let args = args.into_iter().map(std::ffi::CString::new).collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|_| "invalid simulation worker argument")?;
        let names = ["cert.pem", "governance.p7s", "identity_ca.cert.pem", "key.pem", "permissions.p7s", "permissions_ca.cert.pem"];
        if self.credentials.files.len() != names.len() || self.credentials.files.iter().zip(names).any(|((name, _), expected)| *name != expected) {
            return Err("invalid simulation worker credential set".into());
        }
        let mut credentials = Vec::with_capacity(names.len());
        for (name, file) in &self.credentials.files {
            let path = std::ffi::CString::new(format!("/tmp/run/wros/dds/app/enclaves/wros/application/{name}"))
                .map_err(|_| "invalid simulation credential path")?;
            credentials.push((file.0.as_raw_fd(), path));
        }
        let exe = self.worker.image.0.as_raw_fd(); let network = self.network.fd();
        let parent = unsafe { libc::getpid() }; let root = Arc::clone(&self.root);
        let (mut mount_errors, errors) = std::io::pipe().map_err(|e| e.to_string())?;
        let mut command = Command::new("/");
        command.env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                let fail = std::io::Error::last_os_error;
                let stage = |message: &[u8]| { libc::write(errors.as_raw_fd(), message.as_ptr().cast(), message.len()); };
                stage(b"enroll/network ");
                if libc::write(enrollment.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1 ||
                    libc::setns(network, libc::CLONE_NEWNET) != 0 ||
                    libc::unshare(libc::CLONE_NEWIPC | libc::CLONE_NEWUTS | libc::CLONE_NEWCGROUP | libc::CLONE_NEWNS) != 0 ||
                    libc::mount(std::ptr::null(), c"/".as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) != 0 {
                    return Err(fail());
                }
                stage(b"mounts ");
                root.repin_mounts()?;
                let flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
                if libc::mount(c"wros-dds".as_ptr(), c"/tmp".as_ptr(), c"tmpfs".as_ptr(), flags,
                    c"size=8388608,nr_inodes=1024,mode=0755".as_ptr().cast()) != 0 { return Err(fail()); }
                // The mount plan resolves targets relative to the new root.
                if libc::chdir(c"/tmp".as_ptr()) != 0 { return Err(fail()); }
                root.mount(errors.as_raw_fd())?;
                stage(b"credentials ");
                for directory in [c"/tmp/run/wros/dds/app", c"/tmp/run/wros/dds/app/enclaves",
                    c"/tmp/run/wros/dds/app/enclaves/wros", c"/tmp/run/wros/dds/app/enclaves/wros/application"] {
                    if libc::chown(directory.as_ptr(), 0, GID) != 0 || libc::chmod(directory.as_ptr(), 0o750) != 0 { return Err(fail()); }
                }
                for (fd, path) in &credentials { crate::supervisor::copy_frozen(*fd, path, 0, GID, 0o440, 1_048_576)?; }
                if libc::mount(std::ptr::null(), c"/tmp".as_ptr(), std::ptr::null(), libc::MS_REMOUNT | libc::MS_RDONLY | flags, std::ptr::null()) != 0 ||
                    libc::chroot(c"/tmp".as_ptr()) != 0 || libc::chdir(c"/".as_ptr()) != 0 { return Err(fail()); }
                stage(b"identity ");
                crate::supervisor::finish_child((UID, GID), parent, crate::containment::Role::ScenarioDds)?;
                for &fd in &inherited { if libc::fcntl(fd, libc::F_SETFD, 0) != 0 { return Err(fail()); } }
                let mut argv = [std::ptr::null(); 28];
                for (position, value) in args.iter().enumerate() { argv[position] = value.as_ptr(); }
                let env = [c"AMENT_PREFIX_PATH=/opt/ros/jazzy".as_ptr(), c"LD_LIBRARY_PATH=/opt/ros/jazzy/lib".as_ptr(), std::ptr::null()];
                stage(b"exec ");
                libc::syscall(libc::SYS_execveat, exe, c"".as_ptr(), argv.as_ptr(), env.as_ptr(), libc::AT_EMPTY_PATH);
                Err(fail())
            });
        }
        let result = crate::supervisor::spawn_pinned(command, "simulation DDS worker");
        if let Err(error) = result {
            let mut detail = String::new(); let _ = (&mut mount_errors).take(512).read_to_string(&mut detail);
            return Err(if detail.is_empty() { error } else { format!("{error} ({detail})") });
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    #[ignore = "requires a root-owned isolated fixture and executable memfd support"]
    fn exact_protected_worker_is_frozen_and_substitutions_are_rejected() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let root = std::env::temp_dir().join(format!("wros-sros-worker-{}", std::process::id()));
        fs::create_dir(&root).unwrap(); fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup { fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); } }
        let _cleanup = Cleanup(root.clone());
        let path = root.join("worker"); let pin = root.join("worker.sha256");
        let bytes = fs::read("/proc/self/exe").unwrap(); let sha = format!("{:x}", Sha256::digest(&bytes));
        fs::write(&path, &bytes).unwrap(); fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
        fs::write(&pin, format!("{sha}\n")).unwrap(); fs::set_permissions(&pin, fs::Permissions::from_mode(0o400)).unwrap();
        let worker = Worker::admit_at(&root.join("different-bundle"), &path, &pin).unwrap();
        assert_eq!(worker.sha256, sha); assert_eq!(worker.bytes, bytes.len() as u64);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        let mut changed = bytes; changed[0] ^= 1; fs::write(&path, &changed).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o555)).unwrap();
        assert_eq!(crate::receipt::hash_frozen(&worker.image.0).unwrap(), sha);
        assert!(Worker::admit_at(&root.join("different-bundle"), &path, &pin).is_err());
        fs::write(&pin, sha.to_ascii_uppercase()).unwrap();
        assert!(Worker::admit_at(&root.join("different-bundle"), &path, &pin).is_err());
    }

    #[test]
    #[ignore = "requires a disposable privileged Jazzy guest and the isolated test fixture executable"]
    fn worker_launcher_places_only_sealed_credentials_in_its_private_root() {
        use std::io::Write;
        use std::os::fd::FromRawFd;
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let fixture = Path::new("/tmp/p3-scenario-worker-fixture");
        let root = std::env::temp_dir().join(format!("wros-sros-launch-{}", std::process::id()));
        fs::create_dir(&root).unwrap(); fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup { fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); } }
        let _cleanup = Cleanup(root.clone());
        let digest = format!("{:x}", Sha256::digest(fs::read(fixture).unwrap()));
        let pin = root.join("worker.sha256"); fs::write(&pin, digest).unwrap();
        fs::set_permissions(&pin, fs::Permissions::from_mode(0o400)).unwrap();
        let worker = Worker::admit_at(&root.join("unrelated-bundle"), fixture, &pin).unwrap();
        let libraries = crate::workload_fs::Libraries::inspect(&worker.image.0).unwrap();
        let worker_root = Arc::new(crate::workload_fs::Root::prepare_dds_worker(&libraries).unwrap());
        let network = crate::scenario_network::Namespace::create().unwrap();
        let time = crate::scenario_scene::TimeNamespace::pin().unwrap();
        let initial_network = crate::scenario_scene::InitialNetwork::pin().unwrap();
        let channels = crate::scenario_scene::Channels::create().unwrap();
        let (_audit_reader, audit) = crate::scenario_operations::Channel::pair().unwrap();
        let pipe = || {
            let mut fds = [-1; 2]; assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            fds.map(|fd| crate::supervisor::retained(unsafe { File::from_raw_fd(fd) }).unwrap())
        };
        let [mut ready_read, ready_write] = pipe(); let [pid_read, mut pid_write] = pipe();
        let names = ["cert.pem", "governance.p7s", "identity_ca.cert.pem", "key.pem", "permissions.p7s", "permissions_ca.cert.pem"];
        let source = root.join("credential"); fs::write(&source, b"fixture").unwrap();
        let files = names.into_iter().map(|name| (name, FrozenFile::copy(File::open(&source).unwrap(), 100, None).unwrap())).collect();
        let credentials = crate::simulation_dds::CredentialSnapshot { files };
        let source = root.join("profile"); fs::write(&source, b"profile").unwrap();
        let profile = FrozenFile::copy(File::open(source).unwrap(), 100, None).unwrap();
        let binding = crate::attachment::Binding::fresh([1; 16], [2; 16], [3; 16], [4; 16], [5; 32]).unwrap();
        let enrollment = File::create(root.join("enrollment")).unwrap();
        let launch = Launch { worker: &worker, root: worker_root, credentials: &credentials, network: &network,
            endpoint: &channels.worker, ready: &ready_write, runtime_pid: &pid_read, profile: &profile, time: &time, initial_network: &initial_network, audit: &audit, binding };
        let (mut child, _pidfd) = launch.spawn(enrollment).unwrap();
        drop(ready_write); drop(pid_read);
        pid_write.write_all(&u64::from(std::process::id()).to_le_bytes()).unwrap();
        let mut byte = [0u8; 1]; ready_read.read_exact(&mut byte).unwrap(); assert_eq!(byte, *b"R");
        assert!(network.matches(child.id()).is_ok());
        let peer = crate::attachment::Peer::pin(crate::attachment::Credentials { pid: child.id(), uid: UID, gid: GID }).unwrap();
        assert!(peer.live());
        let observed = File::open(format!("/proc/{}/exe", child.id())).unwrap();
        assert_eq!(crate::receipt::hash_frozen(&observed).unwrap(), worker.sha256);
        drop(pid_write);
        assert!(child.wait().unwrap().success());
    }

    #[test]
    #[ignore = "requires the installed real SROS worker, profile compiler and a disposable privileged Jazzy guest"]
    fn real_worker_reaches_readiness_with_the_private_launcher() {
        use std::io::{Read, Write};
        use std::os::fd::FromRawFd;
        use std::os::unix::process::CommandExt;
        use std::process::{Child, Command, Stdio};

        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
        struct Stop(Child);
        impl Drop for Stop { fn drop(&mut self) { let _ = self.0.kill(); let _ = self.0.wait(); } }
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let root = std::env::temp_dir().join(format!("wros-real-sros-launch-{}", std::process::id()));
        fs::create_dir(&root).unwrap(); fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let _cleanup = Cleanup(root.clone());
        let bundle = root.join("unrelated-bundle");
        let worker = Worker::admit(&bundle).unwrap();
        let libraries = crate::workload_fs::Libraries::inspect(&worker.image.0).unwrap();
        let worker_root = Arc::new(crate::workload_fs::Root::prepare_dds_worker(&libraries).unwrap());
        let network = crate::scenario_network::Namespace::create().unwrap();
        let time = crate::scenario_scene::TimeNamespace::pin().unwrap();
        let initial_network = crate::scenario_scene::InitialNetwork::pin().unwrap();
        let template = FrozenFile::copy(File::open("/opt/wasmros/trust/sros/deployment.json").unwrap(), 65_536, None).unwrap();
        let expected = "f05d14f6c2aecb058739cba7cd6cd82b012c7838596bb17e4564798d4f1e4282";
        let profile = crate::scenario_profile::Profile::compile(&template, expected, 19, 3, &bundle).unwrap();
        let mut contract = [0u8; 32];
        for (index, byte) in contract.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&profile.sha256[index * 2..index * 2 + 2], 16).unwrap();
        }
        let binding = crate::attachment::Binding::fresh([1; 16], [2; 16], [3; 16], [4; 16], contract).unwrap();
        let names = ["cert.pem", "governance.p7s", "identity_ca.cert.pem", "key.pem", "permissions.p7s", "permissions_ca.cert.pem"];
        let source = root.join("credential"); fs::write(&source, b"preflight fixture").unwrap();
        let files = names.into_iter().map(|name| (name, FrozenFile::copy(File::open(&source).unwrap(), 100, None).unwrap())).collect();
        let credentials = crate::simulation_dds::CredentialSnapshot { files };
        let channels = crate::scenario_scene::Channels::create().unwrap();
        let (_audit_reader, audit) = crate::scenario_operations::Channel::pair().unwrap();
        let pipe = || {
            let mut fds = [-1; 2]; assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            fds.map(|fd| crate::supervisor::retained(unsafe { File::from_raw_fd(fd) }).unwrap())
        };
        let [mut ready_read, ready_write] = pipe(); let [pid_read, mut pid_write] = pipe();
        let net = network.fd();
        let mut dummy = Command::new("/usr/bin/sleep");
        dummy.arg("60").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        unsafe { dummy.pre_exec(move || {
            if libc::setns(net, libc::CLONE_NEWNET) != 0 || libc::setgroups(0, std::ptr::null()) != 0 ||
                libc::setresgid(10001, 10001, 10001) != 0 || libc::setresuid(10001, 10001, 10001) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }); }
        let dummy = Stop(dummy.spawn().unwrap());
        assert!(network.matches(dummy.0.id()).is_ok());
        let enrollment = File::create(root.join("enrollment")).unwrap();
        let launch = Launch { worker: &worker, root: worker_root, credentials: &credentials, network: &network,
            endpoint: &channels.worker, ready: &ready_write, runtime_pid: &pid_read, profile: &profile.image,
            time: &time, initial_network: &initial_network, audit: &audit, binding };
        let (child, _) = launch.spawn(enrollment).unwrap(); let mut child = Stop(child);
        drop(ready_write); drop(pid_read);
        pid_write.write_all(&u64::from(dummy.0.id()).to_le_bytes()).unwrap(); drop(pid_write);
        let mut observed = libc::pollfd { fd: ready_read.as_raw_fd(), events: libc::POLLIN | libc::POLLHUP, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut observed, 1, 20_000) }, 1, "real worker readiness timed out");
        let mut byte = [0u8; 1];
        if let Err(error) = ready_read.read_exact(&mut byte) {
            let status = child.0.try_wait().unwrap(); let mut stderr = String::new();
            if let Some(pipe) = child.0.stderr.as_mut() { let _ = pipe.read_to_string(&mut stderr); }
            panic!("real worker did not become ready: {error}; status {status:?}; stderr {stderr}");
        }
        assert_eq!(byte, *b"R");
        assert!(network.matches(child.0.id()).is_ok());
        assert!(crate::attachment::Peer::pin(crate::attachment::Credentials { pid: child.0.id(), uid: UID, gid: GID }).unwrap().live());
    }
}
