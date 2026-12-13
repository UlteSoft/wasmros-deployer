//! Supervisor-owned channels for the isolated scene worker. No named IPC,
//! candidate-chosen path, or socket listener is exposed to either process.
use crate::manifest::Result;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;

pub(crate) struct Endpoint { pub control: File, pub data: [File; 7] }
pub(crate) struct Channels { pub runtime: Endpoint, pub worker: Endpoint }
impl Channels {
    pub(crate) fn create() -> Result<Self> {
        let [runtime_control, worker_control] = crate::attachment::carrier()?;
        let mut runtime = Vec::with_capacity(7); let mut worker = Vec::with_capacity(7);
        // Runtime request/discovery/user writes, worker replies/diagnostics.
        for runtime_writes in [true, false, false, true, false, true, false] {
            let mut fds = [-1; 2];
            if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
                return Err("simulation scene pipe unavailable".into());
            }
            let [read, write] = fds.map(|fd| unsafe { File::from_raw_fd(fd) });
            let read = crate::supervisor::retained(read)?; let write = crate::supervisor::retained(write)?;
            if runtime_writes { runtime.push(write); worker.push(read); }
            else { runtime.push(read); worker.push(write); }
        }
        let runtime = runtime.try_into().map_err(|_| "invalid simulation scene runtime pipes")?;
        let worker = worker.try_into().map_err(|_| "invalid simulation scene worker pipes")?;
        Ok(Self { runtime: Endpoint { control: runtime_control, data: runtime }, worker: Endpoint { control: worker_control, data: worker } })
    }
}

pub(crate) struct RuntimeArgs<'a> {
    pub environment: &'a str, pub case_id: &'a str, pub reviewed: &'a [String], pub endpoint: &'a Endpoint,
    pub worker_pid: u32, pub profile_bytes: u64, pub profile_sha256: &'a str,
    pub time_fd: i32, pub audit_fd: i32, pub gate_fd: i32, pub binding: crate::attachment::Binding, pub until_ns: u64,
}
impl RuntimeArgs<'_> {
    /// Construct only resource budgets and bindings for grants already present
    /// in the reviewed VM argv. This method never creates a resource grant.
    pub(crate) fn build(&self) -> Result<(Vec<String>, Vec<i32>)> {
        let (types, topics) = match self.case_id {
            "deployment" | "message-surge" | "permission-denial" => (1, 2),
            "navigation-operation" => (2, 3), _ => return Err("unknown simulation scene case".into()),
        };
        if self.environment.is_empty() || self.worker_pid == 0 || self.until_ns == 0 || self.profile_bytes == 0 ||
            self.profile_bytes > 16 * 1024 * 1024 || self.profile_sha256.len() != 64 ||
            !self.profile_sha256.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
            return Err("invalid simulation scene configuration".into());
        }
        let mut fds = vec![self.endpoint.control.as_raw_fd()];
        fds.extend(self.endpoint.data.iter().map(AsRawFd::as_raw_fd));
        fds.extend([self.time_fd, self.audit_fd, self.gate_fd]);
        if fds.iter().any(|&fd| fd < 3) || fds.iter().copied().collect::<std::collections::BTreeSet<_>>().len() != fds.len() {
            return Err("invalid simulation runtime descriptor set".into());
        }
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        if hex(&self.binding.contract) != self.profile_sha256 ||
            [self.binding.deployment, self.binding.vm, self.binding.scope, self.binding.provider, self.binding.session].contains(&[0; 16]) {
            return Err("simulation scene contract differs from the sealed profile".into());
        }
        let mut args = Vec::<String>::new();
        let mut extend = |items: Vec<String>| args.extend(items);
        for (name, value) in [
            ("workers", 1), ("pairs", 1), ("contexts", 1), ("nodes", 1), ("types", types), ("topics", topics), ("services", 0),
            ("queue-bytes", 8 << 20), ("receipt-bytes", 65_536), ("bindings", 16), ("carrier-bytes", 2048), ("output-bytes", 65_536),
            ("workspace-bytes", 8 << 20), ("workspace-calls", 16), ("node-deadline-ns", 15_000_000_000),
            ("creation-bindings", 16), ("creation-workspace-bytes", 8 << 20), ("creation-workspace-calls", 16),
            ("definition-bytes", 8 << 20), ("provider-bytes", 16u64 << 30), ("supervisor-stack-bytes", 8 << 20),
            ("supervisor-poll-ns", 1_000_000), ("actions", 0), ("action-workspace-bytes", 0), ("action-workspace-calls", 0),
            ("graphs", 0), ("graph-workspace-bytes", 0), ("graph-workspace-calls", 0),
            ("event-bindings", 0), ("event-workspace-bytes", 0), ("event-workspace-calls", 0),
        ] {
            extend(vec!["--ros-scene-communication-budget".into(), self.environment.into(), name.into(), value.to_string()]);
        }
        extend(vec!["--ros-scene-communication-worker".into(), self.environment.into(), "scenario-worker".into(), "scenario-sros".into(),
            "/opt/ros/jazzy".into(), "/run/wros/profile/worker.bin".into(), self.profile_bytes.to_string(), self.profile_sha256.into()]);
        for (name, value) in [("rpc-retained-bytes", 4u64 << 20), ("rpc-stderr-bytes", 8192), ("rpc-deadline-ns", 5_000_000_000),
            ("rpc-poll-ns", 1_000_000), ("topic-carrier-bytes", 4 << 20), ("topic-bytes", 4 << 20), ("service-carrier-bytes", 0),
            ("service-bytes", 0), ("action-carrier-bytes", 0), ("action-bytes", 0), ("graph-query-bytes", 0)] {
            extend(vec!["--ros-scene-communication-worker-limit".into(), self.environment.into(), "scenario-worker".into(), name.into(), value.to_string()]);
        }
        let mut aliases = std::collections::BTreeSet::new();
        for grant in self.reviewed.windows(7).filter(|grant| grant[0] == "--ros-scene-grant" && grant[5] == "native-communication") {
            if grant[1] != self.environment || grant[2] != grant[4] || grant[2].is_empty() || !aliases.insert(grant[2].clone()) || aliases.len() > 16 {
                return Err("invalid reviewed simulation scene grant".into());
            }
            extend(vec!["--ros-scene-limit".into(), self.environment.into(), grant[2].clone(), "max-resources".into(), "1".into()]);
            extend(vec!["--ros-scene-communication-bind".into(), self.environment.into(), grant[2].clone(), "scenario-worker".into(), grant[2].clone()]);
        }
        if aliases.is_empty() { return Err("simulation scene has no reviewed communication grants".into()); }
        extend(vec!["--ros-scene-communication-channel".into(), self.environment.into(), "scenario-worker".into(),
            fds[0].to_string(), self.worker_pid.to_string(), "10009".into(), "10009".into()]);
        extend(fds[1..8].iter().map(i32::to_string).collect());
        extend(vec![hex(&self.binding.deployment), hex(&self.binding.vm), hex(&self.binding.scope), hex(&self.binding.provider),
            hex(&self.binding.session), hex(&self.binding.contract), "15000000000".into(), self.until_ns.to_string(), "8192".into()]);
        extend(vec!["--ros-scene-communication-time-namespace".into(), self.environment.into(), "scenario-worker".into(), self.time_fd.to_string(),
            "--ros-scene-communication-audit".into(), self.environment.into(), "scenario-worker".into(), self.audit_fd.to_string(),
            "--ros-scene-communication-isolated".into(), self.environment.into(), "scenario-group".into(), "scenario-worker".into(), "5000000000".into(),
            "--scenario-start-fd".into(), self.gate_fd.to_string()]);
        Ok((args, fds))
    }
}

/// Supplied to each endpoint solely for time-namespace identity verification.
/// The endpoints' own seccomp prevents setns even though this FD is open.
pub(crate) struct TimeNamespace { file: File, pub device: u64, pub inode: u64 }
impl TimeNamespace {
    pub(crate) fn pin() -> Result<Self> {
        let file = crate::supervisor::retained(File::open("/proc/self/ns/time").map_err(|_| "simulation time namespace unavailable")?)?;
        if unsafe { libc::ioctl(file.as_raw_fd(), 0xb703) } != libc::CLONE_NEWTIME { return Err("invalid simulation time namespace".into()); }
        let info = file.metadata().map_err(|_| "simulation time namespace unavailable")?;
        if info.ino() == 0 { return Err("invalid simulation time namespace identity".into()); }
        Ok(Self { file, device: info.dev(), inode: info.ino() })
    }
    pub(crate) fn fd(&self) -> i32 { self.file.as_raw_fd() }
    pub(crate) fn matches(&self, pid: u32) -> Result<()> {
        let file = File::open(format!("/proc/{pid}/ns/time")).map_err(|_| "simulation process time namespace unavailable")?;
        let info = file.metadata().map_err(|_| "simulation process time namespace unavailable")?;
        if unsafe { libc::ioctl(file.as_raw_fd(), 0xb703) } != libc::CLONE_NEWTIME || (info.dev(), info.ino()) != (self.device, self.inode) {
            return Err("simulation process time namespace changed".into());
        }
        Ok(())
    }
}

/// The image's initial network namespace is pinned independently of the
/// application namespace; the worker receives this only for an identity test.
pub(crate) struct InitialNetwork { file: File, pub device: u64, pub inode: u64 }
impl InitialNetwork {
    pub(crate) fn pin() -> Result<Self> {
        let file = crate::supervisor::retained(File::open("/proc/1/ns/net").map_err(|_| "initial network namespace unavailable")?)?;
        if unsafe { libc::ioctl(file.as_raw_fd(), 0xb703) } != libc::CLONE_NEWNET { return Err("invalid initial network namespace".into()); }
        let info = file.metadata().map_err(|_| "initial network namespace unavailable")?;
        let own = File::open("/proc/self/ns/net").and_then(|f| f.metadata()).map_err(|_| "initial network namespace unavailable")?;
        if info.ino() == 0 || (info.dev(), info.ino()) != (own.dev(), own.ino()) { return Err("supervisor is not in the initial network namespace".into()); }
        Ok(Self { file, device: info.dev(), inode: info.ino() })
    }
    pub(crate) fn fd(&self) -> i32 { self.file.as_raw_fd() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pipes_are_private_nonblocking_and_point_in_opposite_directions() {
        let channels = Channels::create().unwrap();
        for (index, (&runtime_writes, (runtime, worker))) in [true, false, false, true, false, true, false].iter()
            .zip(channels.runtime.data.iter().zip(channels.worker.data.iter())).enumerate() {
            let (write, read) = if runtime_writes { (runtime, worker) } else { (worker, runtime) };
            let byte = (index + 1) as u8; let mut received = 0u8;
            assert_ne!(unsafe { libc::fcntl(read.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
            assert_ne!(unsafe { libc::fcntl(write.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK, 0);
            assert_eq!(unsafe { libc::write(write.as_raw_fd(), (&byte as *const u8).cast(), 1) }, 1);
            assert_eq!(unsafe { libc::read(read.as_raw_fd(), (&mut received as *mut u8).cast(), 1) }, 1);
            assert_eq!(received, byte);
            assert_eq!(unsafe { libc::write(read.as_raw_fd(), (&byte as *const u8).cast(), 1) }, -1);
        }
    }
    #[test]
    fn runtime_binds_only_reviewed_aliases_and_the_exact_profile() {
        let channels = Channels::create().unwrap();
        let time = File::open("/dev/null").unwrap(); let audit = File::open("/dev/null").unwrap(); let gate = File::open("/dev/null").unwrap();
        let reviewed: Vec<String> = ["--ros-scene-grant", "main", "sros-context", "context", "sros-context", "native-communication", "context.open",
            "--ros-scene-grant", "main", "ready-ack", "topic", "ready-ack", "native-communication", "topic.publish"]
            .into_iter().map(str::to_owned).collect();
        let binding = crate::attachment::Binding::fresh([1; 16], [2; 16], [3; 16], [4; 16], [5; 32]).unwrap();
        let args = RuntimeArgs { environment: "main", case_id: "deployment", reviewed: &reviewed, endpoint: &channels.runtime,
            worker_pid: 42, profile_bytes: 100, profile_sha256: &"05".repeat(32), time_fd: time.as_raw_fd(), audit_fd: audit.as_raw_fd(),
            gate_fd: gate.as_raw_fd(), binding, until_ns: 1000 };
        let (flags, inherited) = args.build().unwrap(); assert_eq!(inherited.len(), 11);
        assert_eq!(flags.iter().filter(|value| *value == "--ros-scene-communication-bind").count(), 2);
        assert!(!flags.iter().any(|value| value == "--ros-scene-grant"));
        assert!(flags.contains(&"/run/wros/profile/worker.bin".to_string()));
        let invalid = RuntimeArgs { profile_sha256: &"06".repeat(32), ..args };
        assert!(invalid.build().is_err());
    }
    #[test]
    #[ignore = "requires a Linux kernel with CONFIG_TIME_NS"]
    fn time_namespace_descriptor_has_the_current_exact_kernel_identity() {
        let pinned = TimeNamespace::pin().unwrap();
        let expected = File::open("/proc/self/ns/time").unwrap().metadata().unwrap();
        assert_eq!((pinned.device, pinned.inode), (expected.dev(), expected.ino()));
        assert!(pinned.fd() >= 3);
    }
}
