//! One supervisor-owned SROS process, attachment, startup gate and audit pair.
use crate::{manifest::Result, scenario_operations::{Channel, Operations, Packet, Source}, supervisor::{PreparedDds, SimulationDdsObservation, SimulationDdsOperation}};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::ExitStatusExt;
use std::process::Child;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn pipe(nonblocking: bool) -> Result<[File; 2]> {
    let mut descriptors = [-1; 2];
    let flags = libc::O_CLOEXEC | if nonblocking { libc::O_NONBLOCK } else { 0 };
    if unsafe { libc::pipe2(descriptors.as_mut_ptr(), flags) } != 0 { return Err("simulation startup pipe unavailable".into()); }
    let [read, write] = descriptors.map(|fd| unsafe { File::from_raw_fd(fd) });
    Ok([crate::supervisor::retained(read)?, crate::supervisor::retained(write)?])
}

fn startup_diagnostic(reader: &mut impl Read) -> Option<String> {
    let mut bytes = [0u8; 1024];
    let mut used = 0;
    while used < bytes.len() {
        match reader.read(&mut bytes[used..]) {
            Ok(0) => break,
            Ok(n) => used += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if used == 0 { return None; }
    let text: String = String::from_utf8_lossy(&bytes[..used]).chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { ' ' }).collect();
    let text = text.trim();
    if text.is_empty() { None } else { Some(text.to_owned()) }
}

pub(crate) struct Session<'a> {
    prepared: &'a PreparedDds, network: crate::scenario_network::Namespace,
    initial: crate::scenario_scene::InitialNetwork, time: crate::scenario_scene::TimeNamespace,
    root: Arc<crate::workload_fs::Root>, channels: Option<crate::scenario_scene::Channels>,
    ready_read: File, ready_write: Option<File>, pid_read: Option<File>, pid_write: Option<File>,
    gate_read: Option<File>, gate_write: Option<File>, worker_audit: Channel, worker_sender: Option<File>,
    runtime_audit: Channel, runtime_sender: Option<File>, worker: Option<(Child, File)>,
    binding: crate::attachment::Binding, operations: Option<Operations>,
    worker_closed: bool, runtime_closed: bool,
}
impl<'a> Session<'a> {
    pub(crate) fn prepare(prepared: &'a PreparedDds, libraries: &crate::workload_fs::Libraries) -> Result<Self> {
        prepared.authorization.revalidate()?;
        let root = Arc::new(crate::workload_fs::Root::prepare_dds_worker(libraries)?);
        let initial = crate::scenario_scene::InitialNetwork::pin()?;
        let network = crate::scenario_network::Namespace::create()?;
        let time = crate::scenario_scene::TimeNamespace::pin()?;
        let channels = crate::scenario_scene::Channels::create()?;
        let [ready_read, ready_write] = pipe(true)?; let [pid_read, pid_write] = pipe(false)?;
        let [gate_read, gate_write] = pipe(false)?;
        let (worker_audit, worker_sender) = Channel::pair()?; let (runtime_audit, runtime_sender) = Channel::pair()?;
        let mut contract = [0u8; 32];
        for (i, byte) in contract.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&prepared.profile.sha256[i * 2..i * 2 + 2], 16).map_err(|_| "invalid simulation profile digest")?;
        }
        let binding = crate::attachment::Binding::fresh(crate::attachment::identifier()?, crate::attachment::identifier()?,
            crate::attachment::identifier()?, crate::attachment::identifier()?, contract)?;
        Ok(Self { prepared, network, initial, time, root, channels: Some(channels), ready_read, ready_write: Some(ready_write),
            pid_read: Some(pid_read), pid_write: Some(pid_write), gate_read: Some(gate_read), gate_write: Some(gate_write),
            worker_audit, worker_sender: Some(worker_sender), runtime_audit, runtime_sender: Some(runtime_sender),
            worker: None, binding, operations: None, worker_closed: false, runtime_closed: false })
    }
    pub(crate) fn start_worker(&mut self, enrollment: File) -> Result<()> {
        self.prepared.authorization.revalidate()?;
        let worker = crate::scenario_worker::Launch { worker: &self.prepared.worker, root: Arc::clone(&self.root),
            credentials: &self.prepared.credentials, network: &self.network, endpoint: &self.channels.as_ref().ok_or("scene channels missing")?.worker,
            ready: self.ready_write.as_ref().ok_or("worker ready pipe missing")?, runtime_pid: self.pid_read.as_ref().ok_or("worker PID pipe missing")?,
            profile: &self.prepared.profile.image, time: &self.time, initial_network: &self.initial,
            audit: self.worker_sender.as_ref().ok_or("worker audit sender missing")?, binding: self.binding }.spawn(enrollment)?;
        self.worker = Some(worker);
        self.ready_write.take(); self.pid_read.take(); self.worker_sender.take();
        Ok(())
    }
    pub(crate) fn runtime_arguments(&self, launch: &crate::supervisor::Launch) -> Result<(Vec<String>, Vec<i32>, (i32, i32))> {
        if launch.process.identity != Some((10001, 10001)) { return Err("SROS application requires its dedicated UID/GID".into()); }
        let worker = self.worker.as_ref().ok_or("simulation worker not started")?;
        let until = crate::attachment::monotonic_ns()?.checked_add(3_600_000_000_000).ok_or("scene deadline overflow")?;
        let (args, fds) = crate::scenario_scene::RuntimeArgs { environment: &launch.process.id, case_id: &self.prepared.case_id,
            reviewed: &launch.arguments, endpoint: &self.channels.as_ref().ok_or("scene channels missing")?.runtime,
            worker_pid: worker.0.id(), profile_bytes: self.prepared.profile.bytes, profile_sha256: &self.prepared.profile.sha256,
            time_fd: self.time.fd(), audit_fd: self.runtime_sender.as_ref().ok_or("runtime audit sender missing")?.as_raw_fd(),
            gate_fd: self.gate_read.as_ref().ok_or("runtime gate missing")?.as_raw_fd(), binding: self.binding, until_ns: until }.build()?;
        Ok((args, fds, (self.network.fd(), self.prepared.profile.image.0.as_raw_fd())))
    }
    pub(crate) fn runtime_started(&mut self, pid: u32) -> Result<()> {
        let mut writer = self.pid_write.take().ok_or("runtime PID pipe missing")?;
        writer.write_all(&u64::from(pid).to_le_bytes()).map_err(|_| "could not deliver runtime identity")?; drop(writer);
        self.runtime_sender.take(); self.gate_read.take();
        let until = Instant::now() + Duration::from_secs(15); let mut bytes = [0u8; 2]; let mut used = 0;
        loop {
            if Instant::now() >= until || crate::supervisor::stopping() {
                return Err(self.worker_start_failure("simulation worker readiness timed out or was stopped"));
            }
            let mut p = libc::pollfd { fd: self.ready_read.as_raw_fd(), events: libc::POLLIN | libc::POLLHUP, revents: 0 };
            let result = unsafe { libc::poll(&mut p, 1, 100) };
            if result < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                return Err(self.worker_start_failure("simulation worker readiness failed"));
            }
            if result <= 0 { continue; }
            match self.ready_read.read(&mut bytes[used..]) {
                Ok(0) if used == 1 && bytes[0] == b'R' => break,
                Ok(0) => return Err(self.worker_start_failure("simulation worker did not become ready")),
                Ok(n) => { used += n; if used > 1 { return Err(self.worker_start_failure("invalid simulation worker readiness")); } },
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => {},
                Err(_) => return Err(self.worker_start_failure("simulation worker readiness failed")),
            }
        }
        self.channels.take();
        self.network.matches(pid)?;
        self.network.matches(self.worker.as_ref().ok_or("simulation worker missing")?.0.id())?;
        self.time.matches(pid)?;
        self.time.matches(self.worker.as_ref().ok_or("simulation worker missing")?.0.id())?;
        self.prepared.authorization.revalidate()?;
        Ok(())
    }
    fn worker_start_failure(&mut self, reason: &str) -> String {
        let mut details = Vec::new();
        if let Some((child, pidfd)) = self.worker.as_mut() {
            let mut p = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            unsafe { libc::poll(&mut p, 1, 1000); }
            match child.try_wait() {
                Ok(Some(status)) => details.push(format!("worker {status}")),
                Ok(None) => details.push("worker still running".into()),
                Err(_) => details.push("worker exit status unavailable".into()),
            }
            if let Some(stderr) = child.stderr.as_mut().and_then(startup_diagnostic) {
                details.push(format!("stderr: {stderr}"));
            }
        }
        if let Some(channels) = self.channels.as_mut() {
            if let Some(diagnostic) = startup_diagnostic(&mut channels.runtime.data[2]) {
                details.push(format!("diagnostic: {diagnostic}"));
            }
        }
        if details.is_empty() { reason.into() } else { format!("{reason} ({})", details.join("; ")) }
    }
    pub(crate) fn activate(&mut self, group: &crate::cgroup::Group, app_pid: u32,
        callback: &mut dyn FnMut(&SimulationDdsObservation) -> Result<u64>) -> Result<SimulationDdsObservation> {
        let worker = self.worker.as_ref().ok_or("simulation worker missing")?;
        let pid = worker.0.id(); let ticks = process_start(pid)?;
        let (cgroup_device, cgroup_inode) = group.observed_member(pid)?;
        let peer = crate::attachment::Peer::pin(crate::attachment::Credentials { pid, uid: 10009, gid: 10009 })?;
        self.network.matches(pid)?; self.network.matches(app_pid)?; self.time.matches(pid)?; self.time.matches(app_pid)?;
        if !peer.live() || process_start(pid)? != ticks { return Err("simulation worker identity changed before activation".into()); }
        let observed = SimulationDdsObservation { session: self.binding.session, pid, start_ticks: ticks, cgroup_device, cgroup_inode,
            netns_device: self.network.device, netns_inode: self.network.inode, worker_sha256: self.prepared.worker.sha256.clone() };
        let active = callback(&observed)?;
        if !peer.live() || process_start(pid)? != ticks { return Err("simulation worker exited before runtime release".into()); }
        self.network.matches(pid)?; self.network.matches(app_pid)?; self.time.matches(pid)?; self.time.matches(app_pid)?;
        self.prepared.authorization.revalidate()?;
        self.operations = Some(Operations::new(&self.binding.session.iter().map(|b| format!("{b:02x}")).collect::<String>(), active)?);
        Ok(observed)
    }
    /// Keep the application behind its startup gate until every independently
    /// admitted driver is observed and its exclusive lease is published.
    pub(crate) fn release(&mut self, group: &crate::cgroup::Group, app_pid: u32, observed: &SimulationDdsObservation) -> Result<()> {
        if self.operations.is_none() { return Err("simulation audit not active".into()); }
        let worker = self.worker.as_ref().ok_or("simulation worker missing")?;
        let pid = worker.0.id();
        let peer = crate::attachment::Peer::pin(crate::attachment::Credentials { pid, uid: 10009, gid: 10009 })?;
        if pid != observed.pid || !peer.live() || process_start(pid)? != observed.start_ticks ||
            group.observed_member(pid)? != (observed.cgroup_device, observed.cgroup_inode) {
            return Err("simulation worker identity changed before runtime release".into());
        }
        self.network.matches(pid)?; self.network.matches(app_pid)?; self.time.matches(pid)?; self.time.matches(app_pid)?;
        self.prepared.authorization.revalidate()?;
        let mut gate = self.gate_write.take().ok_or("runtime start gate missing")?;
        gate.write_all(b"G").map_err(|_| "could not release authorized runtime")?; drop(gate);
        Ok(())
    }
    pub(crate) fn drain(&mut self, app: (u32, u32, u32, &File)) -> Result<()> {
        let worker = self.worker.as_ref().ok_or("simulation worker missing")?;
        let operations = self.operations.as_mut().ok_or("simulation audit not active")?;
        for _ in 0..256 {
            let mut progress = false;
            if !self.runtime_closed {
                match self.runtime_audit.receive(app.3, app.0, app.1, app.2)? {
                    Packet::Data(bytes) => { operations.ingest(Source::Runtime, &bytes, crate::attachment::monotonic_ns()?)?; progress = true; }
                    Packet::Pending => {}, Packet::Closed => { self.runtime_closed = true; progress = true; }
                }
            }
            if !self.worker_closed {
                match self.worker_audit.receive(&worker.1, worker.0.id(), 10009, 10009)? {
                    Packet::Data(bytes) => { operations.ingest(Source::Worker, &bytes, crate::attachment::monotonic_ns()?)?; progress = true; }
                    Packet::Pending => {}, Packet::Closed => { self.worker_closed = true; progress = true; }
                }
            }
            if !progress { break; }
        }
        Ok(())
    }
    pub(crate) fn closed(&self) -> bool { self.runtime_closed || self.worker_closed }
    pub(crate) fn worker_exited(&self) -> Result<bool> {
        let (child, pidfd) = self.worker.as_ref().ok_or("simulation worker missing")?;
        child_exited(pidfd, child.id())
    }
    pub(crate) fn finish(&mut self, app: (u32, u32, u32, &File), reason: &str,
        callback: &mut dyn FnMut(Option<u8>, Option<u8>, &str, &[SimulationDdsOperation]) -> Result<()>) -> Result<()> {
        let pidfd = self.worker.as_ref().ok_or("simulation worker missing")?.1.as_raw_fd();
        unsafe { libc::syscall(libc::SYS_pidfd_send_signal, pidfd, libc::SIGTERM, std::ptr::null::<libc::siginfo_t>(), 0); }
        let deadline = Instant::now() + Duration::from_secs(5);
        while !(self.runtime_closed && self.worker_closed) {
            self.drain(app)?;
            if Instant::now() >= deadline { return Err("simulation audit channels did not drain to EOF".into()); }
            if !(self.runtime_closed && self.worker_closed) { std::thread::sleep(Duration::from_millis(5)); }
        }
        loop {
            let (child, pidfd) = self.worker.as_ref().ok_or("simulation worker missing")?;
            if child_exited(pidfd, child.id())? { break; }
            if Instant::now() >= deadline { return Err("simulation worker did not exit after audit drain".into()); }
            std::thread::sleep(Duration::from_millis(5));
        }
        let (mut worker, _) = self.worker.take().ok_or("simulation worker missing")?;
        let status = worker.wait().map_err(|_| "simulation worker status unavailable")?;
        let code = status.code().and_then(|value| u8::try_from(value).ok());
        let signal = status.signal().and_then(|value| u8::try_from(value).ok());
        if code.is_some() == signal.is_some() { return Err("invalid simulation worker exit status".into()); }
        let finished = crate::attachment::monotonic_ns()?;
        let operations = self.operations.take().ok_or("simulation audit not active")?.finish(finished)?
            .into_iter().map(|item| SimulationDdsOperation { topic: item.topic, action: item.action, result: item.result, count: item.count,
                first_ns: item.first_ns, last_ns: item.last_ns, first_payload: item.first_payload, last_payload: item.last_payload,
                payload_chain: item.payload_chain.map(|bytes| bytes.iter().map(|b| format!("{b:02x}")).collect()) }).collect::<Vec<_>>();
        callback(code, signal, reason, &operations)
    }
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        if let Some((mut child, _)) = self.worker.take() { let _ = child.kill(); let _ = child.wait(); }
    }
}
fn process_start(pid: u32) -> Result<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| "simulation worker status unavailable")?;
    let rest = text.rsplit_once(')').ok_or("invalid worker status")?.1.trim_start();
    let fields: Vec<_> = rest.split_ascii_whitespace().collect();
    if fields.first().is_none_or(|v| *v == "Z" || *v == "X") { return Err("simulation worker is not live".into()); }
    fields.get(19).ok_or("worker start time missing")?.parse().map_err(|_| "invalid worker start time".into())
}
pub(crate) fn child_exited(pidfd: &File, pid: u32) -> Result<bool> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    if unsafe { libc::waitid(libc::P_PIDFD, pidfd.as_raw_fd() as libc::id_t, &mut info,
        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) } != 0 { return Err("simulation child identity is no longer pinned".into()); }
    match unsafe { info.si_pid() } { 0 => Ok(false), found if found == pid as i32 => Ok(true), _ => Err("simulation child identity changed".into()) }
}
