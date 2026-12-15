//! Bounded local VM supervisor. It receives fully admitted images and reviewed
//! argument vectors. Enrollment, namespace creation, identity drop and immutable
//! descriptor inheritance complete before the first VM instruction executes.
//! Attached native providers share the deployment shutdown boundary while using
//! a separate cgroup, host identity and filesystem.
use crate::{
    audit::Events,
    cgroup::{Hierarchy, Workload},
    manifest::{Process, Result},
    recovery::Instance,
    verification::FrozenFile,
};
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

static STOP: AtomicBool = AtomicBool::new(false);
static SIGNALS: AtomicBool = AtomicBool::new(false);
const STOP_GRACE: Duration = Duration::from_secs(2);
const STOP_SETTLE: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
// Legacy providers do not pin their VM through RELEASE. Keep the existing
// fail-stop interval for loss of such a provider, never for a state observer.
const LEGACY_DRIVER_LOSS_GRACE: Duration = Duration::from_millis(250);
/// A private read-only copy of the sealed image. VM's normal no-follow loader
/// accepts this regular path without weakening its symlink rejection policy.
pub const IMAGE_PATH: &str = "/wros-images/wros-admitted.wasm";
pub fn image_path(_vm: &Process, index: Option<usize>) -> String {
    index.map(crate::manifest::libraries::image_path).unwrap_or_else(|| IMAGE_PATH.into())
}

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}
pub struct Signals {
    saved: Vec<(i32, libc::sigaction)>,
    owns: bool,
}
impl Signals {
    pub fn install() -> Result<Self> {
        if SIGNALS.swap(true, Ordering::SeqCst) {
            return Ok(Self {
                saved: Vec::new(),
                owns: false,
            });
        }
        STOP.store(false, Ordering::SeqCst);
        let mut saved = Self {
            saved: Vec::new(),
            owns: true,
        };
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = stop as *const () as usize;
            unsafe {
                libc::sigemptyset(&mut action.sa_mask);
            }
            if unsafe { libc::sigaction(signal, &action, &mut old) } != 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            saved.saved.push((signal, old));
        }
        Ok(saved)
    }
}
impl Drop for Signals {
    fn drop(&mut self) {
        for (signal, old) in &self.saved {
            unsafe {
                libc::sigaction(*signal, old, std::ptr::null_mut());
            }
        }
        if self.owns {
            SIGNALS.store(false, Ordering::SeqCst);
        }
    }
}
pub fn stopping() -> bool {
    STOP.load(Ordering::SeqCst)
}

pub struct Launch {
    pub process: Process,
    pub module: FrozenFile,
    pub libraries: Vec<FrozenFile>,
    pub arguments: Vec<String>,
    pub private_workspace: bool,
    pub drivers: Vec<crate::driver::Launch>,
    /// Owned through reaping. Never pass a bare fd supplied by the manifest.
    pub attestation: Option<File>,
}
/// Snapshot from the actual isolated supervisor after signed provider bootstrap.
pub struct SimulationDriverObservation {
    pub id: String, pub version: String, pub sha256: String, pub signer_sha256: String,
    pub hardware_id: String, pub pid: u32, pub uid: u32, pub gid: u32, pub start_ticks: u64,
    pub cgroup_device: u64, pub cgroup_inode: u64, pub session: [u8; 16], pub contract: [u8; 32],
    #[cfg(feature = "scenario-isolated")]
    pub lease: Option<File>,
}
/// Kernel-observed identity for the pinned, dedicated SROS worker.
#[cfg(feature = "scenario-isolated")]
#[derive(Clone)]
pub struct SimulationDdsObservation {
    pub session: [u8; 16], pub pid: u32, pub start_ticks: u64,
    pub cgroup_device: u64, pub cgroup_inode: u64, pub netns_device: u64, pub netns_inode: u64,
    pub worker_sha256: String,
}
#[cfg(feature = "scenario-isolated")]
pub struct SimulationDdsOperation {
    pub topic: String, pub action: String, pub result: String, pub count: u64,
    pub first_ns: u64, pub last_ns: u64, pub first_payload: Option<String>, pub last_payload: Option<String>,
    pub payload_chain: Option<String>,
}
#[cfg(feature = "scenario-isolated")]
pub struct SimulationDdsHooks<'a> {
    pub prepared: &'a PreparedDds,
    pub active: &'a mut dyn FnMut(&SimulationDdsObservation) -> Result<u64>,
    pub terminal: &'a mut dyn FnMut(Option<u8>, Option<u8>, &str, &[SimulationDdsOperation]) -> Result<()>,
}
#[cfg(not(feature = "scenario-isolated"))]
pub struct SimulationDdsHooks<'a> { _unused: std::marker::PhantomData<&'a ()> }
/// All material is admitted and sealed before any scenario child is created.
#[cfg(feature = "scenario-isolated")]
pub struct PreparedDds {
    pub(crate) case_id: String,
    pub(crate) authorization: crate::simulation_dds::Dds,
    pub(crate) worker: crate::scenario_worker::Worker,
    pub(crate) profile: crate::scenario_profile::Profile,
    pub(crate) credentials: crate::simulation_dds::CredentialSnapshot,
}
#[cfg(feature = "scenario-isolated")]
pub fn prepare_simulation_dds(case_id: &str, dds: &crate::simulation_dds::Dds, template: &FrozenFile,
    template_sha: &str, generation: u64, bundle: &Path) -> Result<PreparedDds> {
    if !matches!(case_id, "deployment" | "permission-denial" | "message-surge" | "navigation-operation") {
        return Err("invalid prepared DDS scenario".into());
    }
    dds.revalidate()?;
    let worker = crate::scenario_worker::Worker::admit(bundle)?;
    let profile = crate::scenario_profile::Profile::compile(template, template_sha, dds.evidence.domain, generation, bundle)?;
    let credentials = dds.snapshot()?;
    dds.revalidate()?;
    Ok(PreparedDds { case_id: case_id.into(), authorization: dds.clone(), worker, profile, credentials })
}
#[cfg(feature = "scenario-isolated")]
impl SimulationDriverObservation {
    pub fn publish_lease(&self, record: &str) -> Result<()> {
        crate::scenario_driver_leases::publish(self.lease.as_ref().ok_or("simulation driver lease missing")?, record)
    }
}
struct RunningDriver {
    observation: Option<std::io::PipeReader>,
    child: Option<Child>,
    pidfd: Option<File>,
    clients: std::collections::BTreeSet<String>,
    hardware: Option<File>,
    #[cfg(feature = "scenario-isolated")]
    session: [u8; 16],
    #[cfg(feature = "scenario-isolated")]
    lease: Option<crate::scenario_driver_leases::Lease>,
    ended: Option<Instant>,
    output: DiagnosticBudget,
}
struct Running {
    disk: Option<crate::workload_fs::DiskRoot>,
    child: Option<Child>,
    pidfd: Option<File>,
    state: Instance,
    generation: u64,
    restarts: u32,
    next: Option<Instant>,
    failed: bool,
    output: DiagnosticBudget,
    started: bool,
    drivers: Vec<RunningDriver>,
    guest_observation: Option<crate::guest_observation::Observer>,
    #[cfg(feature = "scenario-isolated")]
    diagnostic: Option<crate::scenario_crash::Observer>,
    #[cfg(feature = "scenario-isolated")]
    crash_seen: bool,
}
struct Session<'a> {
    scratch: &'a Path,
    hierarchy: Hierarchy,
    launches: &'a [Launch],
    slots: Vec<Running>,
    events: &'a Events,
    journal: Option<&'a mut crate::state::Journal>,
    transaction: &'a mut crate::state::deployment::Transaction,
    driver_groups: Vec<std::ops::Range<usize>>,
    pending: std::collections::BTreeMap<String, Vec<(usize, usize, crate::driver::Bootstrap)>>,
    roots: Vec<std::sync::Arc<crate::workload_fs::Root>>,
    receipt: Option<&'a mut crate::receipt::Receipt>,
    guest_template: Option<Vec<u8>>,
    simulation: bool,
    #[cfg(feature = "scenario-isolated")]
    crash: bool,
    #[cfg(feature = "scenario-isolated")]
    scene: Option<crate::scenario_session::Session<'a>>,
    #[cfg(feature = "scenario-isolated")]
    scene_group: Option<usize>,
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        let _ = self.force_stop();
    }
}
fn signal(pidfd: &File, number: i32) {
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            number,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        );
    }
}
fn nonblocking(fd: i32) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

// Use the reviewed attachment, never a guest-supplied alias or an unrelated
// state import in a VM with multiple drivers.
fn pins_observer(provider: &crate::driver::Launch) -> bool {
    provider.artifact.attachment.as_ref()
        .and_then(|attachment| attachment.aimdk)
        .and_then(|route| route.extra_platform())
        .is_some_and(|platform| platform.id == "robot_state")
}

fn finish_driver(
    driver: &mut RunningDriver,
    id: &str,
    generation: u64,
    events: &Events,
    deadline: Instant,
) -> Result<()> {
    while let Some(child) = &mut driver.child {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            output(child, "Driver", id, generation, &mut driver.output, events);
            driver.child = None;
            driver.pidfd = None;
            events.send(format!("INFO Driver {id:?} exit {status}"));
            return if status.success() {
                Ok(())
            } else {
                Err(format!("native driver {id:?} failed: {status}"))
            };
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || stopping() || events.failed() {
            break;
        }
        std::thread::sleep(POLL_INTERVAL.min(remaining));
    }
    Ok(())
}
/// Retain an object above the standard I/O descriptors even when the caller starts
/// with stdin/stdout/stderr closed. Command's redirection must not replace it.
pub fn retained(file: File) -> Result<File> {
    let fd = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}
/// Copy one sealed admission fd into the unshared root before its read-only
/// remount. This function runs after fork and uses only fixed storage and syscalls.
unsafe fn copy_image(module: i32, name: &std::ffi::CStr, uid: u32, gid: u32) -> std::io::Result<()> {
    copy_frozen(module, name, uid, gid, 0o400, crate::manifest::libraries::MAX_IMAGE_BYTES)
}
pub(crate) unsafe fn copy_frozen(module: i32, name: &std::ffi::CStr, uid: u32, gid: u32, mode: u32, limit: u64) -> std::io::Result<()> {
    let fail = std::io::Error::last_os_error;
    let required = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    let seals = libc::fcntl(module, libc::F_GET_SEALS);
    if seals < 0 || seals & required != required {
        return Err(std::io::Error::from_raw_os_error(libc::EPERM));
    }
    let target = libc::open(
        name.as_ptr(),
        libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC,
        0o600,
    );
    if target < 0 {
        return Err(fail());
    }
    // Anonymous shmem has no bindable user mount on all supported kernels.
    // Copy immutable admitted bytes inside the already bounded child group.
    // The allocation-free loop also bounds syscall work if admission is ever
    // called through another trusted embedding rather than the CLI.
    let mut offset = 0i64;
    let mut buffer = [0u8; 32768];
    loop {
        let n = libc::pread64(module, buffer.as_mut_ptr().cast(), buffer.len(), offset);
        if n < 0 {
            if fail().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(fail());
        }
        if n == 0 {
            break;
        }
        offset += n as i64;
        if offset as u64 > limit {
            return Err(std::io::Error::from_raw_os_error(libc::EFBIG));
        }
        let mut done = 0usize;
        while done < n as usize {
            let wrote =
                libc::write(target, buffer.as_ptr().add(done).cast(), n as usize - done);
            if wrote < 0 {
                if fail().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(fail());
            }
            if wrote == 0 {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }
            done += wrote as usize;
        }
    }
    // Service managers normally impose umask 0077. Pin the admitted
    // image to the final guest identity and exact read-only mode rather
    // than depending on the caller's mask or world-readable access.
    // The private mount is made read-only before credentials are dropped.
    if libc::fchown(target, uid, gid) != 0 || libc::fchmod(target, mode) != 0 {
        return Err(fail());
    }
    if libc::close(target) != 0 {
        return Err(fail());
    }
    Ok(())
}
fn spawn(runtime: &File, root: std::sync::Arc<crate::workload_fs::Root>, disk: &crate::workload_fs::DiskRoot, launch: &Launch, enrollment: File, extra: &[String], inherited: &[i32],
    scene: Option<(i32, i32)>) -> Result<(Child, File)> {
    use std::os::unix::fs::FileExt;
    let enrollment = retained(enrollment)?;
    let join = enrollment.as_raw_fd();
    if launch.libraries.len() != launch.process.libraries.ordered.len() {
        return Err("incomplete private Wasm image set".into());
    }
    crate::manifest::libraries::image_budget(&launch.module.0, &launch.libraries)?;
    let target = disk.target.clone();
    let attest = launch.attestation.is_some();
    let private_workspace = launch.private_workspace;
    let staged = |index| std::ffi::CString::new(image_path(&launch.process, index).trim_start_matches('/'))
        .map_err(|e| e.to_string());
    let mut image_files = vec![(launch.module.0.as_raw_fd(), staged(None)?)];
    for (index, image) in launch.libraries.iter().enumerate() {
        image_files.push((image.0.as_raw_fd(), staged(Some(index))?));
    }
    let exe = runtime.as_raw_fd();
    let mut magic = [0; 2];
    runtime.read_exact_at(&mut magic, 0).map_err(|e| e.to_string())?;
    // A trusted script's interpreter reopens the script descriptor after exec.
    // An ELF runtime consumes its inode in exec and needs no retained handle.
    let script = (magic == *b"#!").then_some(exe);
    let (uid, gid) = launch.process.identity.ok_or("missing guest identity")?;
    let parent = unsafe { libc::getpid() };
    let affinity = launch
        .process
        .cpus
        .as_ref()
        .map(crate::placement::Set::affinity);
    let mut command = Command::new(format!("/proc/self/fd/{exe}"));
    if extra.is_empty() {
        command.args(&launch.arguments);
    } else {
        if launch.arguments.len() < 2 || launch.arguments[launch.arguments.len() - 2] != "--run" {
            return Err("attachment requires a final VM run argument".into());
        }
        let (setup, run) = launch.arguments.split_at(launch.arguments.len() - 2);
        command.args(setup).args(extra).args(run);
    }
    let inherited = inherited.to_vec();
    let (mut mount_errors, errors) = std::io::pipe().map_err(|e| e.to_string())?;
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Every syscall below is allocation-free and async-signal-safe after fork.
    // cgroup enrollment is performed by the child (PID 0) before dropping root.
    unsafe {
        command.pre_exec(move || {
            let fail = || std::io::Error::last_os_error();
            let stage = |name: &[u8]| {
                libc::write(errors.as_raw_fd(), name.as_ptr().cast(), name.len());
            };
            stage(b"enroll ");
            if libc::write(join, b"0".as_ptr().cast(), 1) != 1 {
                return Err(fail());
            }
            if let Some(mask) = &affinity {
                if libc::sched_setaffinity(
                    0,
                    std::mem::size_of_val(mask.as_slice()),
                    mask.as_ptr().cast(),
                ) != 0
                {
                    return Err(fail());
                }
            }
            stage(b"namespace ");
            let net = if let Some((namespace, _)) = scene {
                if libc::setns(namespace, libc::CLONE_NEWNET) != 0 { return Err(fail()); }
                0
            } else { libc::CLONE_NEWNET };
            if libc::unshare(
                net | libc::CLONE_NEWIPC
                    | libc::CLONE_NEWUTS
                    | libc::CLONE_NEWCGROUP
                    | libc::CLONE_NEWNS,
            ) != 0
            {
                return Err(fail());
            }
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) != 0
            {
                return Err(fail());
            }
            stage(b"reopen mounts ");
            root.repin_mounts()?;
            let mount_flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
            let point = target.as_c_str();
            let seal_flags = libc::MS_REMOUNT | libc::MS_RDONLY | mount_flags | libc::MS_BIND;
            stage(b"disk root ");
            if libc::mount(point.as_ptr(), point.as_ptr(), std::ptr::null(),
                           libc::MS_BIND, std::ptr::null()) != 0 {
                return Err(fail());
            }
            if libc::chdir(point.as_ptr()) != 0 { return Err(fail()); }
            stage(b"mounts ");
            root.mount(errors.as_raw_fd())?;
            if private_workspace {
                stage(b"private disk workspace ");
                let path = c"scratch".as_ptr();
                if libc::mkdir(path, 0o700) != 0
                    || libc::chown(path, uid, gid) != 0
                    || libc::mount(path, path, std::ptr::null(), libc::MS_BIND, std::ptr::null()) != 0
                    || libc::mount(std::ptr::null(), path, std::ptr::null(),
                                   libc::MS_BIND | libc::MS_REMOUNT | mount_flags, std::ptr::null()) != 0
                {
                    return Err(fail());
                }
            }
            if attest {
                // CLONE_NEWCGROUP was entered after enrollment. Mount only the
                // VM's private subtree so attestation can check its actual limits.
                stage(b"read-only workload cgroup ");
                if libc::mkdir(c"sys".as_ptr(), 0o755) != 0
                    || libc::mkdir(c"sys/fs".as_ptr(), 0o755) != 0
                    || libc::mkdir(c"sys/fs/cgroup".as_ptr(), 0o755) != 0
                    || libc::mount(c"none".as_ptr(), c"sys/fs/cgroup".as_ptr(), c"cgroup2".as_ptr(),
                        libc::MS_RDONLY | mount_flags, std::ptr::null()) != 0
                { return Err(fail()); }
            }
            stage(b"images ");
            for (image, name) in &image_files {
                copy_image(*image, name, uid, gid)?;
            }
            if let Some((_, profile)) = scene {
                copy_frozen(profile, c"run/wros/profile/worker.bin", uid, gid, 0o400, 16 * 1024 * 1024)?;
            }
            if libc::mount(
                std::ptr::null(),
                point.as_ptr(),
                std::ptr::null(),
                seal_flags,
                std::ptr::null(),
            ) != 0
            {
                return Err(fail());
            }
            stage(b"chroot ");
            if libc::chroot(point.as_ptr()) != 0 || libc::chdir(c"/".as_ptr()) != 0 {
                return Err(fail());
            }
            stage(b"identity ");
            #[cfg(feature = "scenario-isolated")]
            let role = if scene.is_some() { crate::containment::Role::ScenarioVm } else { crate::containment::Role::Vm };
            #[cfg(not(feature = "scenario-isolated"))]
            let role = crate::containment::Role::Vm;
            finish_child((uid, gid), parent, role)?;
            stage(b"exec");
            for fd in inherited.iter().copied().chain(script) {
                if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                    return Err(fail());
                }
            }
            Ok(())
        });
    }
    let result = spawn_pinned(command, "VM");
    if let Err(error) = result {
        let mut detail = String::new();
        let _ = (&mut mount_errors).take(512).read_to_string(&mut detail);
        return Err(if detail.is_empty() { error } else { format!("{error} ({detail})") });
    }
    result
}


/// Common allocation-free restrictions installed in the child before exec.
/// The child has already enrolled in its cgroup and entered its namespaces.
pub(crate) unsafe fn finish_child((uid, gid): (u32, u32), parent: libc::pid_t, role: crate::containment::Role) -> std::io::Result<()> {
    let fail = std::io::Error::last_os_error;
    if libc::setsid() < 0 {
        return Err(fail());
    }
    let core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let files = libc::rlimit {
        rlim_cur: 256,
        rlim_max: 256,
    };
    if libc::setrlimit(libc::RLIMIT_CORE, &core) != 0
        || libc::setrlimit(libc::RLIMIT_NOFILE, &files) != 0
    {
        return Err(fail());
    }
    libc::umask(0o077);
    // Libraries that reopen an inherited pipe through /proc/self/fd must
    // see the final guest owner. Both pipe ends remain pinned by descriptors.
    for fd in [1, 2] {
        if libc::fchown(fd, uid, gid) != 0 {
            return Err(fail());
        }
    }
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
        || libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0
    {
        return Err(fail());
    }
    if libc::setgroups(0, std::ptr::null()) != 0
        || libc::setresgid(gid, gid, gid) != 0
        || libc::setresuid(uid, uid, uid) != 0
    {
        return Err(fail());
    }
    // Credential changes clear PDEATHSIG, so arm it afterwards and close the
    // race by checking the original parent. A dead supervisor cannot authorize exec.
    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0
        || libc::getppid() != parent
    {
        return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
    }
    if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
        return Err(fail());
    }
    crate::containment::restrict_workload(role)?;
    if libc::syscall(
        libc::SYS_close_range,
        3u32,
        u32::MAX,
        libc::CLOSE_RANGE_CLOEXEC,
    ) != 0
    {
        return Err(fail());
    }
    Ok(())
}

pub(crate) fn spawn_pinned(mut command: Command, role: &str) -> Result<(Child, File)> {
    let mut child = command
        .spawn()
        .map_err(|e| format!("{role} admission before exec failed: {e}"))?;
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) } as i32;
    if pidfd < 0 {
        let e = std::io::Error::last_os_error().to_string();
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let pidfd = unsafe { File::from_raw_fd(pidfd) };
    for fd in [
        child.stdout.as_ref().unwrap().as_raw_fd(),
        child.stderr.as_ref().unwrap().as_raw_fd(),
    ] {
        if let Err(e) = nonblocking(fd) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    }
    Ok((child, pidfd))
}
/// Combined stdout and stderr disclosure limit for one admitted VM generation.
#[derive(Default)]
struct DiagnosticBudget {
    retained: usize,
    reported_loss: bool,
}

impl DiagnosticBudget {
    fn admit(&mut self, read: usize) -> (usize, bool) {
        const LIMIT: usize = 8192;
        let keep = read.min(LIMIT - self.retained);
        self.retained += keep;
        let first_loss = keep < read && !self.reported_loss;
        self.reported_loss |= first_loss;
        (keep, first_loss)
    }
}

fn output(child: &mut Child, role: &str, id: &str, generation: u64, budget: &mut DiagnosticBudget, events: &Events) {
    let mut buffer = [0u8; 4096];
    // Bound work per stream even while the other stream or another VM is busy.
    for (stream, pipe) in [
        ("stdout", child.stdout.as_mut().map(|v| v as &mut dyn Read)),
        ("stderr", child.stderr.as_mut().map(|v| v as &mut dyn Read)),
    ] {
        let Some(pipe) = pipe else { continue };
        for _ in 0..4 {
            match pipe.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => {
                    let (keep, first_loss) = budget.admit(n);
                    if keep > 0 {
                        events.send(format!(
                            "INFO {role} {id:?} diagnostic generation {generation} {stream} {:?}",
                            String::from_utf8_lossy(&buffer[..keep])
                        ));
                    }
                    if first_loss {
                        events.send(format!(
                            "WARNING {role} {id:?} generation {generation} diagnostic byte limit reached on {stream}; subsequent output omitted"
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
}
impl Session<'_> {
    fn check_start(&mut self) -> Result<()> {
        if stopping() {
            if let Some(journal) = &mut self.journal {
                journal.stop(false)?;
            }
            return Err("operator stop before VM start".into());
        }
        if self.events.failed() {
            return Err("audit failure before VM start".into());
        }
        Ok(())
    }

    fn start(&mut self, index: usize, runtime: &File) -> Result<()> {
        self.check_start()?;
        let slot = &mut self.slots[index];
        if slot.started {
            self.transaction.revalidate()?;
        }
        let generation = if !slot.started {
            slot.state.operator_start()
        } else {
            slot.state.recover(slot.generation)
        }
        .ok_or("restart state denied")?;
        if let Some(journal) = &mut self.journal {
            journal.begin(
                &self.launches[index].process.id,
                generation,
                slot.started,
                self.launches[index].process.restart_limit,
            )?;
        }
        self.hierarchy.children[index].drain()?;
        self.hierarchy.children[index].verify_placement(&self.launches[index].process)?;
        let enrollment = self.hierarchy.children[index].enrollment()?;
        self.check_start()?;
        let launch = &self.launches[index];
        let parent = self.scratch;
        self.slots[index].disk = Some(crate::workload_fs::DiskRoot::create(parent)?);
        let mut bootstraps = Vec::with_capacity(launch.drivers.len());
        let mut arguments = Vec::new();
        let mut inherited: Vec<_> = launch.attestation.iter().map(AsRawFd::as_raw_fd).collect();
        #[cfg(not(feature = "scenario-isolated"))]
        let scene_setup = None;
        #[cfg(feature = "scenario-isolated")]
        let scene_setup = if let Some(scene) = &mut self.scene {
            if index != 0 { return Err("simulation SROS scene is bound to exactly one VM".into()); }
            let group = self.hierarchy.children.get(self.scene_group.ok_or("simulation worker cgroup missing")?).ok_or("simulation worker cgroup missing")?;
            group.drain()?;
            scene.start_worker(group.enrollment()?)?;
            let (scene_args, scene_fds, setup) = scene.runtime_arguments(launch)?;
            arguments.extend(scene_args);
            inherited.extend(scene_fds);
            Some(setup)
        } else { None };
        if let Some(readers) = self.pending.remove(&launch.process.id) {
            for (owner, route, bootstrap) in readers {
                let driver = &self.launches[owner].drivers[route];
                self.transaction.check_driver(&driver.artifact, &launch.process.id)?;
                let (args, fds) = bootstrap.vm_arguments(driver, &launch.process.id);
                arguments.extend(args);
                inherited.extend(fds);
                bootstraps.push((&driver.artifact, bootstrap));
            }
        }
        for (route, (driver, group)) in launch.drivers.iter().zip(self.driver_groups[index].clone()).enumerate() {
            self.check_start()?;
            let attachment = driver.artifact.attachment.as_ref().ok_or("missing driver attachment")?;
            if !attachment.serves(&launch.process.id) {
                return Err("driver client not approved".into());
            }
            for client in attachment.clients() {
                if !self.launches[index..].iter().any(|l| l.process.id == client) {
                    return Err("shared driver requires all approved clients at launch".into());
                }
                self.transaction.check_driver(&driver.artifact, client)?;
            }
            let group = &self.hierarchy.children[group];
            group.drain()?;
            #[cfg(feature = "scenario-isolated")]
            let lease = if self.simulation { Some(crate::scenario_driver_leases::Lease::acquire(&driver.artifact.hardware_id, group.events_file()?)?) } else { None };
            let hardware = crate::ownership::claim_driver(&driver.artifact.hardware_id)?;
            let (observation, signal) = if launch.attestation.is_some() {
                let (reader, writer) = std::io::pipe().map_err(|e| e.to_string())?;
                if unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                (Some(reader), Some(writer))
            } else { (None, None) };
            let ((provider, provider_pidfd), bootstrap) = crate::driver::start(driver, group.enrollment()?, signal)?;
            let provider_id = provider.id();
            // Take ownership before any subsequent provider, VM or bootstrap can fail.
            self.slots[index].drivers.push(RunningDriver {
                observation,
                child: Some(provider), pidfd: Some(provider_pidfd), ended: None,
                clients: attachment.clients().map(str::to_owned).collect(), hardware: Some(hardware),
                output: DiagnosticBudget::default(),
                #[cfg(feature = "scenario-isolated")]
                session: bootstrap.session(),
                #[cfg(feature = "scenario-isolated")]
                lease,
            });
            self.events.send(format!(
                "INFO Driver {:?} passed launch signature policy {:?}; PID {} in its dedicated cgroup",
                driver.artifact.id, driver.admission.verdict(), provider_id,
            ));
            let (route_args, route_fds) = bootstrap.vm_arguments(driver, &launch.process.id);
            self.events.send(format!("INFO VM {:?} attaching reviewed driver {:?}", launch.process.id, driver.artifact.id));
            arguments.extend(route_args);
            inherited.extend(route_fds);
            for client in attachment.clients().filter(|&id| id != launch.process.id) {
                self.pending.entry(client.to_owned()).or_default().push((index, route, bootstrap.additional_reader()?));
            }
            bootstraps.push((&driver.artifact, bootstrap));
        }
        self.check_start()?;
        let (guest_observer, guest_writer) = if index == 0 && !launch.process.crash_restart {
            match self.guest_template.as_ref() {
                Some(expected) => { let (observer, writer) = crate::guest_observation::Observer::pair(expected.clone())?; (Some(observer), Some(writer)) },
                None => (None, None),
            }
        } else { (None, None) };
        if let Some(writer) = &guest_writer {
            arguments.extend(["--guest-execution-fd".into(), writer.as_raw_fd().to_string()]);
            inherited.push(writer.as_raw_fd());
        }
        #[cfg(feature = "scenario-isolated")]
        let (diagnostic, diagnostic_writer) = if self.crash {
            let (uid, gid) = launch.process.identity.ok_or("simulation VM identity missing")?;
            let (reader, writer) = crate::scenario_crash::Observer::pair(uid, gid)?;
            arguments.extend(["--diagnostic-control-fd".into(), writer.as_raw_fd().to_string()]);
            inherited.push(writer.as_raw_fd());
            (Some(reader), Some(writer))
        } else { (None, None) };
        let (child, pidfd) = spawn(runtime, self.roots[index].clone(), self.slots[index].disk.as_ref().ok_or("missing private disk root")?, launch, enrollment, &arguments, &inherited, scene_setup)?;
        drop(guest_writer);
        #[cfg(feature = "scenario-isolated")]
        drop(diagnostic_writer);
        let child_id = child.id();
        self.slots[index].child = Some(child);
        self.slots[index].pidfd = Some(pidfd);
        self.slots[index].guest_observation = guest_observer;
        #[cfg(feature = "scenario-isolated")]
        { self.slots[index].diagnostic = diagnostic; self.slots[index].crash_seen = false; }
        for (driver, bootstrap) in bootstraps {
            self.check_start()?;
            self.transaction.check_driver(driver, &launch.process.id)?;
            bootstrap.deliver(self.slots[index].child.as_ref().unwrap(), launch.process.identity.unwrap(), self.simulation)?;
            self.events.send(format!("INFO Driver {:?} bootstrap delivered for authenticated TLS to VM {:?}", driver.id, launch.process.id));
        }
        #[cfg(feature = "scenario-isolated")]
        if let Some(scene) = &mut self.scene { scene.runtime_started(child_id)?; }
        self.events.send(format!(
            "INFO VM {:?} generation {} started with PID {}, no motion authority",
            launch.process.id, generation, child_id
        ));
        let slot = &mut self.slots[index];
        slot.generation = generation;
        slot.started = true;
        slot.next = None;
        slot.output = DiagnosticBudget::default();
        Ok(())
    }

    #[cfg(feature = "scenario-isolated")]
    fn simulation_drivers(&self, index: usize) -> Result<Vec<SimulationDriverObservation>> {
        let launch = &self.launches[index];
        let slot = &self.slots[index];
        if !self.simulation || slot.drivers.len() != launch.drivers.len() {
            return Err("simulation driver supervision is incomplete".into());
        }
        let mut observations = Vec::with_capacity(launch.drivers.len());
        for ((driver, running), group) in launch.drivers.iter().zip(&slot.drivers).zip(self.driver_groups[index].clone()) {
            if driver.admission.verdict() != crate::verdict::Signature::Verified {
                return Err("simulation driver signature is not verified".into());
            }
            running.lease.as_ref().ok_or("simulation driver lease missing")?.check_guardian()?;
            let pid = running.child.as_ref().ok_or("simulation driver already exited")?.id();
            let pidfd = running.pidfd.as_ref().ok_or("simulation driver pidfd unavailable")?;
            let live = || {
                let mut item = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                unsafe { libc::poll(&mut item, 1, 0) == 0 }
            };
            if !live() { return Err("simulation driver already exited".into()); }
            let ticks = simulation_process_start(pid)?;
            let cgroup = self.hierarchy.children[group].observed_member(pid)?;
            let attachment = driver.artifact.attachment.as_ref().ok_or("simulation driver attachment missing")?;
            let peer = crate::attachment::Peer::pin(crate::attachment::Credentials {
                pid, uid: attachment.identity.0, gid: attachment.identity.1,
            })?;
            if !peer.live() || !live() || simulation_process_start(pid)? != ticks ||
                self.hierarchy.children[group].observed_member(pid)? != cgroup {
                return Err("simulation driver identity changed during observation".into());
            }
            observations.push(SimulationDriverObservation {
                id: driver.artifact.id.clone(), version: driver.artifact.vendor_version.clone(),
                sha256: driver.artifact.digest.clone(), signer_sha256: driver.admission.signer_sha256().into(),
                hardware_id: driver.artifact.hardware_id.clone(), pid, uid: attachment.identity.0, gid: attachment.identity.1,
                start_ticks: ticks, cgroup_device: cgroup.0, cgroup_inode: cgroup.1,
                session: running.session, contract: attachment.socket_contract,
                lease: Some(running.lease.as_ref().ok_or("simulation driver lease missing")?.clone_for_observation()?),
            });
        }
        Ok(observations)
    }

    fn release_drivers(&mut self, vm: &str, success: bool) -> Result<()> {
        let deadline = Instant::now() + LEGACY_DRIVER_LOSS_GRACE;
        for (owner, slot) in self.slots.iter_mut().enumerate() {
            for ((driver, provider), group) in slot.drivers.iter_mut()
                .zip(&self.launches[owner].drivers).zip(self.driver_groups[owner].clone()) {
                if !driver.clients.remove(vm) { continue; }
                let id = &provider.artifact.id;
                self.events.send(format!("INFO Driver {id:?} detached VM {vm:?}, remaining clients {}", driver.clients.len()));
                if !driver.clients.is_empty() { continue; }
                if success {
                    // RELEASE can precede the provider's final diagnostics.
                    finish_driver(driver, id, slot.generation, self.events, deadline)?;
                }
                self.hierarchy.children[group].drain()?;
                #[cfg(feature = "scenario-isolated")]
                if let Some(mut lease) = driver.lease.take() { lease.drained()?; }
                if let Some(mut child) = driver.child.take() {
                    child.wait().map_err(|e| e.to_string())?;
                    output(&mut child, "Driver", id, slot.generation, &mut driver.output, self.events);
                    driver.pidfd = None;
                }
                if success {
                    if let Some(mut reader) = driver.observation.take() {
                        let mut mark = [0; 1];
                        if reader.read_exact(&mut mark).is_err() || mark != *b"R" {
                            return Err(format!("driver {id:?} exited without a validated observation"));
                        }
                        self.events.send(format!("INFO Driver {id:?} delivered a validated observation"));
                    }
                }
                driver.hardware.take();
            }
            if slot.drivers.iter().all(|driver| driver.clients.is_empty()) {
                slot.drivers.clear();
            }
        }
        Ok(())
    }

    fn reap_exited(&mut self, diagnostics: bool) -> Result<bool> {
        let mut all_reaped = true;
        for (i, slot) in self.slots.iter_mut().enumerate() {
            for (driver, launch) in slot.drivers.iter_mut().zip(&self.launches[i].drivers) {
                if let Some(child) = &mut driver.child {
                    if diagnostics {
                        output(child, "Driver", &launch.artifact.id,
                               slot.generation, &mut driver.output, self.events);
                    }
                    if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                        driver.child = None;
                        driver.pidfd = None;
                    } else {
                        all_reaped = false;
                    }
                }
            }
            if let Some(child) = &mut slot.child {
                if diagnostics {
                    output(
                        child,
                        "VM",
                        &self.launches[i].process.id,
                        slot.generation,
                        &mut slot.output,
                        self.events,
                    );
                }
                if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                    slot.child = None;
                    slot.pidfd = None;
                    slot.guest_observation = None;
                } else {
                    all_reaped = false;
                }
            }
        }
        Ok(all_reaped)
    }

    fn wait_for_shutdown(&mut self, until: Instant, whole_tree: bool) -> Result<bool> {
        loop {
            if self.reap_exited(true)? && (!whole_tree || self.hierarchy.empty()?) {
                return Ok(true);
            }
            let remaining = until.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            std::thread::sleep(POLL_INTERVAL.min(remaining));
        }
    }

    fn force_stop(&mut self) -> Result<()> {
        let killed = self.hierarchy.kill();
        if killed.is_err() {
            for slot in &self.slots {
                for fd in slot.pidfd.iter().chain(slot.drivers.iter().filter_map(|d| d.pidfd.as_ref())) {
                    signal(fd, libc::SIGKILL);
                }
            }
        }
        if !self.wait_for_shutdown(Instant::now() + STOP_SETTLE, true)? {
            return Err("deployment cgroup or direct children did not settle; supervisor intervention required".into());
        }
        #[cfg(feature = "scenario-isolated")]
        for slot in &mut self.slots {
            for driver in &mut slot.drivers {
                if let Some(mut lease) = driver.lease.take() { lease.drained()?; }
            }
        }
        killed
    }

    fn shutdown(&mut self) -> Result<()> {
        let grace = Instant::now() + STOP_GRACE;
        for slot in &mut self.slots {
            slot.state.operator_stop();
            slot.next = None;
            if let Some(fd) = &slot.pidfd {
                signal(fd, libc::SIGTERM);
            }
            for fd in slot.drivers.iter().filter_map(|driver| driver.pidfd.as_ref()) {
                signal(fd, libc::SIGTERM);
            }
        }
        let graceful = self.wait_for_shutdown(grace, false);
        self.force_stop()?;
        graceful?;
        Ok(())
    }
}

#[cfg(feature = "scenario-isolated")]
fn simulation_process_start(pid: u32) -> Result<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| "simulation driver status unavailable")?;
    let fields: Vec<_> = status.rsplit_once(')').ok_or("invalid simulation driver status")?.1.split_ascii_whitespace().collect();
    if fields.first().is_none_or(|state| *state == "Z" || *state == "X") { return Err("simulation driver is not active".into()); }
    fields.get(19).ok_or("missing driver start time")?.parse().map_err(|_| "invalid driver start time".into())
}

#[cfg(feature = "scenario-isolated")]
fn observe_diagnostic(observer: &mut Option<crate::scenario_crash::Observer>, seen: &mut bool, pid: u32,
    identity: Option<(u32, u32)>, sink: &mut Option<&mut dyn FnMut(u32, &str) -> Result<()>>) -> Result<()> {
    if let Some(observer) = observer {
        let (uid, gid) = identity.ok_or("simulation diagnostic identity missing")?;
        if let Some(record) = observer.poll(pid, uid, gid)? {
            sink.as_deref_mut().ok_or("simulation diagnostic sink missing")?(record.pid, &record.native_record)?;
            *seen = true;
        }
    }
    Ok(())
}

fn identities(launches: &[Launch]) -> Result<Vec<(u32, u32)>> {
    let mut ids = Vec::with_capacity(launches.len() * 2);
    for launch in launches {
        ids.push(launch.process.identity.ok_or("missing VM identity")?);
        for driver in &launch.drivers {
            ids.push(driver.artifact.attachment.as_ref().ok_or("missing driver attachment")?.identity);
        }
    }
    Ok(ids)
}

pub fn reserve(cgroup: &Path, deployment: &str, launches: &[Launch]) -> Result<crate::ownership::Reservations> {
    crate::ownership::claim_ids(cgroup, deployment, &identities(launches)?, &[])
}
#[cfg(feature = "scenario-isolated")]
fn simulation_dds_identities(launches: &[Launch]) -> Result<Vec<(u32, u32)>> {
    let mut ids = identities(launches)?;
    if ids.iter().any(|(uid, gid)| *uid == crate::scenario_worker::UID || *gid == crate::scenario_worker::GID) {
        return Err("simulation DDS identity overlaps another workload".into());
    }
    ids.push((crate::scenario_worker::UID, crate::scenario_worker::GID));
    Ok(ids)
}
#[cfg(feature = "scenario-isolated")]
pub fn validate_simulation_dds_identities(launches: &[Launch]) -> Result<()> {
    simulation_dds_identities(launches).map(|_| ())
}
#[cfg(feature = "scenario-isolated")]
pub fn reserve_simulation_dds(cgroup: &Path, deployment: &str, launches: &[Launch]) -> Result<crate::ownership::Reservations> {
    crate::ownership::claim_ids(cgroup, deployment, &simulation_dds_identities(launches)?, &[])
}
/// The CLI acquires identities before reclaiming old groups or consuming a
/// durable start authorization. Retain that same proof through final shutdown;
/// reacquiring here would either race recovery or conflict with our own locks.
pub fn run_reserved_observing(
    runtime: &Path,
    scratch: &Path,
    cgroup: &Path,
    deployment: &str,
    launches: &[Launch],
    journal: Option<&mut crate::state::Journal>,
    identities: &crate::ownership::Reservations,
    receipt: Option<&mut crate::receipt::Receipt>,
    transaction: &mut crate::state::deployment::Transaction,
) -> Result<()> {
    run_reserved_observing_inner(retained(File::open(runtime).map_err(|e| e.to_string())?)?, scratch, cgroup, deployment,
        launches, journal, identities, transaction, receipt, None, None, None, None, None, None)
}

/// One-click admission pins the exact runtime descriptor before activation.
pub(crate) fn run_pinned(
    runtime: File, cgroup: &Path, deployment: &str, launches: &[Launch],
    identities: &crate::ownership::Reservations, scratch: &Path,
    transaction: &mut crate::state::deployment::Transaction,
) -> Result<()> {
    run_reserved_observing_inner(runtime, scratch, cgroup, deployment, launches, None, identities,
        transaction, None, None, None, None, None, None, None)
}

/// The isolated simulation adapter observes the native supervisor's real child start.
#[cfg(feature = "scenario-isolated")]
pub fn run_reserved_simulation(
    runtime: &Path, scratch: &Path, cgroup: &Path, deployment: &str, launches: &[Launch],
    journal: Option<&mut crate::state::Journal>, identities: &crate::ownership::Reservations,
    transaction: &mut crate::state::deployment::Transaction,
    receipt: Option<&mut crate::receipt::Receipt>, started: &mut dyn FnMut(u32) -> Result<()>,
    driver: &mut dyn FnMut(&SimulationDriverObservation) -> Result<()>, running: &mut dyn FnMut() -> Result<()>,
    crash: Option<&mut dyn FnMut(u32, &str) -> Result<()>>,
    drained: &mut dyn FnMut(&str) -> Result<()>, dds: Option<SimulationDdsHooks<'_>>,
) -> Result<()> {
    run_reserved_observing_inner(retained(File::open(runtime).map_err(|e| e.to_string())?)?, scratch, cgroup, deployment, launches, journal, identities, transaction, receipt, Some(started), Some(driver), Some(running), crash, Some(drained), dds)
}

fn run_reserved_observing_inner(
    runtime: File, scratch: &Path, cgroup: &Path, deployment: &str, launches: &[Launch],
    mut journal: Option<&mut crate::state::Journal>, identities: &crate::ownership::Reservations,
    transaction: &mut crate::state::deployment::Transaction,
    mut receipt: Option<&mut crate::receipt::Receipt>, started: Option<&mut dyn FnMut(u32) -> Result<()>>,
    driver: Option<&mut dyn FnMut(&SimulationDriverObservation) -> Result<()>>, running: Option<&mut dyn FnMut() -> Result<()>>,
    crash: Option<&mut dyn FnMut(u32, &str) -> Result<()>>,
    drained: Option<&mut dyn FnMut(&str) -> Result<()>>, dds: Option<SimulationDdsHooks<'_>>,
) -> Result<()> {
    transaction.check_activation(deployment)?;
    let private = crate::workload_fs::DiskRoot::check_parent(scratch)?;
    let scratch = private.as_path();
    #[cfg(not(feature = "scenario-isolated"))]
    let required = self::identities(launches)?;
    #[cfg(feature = "scenario-isolated")]
    let required = if dds.is_some() { simulation_dds_identities(launches)? } else { self::identities(launches)? };
    identities.check_ids(cgroup, deployment, required)?;
    if launches.iter().any(|l| !l.drivers.is_empty())
        && (journal.is_some() || launches.iter().any(|l| l.process.boot_start || l.process.crash_restart))
    {
        return Err("native driver launch requires explicit supervision without automatic restart".into());
    }
    let _signals = Signals::install()?;
    let events = Events::new()?;
    events.send(format!("INFO Host UID/GID reservations held in {} for deployment {:?}; no cross-deployment takeover after manager exit", crate::ownership::DIRECTORY, deployment));
    events.send("INFO Every VM requires kernel device filtering: /dev/null read/write; /dev/zero, /dev/random and /dev/urandom read only; all other device opens and all mknod denied".into());
    let result = supervise(
        runtime,
        cgroup,
        deployment,
        launches,
        &events,
        scratch,
        journal.as_deref_mut(),
        transaction,
        receipt.as_deref_mut(),
        started,
        driver,
        running,
        crash,
        drained,
        dds,
    );
    let logged = events.finish();
    let result = result.and(logged);
    if result.is_err() {
        if let Some(journal) = journal {
            journal.stop(!stopping())?;
        }
    }
    result
}
fn supervise<'a, 'd: 'a>(
    runtime: File,
    cgroup: &Path,
    deployment: &str,
    launches: &'a [Launch],
    events: &'a Events,
    scratch: &'a Path,
    journal: Option<&'a mut crate::state::Journal>,
    transaction: &'a mut crate::state::deployment::Transaction,
    receipt: Option<&'a mut crate::receipt::Receipt>,
    started: Option<&mut dyn FnMut(u32) -> Result<()>>,
    driver: Option<&mut dyn FnMut(&SimulationDriverObservation) -> Result<()>>,
    running: Option<&mut dyn FnMut() -> Result<()>>,
    crash: Option<&mut dyn FnMut(u32, &str) -> Result<()>>,
    drained: Option<&mut dyn FnMut(&str) -> Result<()>>, dds: Option<SimulationDdsHooks<'d>>,
) -> Result<()> {
    #[cfg(feature = "scenario-isolated")]
    let (prepared_dds, mut dds_active, mut dds_terminal) = match dds {
        Some(SimulationDdsHooks { prepared, active, terminal }) => (Some(prepared), Some(active), Some(terminal)),
        None => (None, None, None),
    };
    #[cfg(not(feature = "scenario-isolated"))]
    let _ = dds;
    #[cfg(feature = "scenario-isolated")]
    if prepared_dds.is_some() && (launches.len() != 1 || launches[0].process.crash_restart ||
        !launches[0].drivers.is_empty() && driver.is_none()) {
        return Err("the isolated SROS worker requires one observed VM without automatic restart".into());
    }
    let guest_template = if launches.len() == 1 && !launches[0].process.crash_restart {
        let sealed = if running.is_some() { Some(crate::receipt::hash_frozen(&launches[0].module.0)?) }
            else { receipt.as_ref().and_then(|value| value.main_sha256(&launches[0].process.id)).map(str::to_owned) };
        sealed.and_then(|hash| crate::guest_observation::template(&runtime, &hash))
    } else { None };
    let libraries = crate::workload_fs::Libraries::inspect(&runtime)?;
    let roots = launches.iter().map(|launch| {
        let identity = launch.process.identity.ok_or("missing VM identity")?;
        #[cfg(feature = "scenario-isolated")]
        if prepared_dds.is_some() { return crate::workload_fs::Root::prepare_scene(&libraries, &launch.arguments, identity).map(std::sync::Arc::new); }
        crate::workload_fs::Root::prepare(&libraries, &launch.arguments, identity).map(std::sync::Arc::new)
    }).collect::<Result<Vec<_>>>()?;
    let mut workloads = launches.iter().map(|l| Workload::from(&l.process)).collect::<Vec<_>>();
    let mut driver_groups = Vec::with_capacity(launches.len());
    for launch in launches {
        let first = workloads.len();
        for driver in &launch.drivers {
            workloads.push(Workload::driver(&driver.artifact)?);
        }
        driver_groups.push(first..workloads.len());
    }
    #[cfg(feature = "scenario-isolated")]
    let (scene, scene_group) = if let Some(prepared) = prepared_dds {
        let scene = crate::scenario_session::Session::prepare(prepared, &libraries)?;
        let group = workloads.len(); workloads.push(Workload::dds_worker()); (Some(scene), Some(group))
    } else { (None, None) };
    let hierarchy = Hierarchy::create_workloads(cgroup, deployment, &workloads)?;
    for (index, launch) in launches.iter().enumerate() {
        if launch.attestation.is_some() {
            let (_, gid) = launch.process.identity.ok_or("missing VM identity")?;
            hierarchy.children[index].prepare_attestation_view(gid)?;
        }
    }
    let slots = launches
        .iter()
        .map(|l| {
            let entry = journal
                .as_ref()
                .map(|j| j.entry(&l.process.id))
                .transpose()?;
            let previous = entry.map_or(0, |e| e.generation);
            Ok(Running {
                disk: None,
                child: None,
                pidfd: None,
                state: Instance::after_generation(l.process.crash_restart, previous),
                generation: previous,
                restarts: entry.map_or(0, |e| e.restarts),
                next: None,
                failed: false,
                output: DiagnosticBudget::default(),
                started: false,
                drivers: Vec::with_capacity(l.drivers.len()),
                guest_observation: None,
                #[cfg(feature = "scenario-isolated")]
                diagnostic: None,
                #[cfg(feature = "scenario-isolated")]
                crash_seen: false,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut session = Session {
        scratch,
        hierarchy,
        launches,
        slots,
        events,
        journal,
        transaction,
        driver_groups,
        pending: std::collections::BTreeMap::new(),
        roots,
        receipt,
        guest_template,
        simulation: started.is_some(),
        #[cfg(feature = "scenario-isolated")]
        crash: crash.is_some(),
        #[cfg(feature = "scenario-isolated")]
        scene,
        #[cfg(feature = "scenario-isolated")]
        scene_group,
    };
    #[cfg(feature = "scenario-isolated")]
    let monitored = monitor(&mut session, launches, &runtime, events, started, driver, running, crash, &mut dds_active, &mut dds_terminal);
    #[cfg(not(feature = "scenario-isolated"))]
    let monitored = monitor(&mut session, launches, &runtime, events, started, driver, running, crash);
    let result = match monitored {
        Ok(()) => Ok(()),
        Err(error) => {
            #[cfg(feature = "scenario-isolated")]
            let error = if session.scene.is_some() {
                match finish_scene(&mut session, "failed", Some(libc::SIGKILL), &mut dds_terminal) {
                    Ok(()) => error, Err(cleanup) => format!("{error}; simulation audit cleanup failed: {cleanup}"),
                }
            } else { error };
            match session.force_stop() {
                Ok(()) => Err(error),
                Err(cleanup) => Err(format!("{error}; deployment cleanup failed: {cleanup}")),
            }
        },
    };
    #[cfg(feature = "scenario-isolated")]
    let result = if let Some(capture) = drained {
        let evidence = session.hierarchy.events().and_then(|events| capture(&events));
        simulation_drain_result(result, evidence)
    } else { result };
    #[cfg(not(feature = "scenario-isolated"))]
    let _ = drained;
    result
}

#[cfg(feature = "scenario-isolated")]
fn simulation_drain_result(supervised: Result<()>, evidence: Result<()>) -> Result<()> {
    match (supervised, evidence) {
        (Err(cause), Err(evidence)) => Err(format!("{cause}; simulation cgroup evidence unavailable: {evidence}")),
        (Err(cause), Ok(())) => Err(cause),
        (Ok(()), result) => result,
    }
}

#[cfg(feature = "scenario-isolated")]
fn finish_scene(session: &mut Session<'_>, reason: &str, signal_app: Option<i32>,
    terminal: &mut Option<&mut dyn FnMut(Option<u8>, Option<u8>, &str, &[SimulationDdsOperation]) -> Result<()>>) -> Result<()> {
    let slot = session.slots.first().ok_or("simulation VM missing")?;
    let child = slot.child.as_ref().ok_or("simulation VM missing")?;
    let pidfd = slot.pidfd.as_ref().ok_or("simulation VM pidfd missing")?;
    let (uid, gid) = session.launches[0].process.identity.ok_or("simulation VM identity missing")?;
    if let Some(number) = signal_app { signal(pidfd, number); }
    let mut scene = session.scene.take().ok_or("simulation SROS session missing")?;
    scene.finish((child.id(), uid, gid, pidfd), reason, terminal.as_deref_mut().ok_or("simulation DDS terminal sink missing")?)
}

fn monitor(session: &mut Session<'_>, launches: &[Launch], runtime: &File, events: &Events,
    mut started: Option<&mut dyn FnMut(u32) -> Result<()>>,
    mut driver: Option<&mut dyn FnMut(&SimulationDriverObservation) -> Result<()>>,
    mut running: Option<&mut dyn FnMut() -> Result<()>>, mut crash: Option<&mut dyn FnMut(u32, &str) -> Result<()>>,
    #[cfg(feature = "scenario-isolated")] dds_active: &mut Option<&mut dyn FnMut(&SimulationDdsObservation) -> Result<u64>>,
    #[cfg(feature = "scenario-isolated")] dds_terminal: &mut Option<&mut dyn FnMut(Option<u8>, Option<u8>, &str, &[SimulationDdsOperation]) -> Result<()>>) -> Result<()> {
    for i in 0..launches.len() {
        session.start(i, runtime)?;
        if let Some(observe) = started.as_deref_mut() {
            observe(session.slots[i].child.as_ref().ok_or("started VM is unavailable")?.id())?;
        }
        #[cfg(feature = "scenario-isolated")]
        let active = if let Some(scene) = &mut session.scene {
            let group = session.hierarchy.children.get(session.scene_group.ok_or("simulation worker cgroup missing")?).ok_or("simulation worker cgroup missing")?;
            Some(scene.activate(group, session.slots[i].child.as_ref().ok_or("started VM is unavailable")?.id(),
                dds_active.as_deref_mut().ok_or("simulation DDS active sink missing")?)?)
        } else { None };
        #[cfg(feature = "scenario-isolated")]
        if let Some(observe) = driver.as_deref_mut() {
            for item in session.simulation_drivers(i)? { observe(&item)?; }
        }
        #[cfg(feature = "scenario-isolated")]
        if let Some(active) = active {
            session.check_start()?;
            // Recheck every pinned provider and lease after potentially blocking
            // witness writes and before allowing the application to execute.
            session.simulation_drivers(i)?;
            let group = session.hierarchy.children.get(session.scene_group.ok_or("simulation worker cgroup missing")?).ok_or("simulation worker cgroup missing")?;
            session.scene.as_mut().ok_or("simulation SROS session missing")?.release(group,
                session.slots[i].child.as_ref().ok_or("started VM is unavailable")?.id(), &active)?;
        }
        #[cfg(not(feature = "scenario-isolated"))]
        let _ = &mut driver;
    }
    if !session.pending.is_empty() {
        return Err("shared driver bootstrap client missing".into());
    }
    session.transaction.observe()?;
    loop {
        if STOP.load(Ordering::SeqCst) {
            if let Some(journal) = &mut session.journal {
                journal.stop(false)?;
            }
            #[cfg(feature = "scenario-isolated")]
            if session.scene.is_some() { finish_scene(session, "stopped", Some(libc::SIGTERM), dds_terminal)?; }
            session.shutdown()?;
            events.send(
                "INFO Operator stop completed; no automatic restart in this invocation".into(),
            );
            if launches.iter().any(|l| l.attestation.is_some()) {
                return Err("operator cancelled supervised deployment".into());
            }
            return Ok(());
        }
        if events.failed() {
            #[cfg(feature = "scenario-isolated")]
            if session.scene.is_some() { return Err("audit saturation or failure stopped the deployment".into()); }
            session.shutdown()?;
            return Err("audit saturation or failure stopped the deployment".into());
        }
        #[cfg(feature = "scenario-isolated")]
        if let Some(scene) = &mut session.scene {
            let slot = session.slots.first().ok_or("simulation VM missing")?;
            let child = slot.child.as_ref().ok_or("simulation VM missing")?;
            let pidfd = slot.pidfd.as_ref().ok_or("simulation VM pidfd missing")?;
            let (uid, gid) = launches[0].process.identity.ok_or("simulation VM identity missing")?;
            scene.drain((child.id(), uid, gid, pidfd))?;
            if crate::scenario_session::child_exited(pidfd, child.id())? {
                finish_scene(session, "stopped", None, dds_terminal)?;
            } else if scene.closed() || scene.worker_exited()? {
                return Err("simulation worker or audit channel ended while the VM remained active".into());
            }
        }
        for (i, launch) in launches.iter().enumerate() {
            #[cfg(feature = "scenario-isolated")]
            let scene_active = session.scene.is_some();
            #[cfg(not(feature = "scenario-isolated"))]
            let scene_active = false;
            let slot = &mut session.slots[i];
            let mut exited = None;
            for (driver, provider) in slot.drivers.iter_mut().zip(&launch.drivers) {
                #[cfg(feature = "scenario-isolated")]
                if let Some(lease) = &driver.lease { lease.check_guardian()?; }
                if let Some(child) = &mut driver.child {
                    let id = &provider.artifact.id;
                    output(child, "Driver", id, slot.generation, &mut driver.output, events);
                    if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
                        output(child, "Driver", id, slot.generation, &mut driver.output, events);
                        driver.child = None;
                        driver.pidfd = None;
                        events.send(format!("INFO Driver {id:?} exit {status}"));
                        if !status.success() {
                            return Err(format!("native driver {id:?} failed: {status}"));
                        }
                        driver.ended = Some(Instant::now());
                    }
                }
            }
            if let Some(child) = &mut slot.child {
                #[cfg(feature = "scenario-isolated")]
                observe_diagnostic(&mut slot.diagnostic, &mut slot.crash_seen, child.id(), launch.process.identity, &mut crash)?;
                #[cfg(not(feature = "scenario-isolated"))]
                let _ = &mut crash;
                output(child, "VM", &launch.process.id, slot.generation, &mut slot.output, events);
                let status = if scene_active { None } else { child.try_wait().map_err(|e| e.to_string())? };
                if let Some(status) = status {
                    #[cfg(feature = "scenario-isolated")]
                    observe_diagnostic(&mut slot.diagnostic, &mut slot.crash_seen, child.id(), launch.process.identity, &mut crash)?;
                    // The observer can only complete RELEASE after its pinned VM
                    // exits. Child::try_wait caches the VM's status. Revisit on
                    // the next pass so cancellation, output and unrelated VMs
                    // remain monitored while the driver closes. Do not journal
                    // a successful generation until its observer has succeeded.
                    if status.success() && slot.drivers.iter().zip(&launch.drivers)
                        .any(|(driver, provider)| driver.child.is_some() && pins_observer(provider))
                    {
                        continue;
                    }
                    if let Some(journal) = &mut session.journal {
                        journal.exited(&launch.process.id, status.success())?;
                    }
                    output(child, "VM", &launch.process.id, slot.generation, &mut slot.output, events);
                    events.send(format!(
                        "INFO VM {:?} generation {} exit {status}",
                        launch.process.id, slot.generation
                    ));
                    events.send(format!(
                        "INFO VM {:?} resource events {}",
                        launch.process.id,
                        session.hierarchy.children[i].accounting()?
                    ));
                    slot.child = None;
                    slot.pidfd = None;
                    slot.guest_observation = None;
                    #[cfg(feature = "scenario-isolated")]
                    { slot.diagnostic = None; }
                    session.hierarchy.children[i].drain()?;
                    exited = Some(status.success());
                    if status.success() {
                        slot.state.operator_stop();
                    } else {
                        slot.state.fault(slot.generation);
                        if launch.process.crash_restart
                            && slot.restarts < launch.process.restart_limit
                        {
                            slot.restarts += 1;
                            slot.next = Some(
                                Instant::now()
                                    + Duration::from_millis(u64::from(
                                        launch.process.restart_delay_ms,
                                    )),
                            );
                            events.send(format!(
                                "INFO XML-authorized cold restart {:?}: attempt {} of {}",
                                launch.process.id, slot.restarts, launch.process.restart_limit
                            ));
                        } else {
                            if launch.attestation.is_some() {
                                return Err(format!("supervised VM {:?} generation {} failed: {status}", launch.process.id, slot.generation));
                            }
                            slot.failed = true;
                        }
                    }
                } else if let Some(observation) = &mut slot.guest_observation {
                    match observation.poll() {
                        crate::guest_observation::Poll::Pending => {},
                        crate::guest_observation::Poll::Closed => { slot.guest_observation = None; },
                        crate::guest_observation::Poll::Verified => {
                            slot.guest_observation = None;
                            if let Some(receipt) = &mut session.receipt { receipt.emit("running")?; }
                            #[cfg(feature = "scenario-isolated")]
                            if !slot.crash_seen { if let Some(observe) = running.as_deref_mut() { observe()?; } }
                            #[cfg(not(feature = "scenario-isolated"))]
                            if let Some(observe) = running.as_deref_mut() { observe()?; }
                        },
                    }
                }
            }
            if let Some(success) = exited {
                session.release_drivers(&launch.process.id, success)?;
            }
            // A pinned observer must stay alive until the VM exits. A shared
            // provider can lose its owner while it still serves other clients.
            if session.slots[i].drivers.iter().zip(&launch.drivers)
                .any(|(driver, provider)| !driver.clients.is_empty() && driver.ended.is_some_and(|end|
                    pins_observer(provider) || end.elapsed() >= LEGACY_DRIVER_LOSS_GRACE))
            {
                return Err("driver exited while its VM remained active".into());
            }
            if session.slots[i]
                .next
                .is_some_and(|when| Instant::now() >= when)
            {
                session.start(i, runtime)?;
            }
        }
        if session
            .slots
            .iter()
            .all(|s| s.child.is_none() && s.next.is_none())
        {
            return if session.slots.iter().any(|s| s.failed) {
                Err("deployment ended with failed VM instances".into())
            } else {
                Ok(())
            };
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(test)]
mod diagnostic_tests {
    use super::DiagnosticBudget;

    #[cfg(feature = "scenario-isolated")]
    #[test]
    fn cgroup_evidence_failure_keeps_the_supervisor_error() {
        let error = super::simulation_drain_result(Err("worker failed".into()), Err("cgroup not drained".into())).unwrap_err();
        assert!(error.contains("worker failed"));
        assert!(error.contains("cgroup not drained"));
        assert!(super::simulation_drain_result(Ok(()), Err("cgroup not drained".into())).is_err());
    }

    #[test]
    fn loss_is_reported_once_on_the_first_omitted_byte() {
        let mut budget = DiagnosticBudget::default();
        assert_eq!(budget.admit(8191), (8191, false));
        assert_eq!(budget.admit(1), (1, false));
        assert_eq!(budget.admit(0), (0, false));
        assert_eq!(budget.admit(1), (0, true));
        assert_eq!(budget.admit(usize::MAX), (0, false));

        let mut restarted = DiagnosticBudget::default();
        assert_eq!(restarted.admit(8193), (8192, true));
        assert_eq!(restarted.admit(23), (0, false));
    }
}
