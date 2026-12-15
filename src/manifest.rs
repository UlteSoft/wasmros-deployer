//! Local, bounded, closed XML deployment and recommendation formats.
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::{
    ffi::OsStrExt,
    fs::{MetadataExt, OpenOptionsExt},
};
use std::path::{Component, Path, PathBuf};

#[path = "manifest_bundle.rs"]
pub mod bundle;
#[path = "offline.rs"]
pub mod offline;
#[path = "wasm_libraries.rs"]
pub mod libraries;

pub type Result<T> = std::result::Result<T, String>;
pub const MAX_XML: u64 = 256 * 1024;
pub const MAX_PERMISSIONS: usize = 256;
pub const SELF_REPORT: &str = "permission.report";
pub const HIDE_SELF_REPORT: &str = "hide/permission.report";
pub const HIDE_ABI: &str = "hide/abi";
pub fn hidden_key(interface: &str) -> Option<&'static str> {
    match interface {
        "abi" => Some(HIDE_ABI),
        SELF_REPORT => Some(HIDE_SELF_REPORT),
        _ => None,
    }
}
pub const NATIVE_PRELOAD_REFUSED: &str =
    "in-process native preload is unsupported (10/10 high risk); isolated ELF drivers use individual admission";

/// Distinguish a request to load native code from querying the runtime's
/// read-only `report/preloaddl` selector.
pub fn native_preload_request(key: &str) -> bool {
    matches!(key, "--wasm-register-dl" | "-Wdl" | "preloaddl")
        || key.starts_with("preloaddl/") || key.starts_with("preloaddl.")
}
/// Execution strategy for a reviewed application VM. Both engines enforce
/// the same guest permissions. This setting grants no compiler threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    Aot,
    Interpreter,
}
impl Engine {
    pub fn argument(self) -> &'static str {
        match self {
            Self::Aot => "--runtime-aot",
            Self::Interpreter => "--runtime-int",
        }
    }
}
#[derive(Clone, Debug)]
pub struct Process {
    pub id: String,
    pub engine: Engine,
    pub aot_policy: Option<&'static str>,
    pub aimdk_version: Option<String>,
    pub agilex_version: Option<String>,
    pub booster_version: Option<String>,
    pub boston_dynamics_version: Option<String>,
    pub clearpath_version: Option<String>,
    pub deep_robotics_version: Option<String>,
    pub dobot_version: Option<String>,
    pub doosan_version: Option<String>,
    pub elephant_version: Option<String>,
    pub fanuc_version: Option<String>,
    pub flexiv_version: Option<String>,
    pub fourier_version: Option<String>,
    pub franka_version: Option<String>,
    pub hello_robot_version: Option<String>,
    pub kinova_version: Option<String>,
    pub kuka_version: Option<String>,
    pub extra_platform_versions: BTreeMap<&'static str, String>,
    pub module: PathBuf,
    pub digest: String,
    pub policy: PathBuf,
    pub vm_policy: Option<PathBuf>,
    pub libraries: libraries::Libraries,
    pub module_id: Option<String>,
    pub boot_start: bool,
    pub crash_restart: bool,
    pub recommendations: Option<PathBuf>,
    pub memory_bytes: u64,
    pub driver_budget_bytes: u64,
    pub pids: u32,
    pub identity: Option<(u32, u32)>,
    pub cpu_micros: u32,
    pub restart_limit: u32,
    pub restart_delay_ms: u32,
    pub cpus: Option<crate::placement::Set>,
    pub memory_nodes: Option<crate::placement::Set>,
}
#[derive(Clone, Debug)]
pub struct DriverArtifact {
    pub id: String,
    pub file: PathBuf,
    pub digest: String,
    pub vendor_version: String,
    pub kind: String,
    pub hardware_id: String,
    pub elf_signer: Option<PathBuf>,
    pub attachment: Option<DriverAttachment>,
}
#[derive(Clone, Debug)]
pub struct DriverAttachment {
    pub vm: String,
    // Populated only from authenticated lock membership. The VM declared by
    // the manifest remains a required client of this one provider.
    readers: Vec<String>,
    pub alias: String,
    pub socket_contract: [u8; 32],
    pub aimdk: Option<&'static crate::agibot::Route>,
    pub aimdk_frame_bytes: u32,
    pub aimdk_peer_uid: Option<u32>,
    pub sandbox: PathBuf,
    pub identity: (u32, u32),
    pub memory_bytes: u64,
    pub pids: u32,
    pub cpu_micros: u32,
    /// Optional operator budget. A missing attribute imposes no deployment timer.
    pub request_millis: Option<u64>,
    pub request_bytes: u32,
    pub response_bytes: u32,
}
impl DriverAttachment {
    pub fn request_budget(&self) -> String {
        self.request_millis.map_or_else(|| "unlimited".into(), |ms| format!("{ms} ms"))
    }
    pub fn request_ns(&self) -> u64 {
        self.request_millis.map_or(crate::attachment::NO_DEADLINE_NS, |ms| ms * 1_000_000)
    }
    pub fn clients(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.vm.as_str()).chain(self.readers.iter().map(String::as_str))
    }
    pub fn serves(&self, vm: &str) -> bool {
        self.clients().any(|id| id == vm)
    }
    pub fn shared(&self) -> bool {
        !self.readers.is_empty()
    }
    pub fn grant(&self) -> String {
        self.aimdk.map_or_else(|| format!("driver/{}/buffer.read",self.alias),|route| route.grant(&self.alias))
    }
    pub fn operation(&self) -> &'static str {
        self.aimdk.map_or("buffer.read",|route| route.operation)
    }
    /// Logical transport reservations from the VM's driver_dispatch and TLS profile.
    /// Reserve space for the ABI-dependent route object and its three bounded names.
    pub fn buffer_bytes(&self) -> (u64, u64) {
        let request = u64::from(self.request_bytes);
        let response = u64::from(self.response_bytes);
        let frame = 176 + request.max(response);
        let tls = 262144 + 3 * (frame + 2048).max(8192) + frame + 4;
        (tls + 176 + request + 2 * response + 16 + 4096, tls + frame + 3*u64::from(self.aimdk_frame_bytes))
    }
}
#[derive(Debug)]
pub struct Deployment {
    pub id: String,
    pub lockfile: Option<offline::Lockfile>,
    pub processes: Vec<Process>,
    pub drivers: Vec<DriverArtifact>,
    pub dds_links: Vec<crate::dds_link::DdsLink>,
    pub supervisor: Option<Supervisor>,
}
/// Explicit budget for the privileged manager and its admission verifier.
/// Workload budgets are separate; neither budget is an emergency-stop promise.
#[derive(Debug)]
pub struct Supervisor {
    pub memory_bytes: u64,
    pub pids: u32,
    pub cpu_micros: u32,
    pub cpus: Option<crate::placement::Set>,
    pub memory_nodes: Option<crate::placement::Set>,
}
pub fn read_xml(p: &Path) -> Result<String> {
    xml_contents(open_regular(p, MAX_XML)?)
}

/// Acquire a reference without opening file contents, then admit a regular file.
pub(crate) fn open_regular(path: &Path, maximum: u64) -> Result<File> {
    reopen_regular(pin_path_at(None, path, false)?, maximum)
}

pub fn pin_directory(path: &Path) -> Result<File> {
    pin_path_at(None, path, true)
}

/// Pin the final component without opening its contents. O_PATH must reach
/// the kernel even for FIFOs and device nodes whose read-open has side effects.
pub(crate) fn pin_path_at(parent: Option<&File>, path: &Path, directory: bool) -> Result<File> {
    let name = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let parent_fd = parent.map_or(libc::AT_FDCWD, AsRawFd::as_raw_fd);
    let flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | if directory { libc::O_DIRECTORY } else { 0 };
    let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags) };
    if fd < 0 { return Err(io::Error::last_os_error().to_string()); }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Check an O_PATH handle before reopening the same inode. Special files can
/// require effects merely to open them, so even a nonblocking read must wait
/// for the regular-file check.
fn reopen_regular(pin: File, maximum: u64) -> Result<File> {
    let meta = pin.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > maximum {
        return Err("expected a regular file within the size limit".into());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
        .map_err(|e| e.to_string())?;
    let opened = file.metadata().map_err(|e| e.to_string())?;
    if (opened.dev(), opened.ino()) != (meta.dev(), meta.ino()) {
        return Err("unable to reopen the pinned regular file".into());
    }
    Ok(file)
}
pub fn xml_contents(f: File) -> Result<String> {
    if !f.metadata().map_err(|e| e.to_string())?.is_file() {
        return Err("expected regular XML file".into());
    }
    let mut data = String::new();
    f.take(MAX_XML + 1)
        .read_to_string(&mut data)
        .map_err(|e| e.to_string())?;
    if data.len() as u64 > MAX_XML {
        return Err("XML exceeds byte budget".into());
    }
    Ok(data)
}
fn document(s: &str) -> Result<Document<'_>> {
    if s.len() as u64 > MAX_XML {
        return Err("XML exceeds byte budget".into());
    }
    let mut options = ParsingOptions::default();
    options.allow_dtd = false;
    options.nodes_limit = 4096;
    Document::parse_with_options(s, options).map_err(|e| e.to_string())
}
fn attributes(n: Node, name: &str, allowed: &[&str]) -> Result<()> {
    if n.tag_name().name() != name
        || n.tag_name().namespace().is_some()
        || n.namespaces().next().is_some()
        || n.attributes()
            .any(|a| a.namespace().is_some() || !allowed.contains(&a.name()))
        || n.children()
            .any(|x| x.is_pi() || (x.is_text() && !x.text().unwrap_or("").trim().is_empty()))
    {
        return Err(format!(
            "unexpected element, attribute or content in {name}"
        ));
    }
    Ok(())
}
fn attr<'a>(n: Node<'a, 'a>, key: &str) -> Result<&'a str> {
    n.attribute(key)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing {key}"))
}
fn flag(node: Node, name: &str) -> Result<bool> {
    match node.attribute(name) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        _ => Err(format!("invalid boolean {name}")),
    }
}
pub fn known_interface(key: &str) -> bool {
    if key == "communication.profile.describe" { return cfg!(feature = "scenario-isolated"); }
    static SORTED: std::sync::OnceLock<Vec<&'static str>> = std::sync::OnceLock::new();
    let table = SORTED.get_or_init(|| {
        let mut names: Vec<&'static str> = include_str!("../protocol/ros-interfaces.txt")
            .lines()
            .filter(|line| !line.is_empty())
            .collect();
        names.sort_unstable();
        names.dedup();
        names
    });
    table.binary_search(&key).is_ok()
}
/// Managed command startup. Every positive operation is independently
/// reviewed. A static runtime may reference unsupported file APIs, but
/// these can only be linked with an explicit deny decision.
pub fn startup_grants(field: &str) -> Option<&'static [&'static str]> {
    match field.strip_suffix("_wasm64").unwrap_or(field) {
        "args_sizes_get" | "args_get" => Some(&["args"]),
        "environ_get" | "environ_sizes_get" => Some(&["environ"]),
        "proc_exit" => Some(&["proc-exit"]),
        "fd_write" => Some(&["stdout.write", "stderr.write"]),
        "fd_fdstat_get" | "fd_filestat_get" => Some(&["stdio.metadata"]),
        "random_get" => Some(&["random"]),
        "sched_yield" => Some(&["sched-yield"]),
        "poll_oneoff" => Some(&["monotonic-timer", "realtime-timer"]),
        "fd_prestat_get" | "fd_close" | "fd_seek" => Some(&[]),
        "fd_filestat_set_size" | "fd_pread" | "fd_prestat_dir_name" | "fd_read" |
        "fd_readdir" | "fd_tell" | "path_create_directory" | "path_filestat_get" |
        "path_open" | "path_readlink" | "path_remove_directory" | "path_unlink_file"
            => Some(&["private-workspace"]),
        _ => None,
    }
}

pub fn startup_allowed(field: &str, workspace: bool) -> bool {
    startup_grants(field).is_some_and(|names| workspace || !names.contains(&"private-workspace"))
}

/// No manifest-selected host path. The supervisor creates this directory
/// inside the new disk root, and removes it when the generation is reaped.
pub fn append_workspace(argv: &mut Vec<String>, id: &str) {
    let mask = |bits: &[u32]| bits.iter().fold(0u64, |value, bit| value | (1 << bit));
    let directory = mask(&[9, 10, 13, 14, 15, 18, 19, 21, 25, 26]);
    let child = directory | mask(&[1, 2, 3, 5, 6, 22]);
    argv.extend(["--wasip1-single-mount-dir".into(), id.into(), "/scratch".into(), "/scratch".into(),
                 "--wasip1-single-mount-dir-rights".into(), id.into(), "/scratch".into(),
                 directory.to_string(), child.to_string()]);
    for (key, value) in [("TMPDIR", "/scratch"), ("HOME", "/scratch"), ("TZ", "UTC")] {
        argv.extend(["--wasip1-single-add-or-replace-environment".into(), id.into(), key.into(), value.into()]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permission<'a> {
    RosInterface(&'a str),
    HideSelfReport,
    HideAbi,
    LegacyRosAbi { host: &'static str, interface: &'static str },
    ClockInterface(&'a str),
    ClockGrant(&'a str),
    StartupInterface(&'a str),
    StartupGrant(&'a str),
    LocalOperation { kind: &'a str, alias: &'a str, operation: &'a str },
    #[cfg(feature = "scenario-isolated")]
    Communication { kind: &'a str, alias: &'a str, operation: &'a str },
    SelfReport(&'a str),
    DriverRead(&'a str),
    AimdkCodec,
    AgilexCodec,
    BoosterCodec,
    BostonDynamicsCodec,
    ClearpathCodec,
    DeepRoboticsCodec,
    DobotCodec,
    DoosanCodec,
    ElephantCodec,
    FanucCodec,
    FlexivCodec,
    FourierCodec,
    FrankaCodec,
    HelloRobotCodec,
    KinovaCodec,
    KukaCodec,
    PlatformCodec(&'static crate::agibot::PlatformSpec),
    AimdkDriver(&'a str, &'a str),
    Metadata { kind: &'a str, alias: &'a str, target: &'a str, operation: &'a str },
    SceneOperation { kind: &'a str, alias: &'a str, target: &'a str, binding: &'a str, operation: &'a str },
    DdsOperation { link: &'a str, kind: &'a str, alias: &'a str, target: &'a str, wire_type: &'a str, operation: &'a str },
}
impl<'a> Permission<'a> {
    #[cfg(feature = "scenario-isolated")]
    fn communication(kind: &'a str, alias: &'a str, operation: &'a str) -> Option<Self> {
        if !id(alias) || 16 + kind.len() + alias.len() + operation.len() > 128 { return None; }
        let common = matches!(operation, "communication.profile.describe" | "resource.observe" | "resource.close" | "capability.revoke");
        let creation = matches!(operation, "communication.open.take" | "communication.open.cancel" | "request.describe" | "request.release");
        let specific = match kind {
            "context" => matches!(operation, "context.open" | "context.describe" | "context.shutdown"),
            "node" => creation || matches!(operation, "node.open" | "node.describe"),
            "type" => operation == "type.describe",
            "topic" => creation || matches!(operation, "topic.open" | "topic.describe" | "topic.publish" |
                "topic.reserve" | "topic.acknowledge" | "topic.release"),
            _ => return None,
        };
        (common || specific).then_some(Self::Communication { kind, alias, operation })
    }
    /// Host scheduling resources are private to the named VM. Validate all three
    /// fields before forming a durable review key or emitting a VM argument.
    fn local(kind: &'a str, alias: &'a str, operation: &'a str) -> Option<Self> {
        if !id(alias) || alias.starts_with('-') || 8 + kind.len() + alias.len() + operation.len() > 128 {
            return None;
        }
        let specific = match kind {
            "guard" => matches!(operation, "guard.create" | "guard.trigger" | "guard.take"),
            "clock.steady" | "clock.system" => matches!(operation, "clock.create" | "clock.read"),
            "clock.ros" => matches!(operation, "clock.create" | "clock.read" | "clock.update"),
            "timer" => matches!(operation, "timer.create" | "timer.reset" | "timer.cancel" | "timer.take"),
            "wait" => matches!(operation, "wait.create" | "wait.add" | "wait.remove" | "wait.acknowledge" | "wait.poll"),
            _ => return None,
        };
        (specific || matches!(operation, "resource.observe" | "resource.close" | "capability.revoke"))
            .then_some(Self::LocalOperation { kind, alias, operation })
    }

    /// Observation grants use a fixed binding. A deployed VM may read only the
    /// named target and operation. No selector is interpreted as a host path.
    fn metadata(kind: &'a str, alias: &'a str, target: &'a str, operation: &'a str) -> Option<Self> {
        if !id(alias) || alias.starts_with('-') || target.is_empty() || matches!(target, "." | "..") || target.starts_with('-') ||
            !target.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) ||
            12 + kind.len() + alias.len() + target.len() + operation.len() > 128 {
            return None;
        }
        let valid = match kind {
            "vm" => target == "runtime" && operation == "vm.describe",
            "module" => matches!(operation, "module.describe" | "module.imports" | "module.exports" |
                "module.importers" | "module.group" | "module.permission.report"),
            _ => false,
        };
        valid.then_some(Self::Metadata { kind, alias, target, operation })
    }

    pub fn from_key(key: &'a str) -> Option<Self> {
        match key {
            HIDE_SELF_REPORT => return Some(Self::HideSelfReport),
            HIDE_ABI => return Some(Self::HideAbi),
            "uwvm_ros1_v1.abi_version" => return Some(Self::LegacyRosAbi {
                host: "ros1", interface: "uwvm_ros1_v1.abi_version",
            }),
            "uwvm_ros2_v1.abi_version" => return Some(Self::LegacyRosAbi {
                host: "ros2", interface: "uwvm_ros2_v1.abi_version",
            }),
            _ => {}
        }
        if key == crate::agibot::BOOSTER_CODEC { return Some(Self::BoosterCodec); }
        if key == crate::agibot::BOSTON_DYNAMICS_CODEC { return Some(Self::BostonDynamicsCodec); }
        if key == crate::agibot::CLEARPATH_CODEC { return Some(Self::ClearpathCodec); }
        if key == crate::agibot::DEEP_ROBOTICS_CODEC { return Some(Self::DeepRoboticsCodec); }
        if key == crate::agibot::DOBOT_CODEC { return Some(Self::DobotCodec); }
        if key == crate::agibot::DOOSAN_CODEC { return Some(Self::DoosanCodec); }
        if key == crate::agibot::ELEPHANT_CODEC { return Some(Self::ElephantCodec); }
        if key == crate::agibot::FANUC_CODEC { return Some(Self::FanucCodec); }
        if key == crate::agibot::FLEXIV_CODEC { return Some(Self::FlexivCodec); }
        if key == crate::agibot::FOURIER_CODEC { return Some(Self::FourierCodec); }
        if key == crate::agibot::FRANKA_CODEC { return Some(Self::FrankaCodec); }
        if key == crate::agibot::HELLO_ROBOT_CODEC { return Some(Self::HelloRobotCodec); }
        if key == crate::agibot::KINOVA_CODEC { return Some(Self::KinovaCodec); }
        if key == crate::agibot::KUKA_CODEC { return Some(Self::KukaCodec); }
        if key == crate::agibot::AGILEX_CODEC { return Some(Self::AgilexCodec); }
        if key == crate::agibot::CODEC { return Some(Self::AimdkCodec); }
        if let Some(spec) = crate::agibot::find_extra_by_codec(key) {
            return Some(Self::PlatformCodec(spec));
        }
        if let Some((alias, route)) = key.strip_prefix("driver/").and_then(|rest| rest.split_once('/')) {
            if id(alias) && !alias.starts_with('-') && crate::agibot::Route::find(route).is_some() {
                return Some(Self::AimdkDriver(alias,route));
            }
        }
        if let Some(alias) = key.strip_prefix("driver/").and_then(|rest| rest.strip_suffix("/buffer.read")) {
            return (id(alias) && !alias.starts_with('-') && key.len() <= 128)
                .then_some(Self::DriverRead(alias));
        }
        if let Some(selector) = key.strip_prefix("report/") {
            let (family, function) = selector.split_once('.').map_or((selector, None), |(f, n)| (f, Some(n)));
            if !matches!(family, "wasip1" | "ros1v1" | "ros2v1" | "rosv2" | "preloaddl" | "preloadwasm") ||
                function.is_some_and(|n| n.is_empty() || matches!(n, "." | "..") || n.len() > 255 ||
                    !n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))) {
                return None;
            }
            return Some(Self::SelfReport(selector));
        }
        if let Some(rest) = key.strip_prefix("metadata/") {
            let (kind, rest) = rest.split_once('/')?;
            let (alias, rest) = rest.split_once('/')?;
            let (target, operation) = rest.split_once('/')?;
            return Self::metadata(kind, alias, target, operation);
        }
        if let Some(local) = key.strip_prefix("local/") {
            let (kind, rest) = local.split_once('/')?;
            let (alias, operation) = rest.split_once('/')?;
            return Self::local(kind, alias, operation);
        }
        #[cfg(feature = "scenario-isolated")]
        if let Some(rest) = key.strip_prefix("communication/") {
            let (kind, rest) = rest.split_once('/')?;
            let (alias, operation) = rest.split_once('/')?;
            return Self::communication(kind, alias, operation);
        }
        if let Some(scene) = key.strip_prefix("scene/") {
            if key.len() > 256 { return None; }
            let (kind, rest) = scene.split_once('/')?;
            let (alias, rest) = rest.split_once('/')?;
            let (before_op, operation) = rest.rsplit_once('/')?;
            let (target, binding) = before_op.rsplit_once('/')?;
            let valid_kind = matches!(kind, "context" | "node" | "topic" | "service" | "action" | "parameter"
                | "transform" | "sensor" | "recording" | "replay" | "log" | "diagnostic" | "lifecycle"
                | "buffer" | "module_call" | "device" | "control" | "media" | "bridge" | "proposal"
                | "arbiter" | "cache" | "input");
            let valid_target = !target.is_empty() && !target.starts_with('-') && !matches!(target, "." | "..")
                && target.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b));
            let valid_binding = !binding.is_empty() && !binding.starts_with('-') && binding != "native-communication"
                && binding.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
            let valid_op = known_interface(operation)
                || matches!(operation, "resource.close" | "resource.observe" | "capability.revoke" | "request.describe" | "request.release" | "data.export");
            return (valid_kind && id(alias) && !alias.starts_with('-') && valid_target && valid_binding && valid_op)
                .then_some(Self::SceneOperation { kind, alias, target, binding, operation });
        }
        if let Some(dds) = key.strip_prefix("dds/") {
            if key.len() > 384 { return None; }
            let (link, rest) = dds.split_once('/')?;
            let (kind, rest) = rest.split_once('/')?;
            let (alias, rest) = rest.split_once('/')?;
            let (before_op, operation) = rest.rsplit_once('/')?;
            let (target, wire_type) = before_op.split_once('@')?;
            let valid_kind = matches!(kind, "topic" | "service" | "action");
            let valid_target = target.starts_with('/') && target.len() > 1 && target.len() <= 128
                && !matches!(target, "." | "..")
                && !target.contains("..")
                && !target.contains('@')
                && target.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b));
            let valid_wire = !wire_type.is_empty() && wire_type.len() <= 128
                && !wire_type.starts_with('/') && !wire_type.starts_with('-')
                && !wire_type.contains("..") && !wire_type.contains('@')
                && (wire_type.contains('/') || wire_type.contains("::"))
                && wire_type.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_:.-".contains(&b));
            let valid_op = known_interface(operation)
                || matches!(operation, "resource.close" | "resource.observe" | "capability.revoke" | "request.describe" | "request.release");
            return (id(link) && !link.starts_with('-') && valid_kind && id(alias) && !alias.starts_with('-')
                && valid_target && valid_wire && valid_op)
                .then_some(Self::DdsOperation { link, kind, alias, target, wire_type, operation });
        }
        if let Some(name) = key.strip_prefix("wasip1.startup.") {
            let base = name.strip_suffix("_wasm64").unwrap_or(name);
            if startup_grants(name).is_some() || matches!(base,
                "fd_advise" | "fd_fdstat_set_flags" | "fd_filestat_set_size" | "fd_pread" |
                "fd_prestat_dir_name" | "fd_read" | "fd_readdir" | "fd_tell" |
                "fd_renumber" | "fd_datasync" | "fd_sync" | "path_create_directory" |
                "path_filestat_set_times" | "path_link" | "path_remove_directory" | "path_rename" |
                "path_symlink" | "path_filestat_get" | "path_open" | "path_readlink" | "path_unlink_file") {
                return Some(Self::StartupInterface(name));
            }
            return None;
        }
        if let Some(name) = key.strip_prefix("wasip1.grant.") {
            return matches!(name, "args" | "environ" | "proc-exit" | "stdout.write" |
                "stderr.write" | "stdio.metadata" | "random" | "sched-yield" |
                "monotonic-timer" | "realtime-timer" | "private-workspace").then_some(Self::StartupGrant(name));
        }
        if let Some(grant) = key.strip_prefix("wasip1.clock.") {
            return match grant {
                "realtime-clock" | "monotonic-clock" | "process-clock" | "thread-clock"
                | "realtime-resolution" | "monotonic-resolution" | "process-resolution"
                | "thread-resolution" => Some(Self::ClockGrant(grant)),
                _ => None,
            };
        }
        if let Some(name) = key.strip_prefix("wasip1.") {
            return match name {
                "clock_res_get" | "clock_time_get" | "clock_res_get_wasm64"
                | "clock_time_get_wasm64" => Some(Self::ClockInterface(name)),
                _ => None,
            };
        }
        known_interface(key).then_some(Self::RosInterface(key))
    }
}
/// The VM registers each alias once. Independent action decisions share that
/// registration. Omit aliases without a grant so capability.open stays denied.
pub struct ReviewedGrant<'a> {
    pub kind: &'a str,
    pub target: &'a str,
    pub binding: &'a str,
    pub operations: Vec<&'a str>,
}
#[cfg(feature = "scenario-isolated")]
pub fn validate_communication_scope(rights: &BTreeMap<String, bool>, isolated_dds: bool) -> Result<()> {
    if !isolated_dds && rights.keys().any(|key| matches!(Permission::from_key(key), Some(Permission::Communication { .. }))) {
        return Err("native communication grants require the isolated DDS scenario entry".into());
    }
    Ok(())
}

pub fn reviewed_grants(rights: &BTreeMap<String, bool>) -> Result<BTreeMap<&str, ReviewedGrant<'_>>> {
    if rights.len() > MAX_PERMISSIONS {
        return Err("permission count exceeds budget".into());
    }
    for (interface, key) in [(SELF_REPORT, HIDE_SELF_REPORT), ("abi", HIDE_ABI)] {
        if rights.get(key).is_some_and(|hidden| !hidden || rights.contains_key(interface)) {
            return Err(format!("conflicting {interface} decisions"));
        }
    }
    let mut aliases = BTreeMap::new();
    for (key, allow) in rights {
        let (alias, kind, target, binding, operation) = match Permission::from_key(key).ok_or("unknown reviewed permission")? {
            Permission::LocalOperation { kind, alias, operation } => (alias, kind, alias, "local", operation),
            Permission::Metadata { kind, alias, target, operation } => (alias, kind, target, "metadata", operation),
            #[cfg(feature = "scenario-isolated")]
            Permission::Communication { kind, alias, operation } => (alias, kind, alias, "native-communication", operation),
            Permission::SceneOperation { kind, alias, target, binding, operation } => (alias, kind, target, binding, operation),
            Permission::DdsOperation { kind, alias, target, operation, .. } => {
                (alias, kind, target, "dds-link", operation)
            }
            _ => continue,
        };
        let prior = aliases.entry(alias).or_insert_with(|| ReviewedGrant { kind, target, binding, operations: Vec::new() });
        if (prior.kind, prior.target, prior.binding) != (kind, target, binding) {
            return Err(format!("conflicting resource bindings for {alias}"));
        }
        if *allow { prior.operations.push(operation); }
    }
    aliases.retain(|_, grant| !grant.operations.is_empty());
    Ok(aliases)
}
pub(crate) fn id(s: &str) -> bool {
    s.len() <= 128
        && !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn path(s: &str) -> Result<PathBuf> {
    let p = Path::new(s);
    if s.contains(':') || s.contains('\\') {
        return Err("expected a local path without a URI scheme".into());
    }
    if s.is_empty()
        || s.bytes().any(|x| x < 32 || x == 127)
        || !p.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err("expected bundle-relative path".into());
    }
    Ok(p.into())
}

fn driver_attachment(node: Node) -> Result<DriverAttachment> {
    let mut allowed_attrs = vec![
        "vm", "alias", "contract-sha256", "aimdk-route", "aimdk-frame-bytes", "aimdk-peer-uid", "agilex-route", "agilex-frame-bytes", "agilex-peer-uid", "booster-route", "booster-frame-bytes", "booster-peer-uid", "boston-dynamics-route", "boston-dynamics-frame-bytes", "boston-dynamics-peer-uid", "clearpath-route", "clearpath-frame-bytes", "clearpath-peer-uid", "deep-robotics-route", "deep-robotics-frame-bytes", "deep-robotics-peer-uid", "dobot-route", "dobot-frame-bytes", "dobot-peer-uid", "doosan-route", "doosan-frame-bytes", "doosan-peer-uid", "elephant-route", "elephant-frame-bytes", "elephant-peer-uid", "fanuc-route", "fanuc-frame-bytes", "fanuc-peer-uid", "flexiv-route", "flexiv-frame-bytes", "flexiv-peer-uid", "fourier-route", "fourier-frame-bytes", "fourier-peer-uid", "franka-route", "franka-frame-bytes", "franka-peer-uid", "hello-robot-route", "hello-robot-frame-bytes", "hello-robot-peer-uid", "kinova-route", "kinova-frame-bytes", "kinova-peer-uid", "kuka-route", "kuka-frame-bytes", "kuka-peer-uid", "sandbox", "uid", "gid", "memory-bytes", "pids", "cpu-micros", "request-millis", "request-bytes", "response-bytes",
    ];
    for p in crate::agibot::EXTRA_PLATFORMS {
        allowed_attrs.extend([p.route_attr, p.frame_attr, p.peer_attr]);
    }
    attributes(node, "attachment", &allowed_attrs)?;
    let vm = attr(node, "vm")?;
    let alias = attr(node, "alias")?;
    if node.children().any(|n| n.is_element())
        || !id(vm) || vm.starts_with('-')
        || !matches!(Permission::from_key(&format!("driver/{alias}/buffer.read")), Some(Permission::DriverRead(_)))
    {
        return Err("invalid driver attachment endpoints".into());
    }
    let number = |name| -> Result<u32> {
        attr(node, name)?.parse().map_err(|_| format!("invalid driver {name}"))
    };
    let identity = (number("uid")?, number("gid")?);
    let pids = number("pids")?;
    let cpu_micros = number("cpu-micros")?;
    let request_millis = node.attribute("request-millis").map(|value| {
        value.parse::<u64>().ok()
            .filter(|ms| (1..=i64::MAX as u64 / 1_000_000).contains(ms))
            .ok_or("invalid driver request duration")
    }).transpose()?;
    let memory_bytes = attr(node, "memory-bytes")?.parse()
        .map_err(|_| "invalid driver memory budget")?;
    if [identity.0, identity.1].iter().any(|n| *n == 0 || *n == u32::MAX)
        || !(1..=65536).contains(&pids)
        || !(1000..=100_000_000).contains(&cpu_micros)
        || memory_bytes == 0
    {
        return Err("driver requires a non-root identity and bounded resources".into());
    }
    let payload = |name: &'static str, minimum: u32| -> Result<u32> {
        let size = if node.attribute(name).is_some() { number(name)? } else { 32 };
        if size < minimum || u64::from(size) > crate::attachment::MAX_PAYLOAD_BYTES {
            return Err(format!("invalid attachment {name}: expected {minimum} through 65536"));
        }
        Ok(size)
    };
    let request_bytes = payload("request-bytes", 24)?;
    let response_bytes = payload("response-bytes", 8)?;
    let digest = attr(node, "contract-sha256")?;
    if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err("invalid driver contract digest".into());
    }
    let mut socket_contract = [0; 32];
    for (index, value) in socket_contract.iter_mut().enumerate() {
        *value = u8::from_str_radix(&digest[index * 2..index * 2 + 2], 16)
            .map_err(|_| "invalid driver contract digest")?;
    }
    if socket_contract == [0; 32] {
        return Err("driver contract digest cannot be zero".into());
    }
    let mut families = vec![
        (crate::agibot::NAMESPACE, "aimdk-route", "aimdk-frame-bytes", "aimdk-peer-uid"),
        (crate::agibot::AGILEX_NAMESPACE, "agilex-route", "agilex-frame-bytes", "agilex-peer-uid"),
        (crate::agibot::BOOSTER_NAMESPACE, "booster-route", "booster-frame-bytes", "booster-peer-uid"),
        (crate::agibot::BOSTON_DYNAMICS_NAMESPACE, "boston-dynamics-route", "boston-dynamics-frame-bytes", "boston-dynamics-peer-uid"),
        (crate::agibot::CLEARPATH_NAMESPACE, "clearpath-route", "clearpath-frame-bytes", "clearpath-peer-uid"),
        (crate::agibot::DEEP_ROBOTICS_NAMESPACE, "deep-robotics-route", "deep-robotics-frame-bytes", "deep-robotics-peer-uid"),
        (crate::agibot::DOBOT_NAMESPACE, "dobot-route", "dobot-frame-bytes", "dobot-peer-uid"),
        (crate::agibot::DOOSAN_NAMESPACE, "doosan-route", "doosan-frame-bytes", "doosan-peer-uid"),
        (crate::agibot::ELEPHANT_NAMESPACE, "elephant-route", "elephant-frame-bytes", "elephant-peer-uid"),
        (crate::agibot::FANUC_NAMESPACE, "fanuc-route", "fanuc-frame-bytes", "fanuc-peer-uid"),
        (crate::agibot::FLEXIV_NAMESPACE, "flexiv-route", "flexiv-frame-bytes", "flexiv-peer-uid"),
        (crate::agibot::FOURIER_NAMESPACE, "fourier-route", "fourier-frame-bytes", "fourier-peer-uid"),
        (crate::agibot::FRANKA_NAMESPACE, "franka-route", "franka-frame-bytes", "franka-peer-uid"),
        (crate::agibot::HELLO_ROBOT_NAMESPACE, "hello-robot-route", "hello-robot-frame-bytes", "hello-robot-peer-uid"),
        (crate::agibot::KINOVA_NAMESPACE, "kinova-route", "kinova-frame-bytes", "kinova-peer-uid"),
        (crate::agibot::KUKA_NAMESPACE, "kuka-route", "kuka-frame-bytes", "kuka-peer-uid"),
    ];
    for p in crate::agibot::EXTRA_PLATFORMS {
        families.push((p.namespace, p.route_attr, p.frame_attr, p.peer_attr));
    }
    let mut selected = families.iter().filter(|(_, key, frame, peer)|
        [key, frame, peer].into_iter().any(|name| node.attribute(*name).is_some()));
    let &(space, key, frame, peer) = selected.next().unwrap_or(&families[0]);
    if selected.next().is_some() { return Err("mixed platform attachment attributes".into()); }
    let aimdk = node.attribute(key).map(|name| crate::agibot::Route::find(name)
        .filter(|r|r.namespace()==space && r.digest==socket_contract)
        .ok_or("unknown platform route or mismatched digest")).transpose()?;
    if aimdk.is_none() && ([crate::agibot::ROUTES,crate::agibot::AGILEX_ROUTES,crate::agibot::BOOSTER_ROUTES,crate::agibot::BOSTON_DYNAMICS_ROUTES,crate::agibot::CLEARPATH_ROUTES,crate::agibot::DEEP_ROBOTICS_ROUTES,crate::agibot::DOBOT_ROUTES,crate::agibot::DOOSAN_ROUTES,crate::agibot::ELEPHANT_ROUTES,crate::agibot::FANUC_ROUTES,crate::agibot::FLEXIV_ROUTES,crate::agibot::FOURIER_ROUTES,crate::agibot::FRANKA_ROUTES,crate::agibot::HELLO_ROBOT_ROUTES,crate::agibot::KINOVA_ROUTES,crate::agibot::KUKA_ROUTES]
        .into_iter().chain(crate::agibot::EXTRA_PLATFORMS.iter().map(|p| p.routes)).flatten().any(|r|r.digest==socket_contract)) {
        return Err("platform endpoint requires its exact reviewed route".into());
    }
    let aimdk_frame_bytes = node.attribute(frame).map(|_|number(frame)).transpose()?.unwrap_or(0);
    if aimdk_frame_bytes>32*1024*1024 || (aimdk_frame_bytes!=0 && (aimdk.is_none() || request_bytes<=24 || response_bytes<=24)) {
        return Err("invalid platform frame reservation or fragment size".into());
    }
    let aimdk_peer_uid=node.attribute(peer).map(|_|number(peer)).transpose()?;
    if aimdk_peer_uid.is_some_and(|uid|aimdk.is_none() || uid==u32::MAX) || space!=crate::agibot::NAMESPACE && aimdk_peer_uid.is_none() {
        return Err("invalid platform peer selection".into());
    }
    Ok(DriverAttachment { aimdk, aimdk_frame_bytes, aimdk_peer_uid,
        vm: vm.into(), readers: Vec::new(), alias: alias.into(), socket_contract, sandbox: path(attr(node, "sandbox")?)?,
        identity, memory_bytes, pids, cpu_micros, request_millis, request_bytes, response_bytes,
    })
}
fn parse_dds_link(node: Node) -> Result<crate::dds_link::DdsLink> {
    if node
        .attributes()
        .any(|a| crate::dds_link::is_forbidden_legacy_attr(a.name()))
    {
        return Err(crate::dds_link::LEGACY_ROS_BYPASS_REFUSED.into());
    }
    attributes(
        node,
        "dds-link",
        &[
            "id",
            "vm",
            "domain-id",
            "transport",
            "peer",
            "security-mode",
            "governance-sha256",
            "permissions-sha256",
            "max-datagram-bytes",
            "rate-limit-hz",
        ],
    )?;
    if node.children().any(|n| n.is_element()) {
        return Err("dds-link element cannot contain child elements".into());
    }
    let link_id = attr(node, "id")?;
    let vm = attr(node, "vm")?;
    if !id(link_id) || !id(vm) {
        return Err("invalid id or vm in dds-link".into());
    }
    let domain_id: u16 = attr(node, "domain-id")?
        .parse()
        .map_err(|_| "invalid DDS domain-id")?;
    if domain_id > 232 {
        return Err("DDS domain-id must be between 0 and 232".into());
    }
    let transport = crate::dds_link::DdsTransport::parse(attr(node, "transport")?)?;
    let peer = crate::dds_link::parse_peer_addr(attr(node, "peer")?, transport)?;
    let sec_raw = attr(node, "security-mode")?;
    let security = match sec_raw {
        "plaintext-loopback" => {
            if transport != crate::dds_link::DdsTransport::UdpLoopback {
                return Err("SECURITY BLOCKED: plaintext-loopback is only permitted with transport=\"udp-loopback\"; remote udp-unicast requires security-mode=\"dds-security\"".into());
            }
            if node.attribute("governance-sha256").is_some()
                || node.attribute("permissions-sha256").is_some()
            {
                return Err("plaintext-loopback must not specify governance-sha256 or permissions-sha256".into());
            }
            crate::dds_link::DdsSecurityMode::PlaintextLoopback
        }
        "dds-security" => {
            let gov = attr(node, "governance-sha256")?;
            let perms = attr(node, "permissions-sha256")?;
            if !crate::dds_link::valid_hex_sha256(gov) || !crate::dds_link::valid_hex_sha256(perms)
            {
                return Err("dds-security requires non-zero 64-hex governance-sha256 and permissions-sha256".into());
            }
            crate::dds_link::DdsSecurityMode::DdsSecurity {
                governance_sha256: gov.to_owned(),
                permissions_sha256: perms.to_owned(),
            }
        }
        other => {
            return Err(format!(
                "SECURITY BLOCKED: unsupported security-mode {other:?}; expected plaintext-loopback (127.0.0.1 only) or dds-security"
            ));
        }
    };
    let max_datagram_bytes = match node.attribute("max-datagram-bytes") {
        None => 4096,
        Some(_) => {
            let v: u32 = attr(node, "max-datagram-bytes")?
                .parse()
                .map_err(|_| "invalid max-datagram-bytes")?;
            if !(64..=65536).contains(&v) {
                return Err("max-datagram-bytes must be between 64 and 65536".into());
            }
            v
        }
    };
    let rate_limit_hz = match node.attribute("rate-limit-hz") {
        None => 1000,
        Some(_) => {
            let v: u32 = attr(node, "rate-limit-hz")?
                .parse()
                .map_err(|_| "invalid rate-limit-hz")?;
            if !(1..=100_000).contains(&v) {
                return Err("rate-limit-hz must be between 1 and 100000".into());
            }
            v
        }
    };
    Ok(crate::dds_link::DdsLink {
        id: link_id.into(),
        vm: vm.into(),
        domain_id,
        transport,
        peer,
        security,
        max_datagram_bytes,
        rate_limit_hz,
    })
}

pub fn validate_dds_grants_against_links(
    vm_id: &str,
    rights: &BTreeMap<String, bool>,
    dds_links: &[crate::dds_link::DdsLink],
) -> Result<()> {
    for key in rights.keys() {
        if let Some(Permission::DdsOperation { link, .. }) = Permission::from_key(key) {
            if !dds_links.iter().any(|l| l.id == link && l.vm == vm_id) {
                return Err(format!(
                    "VM {vm_id:?} references undeclared or unowned DDS link {link:?} in {key:?}"
                ));
            }
        }
    }
    Ok(())
}

pub fn deployment(s: &str) -> Result<Deployment> {
    let d = document(s)?;
    let root = d.root_element();
    if crate::dds_link::is_forbidden_legacy_tag(root.tag_name().name())
        || root
            .attributes()
            .any(|a| crate::dds_link::is_forbidden_legacy_attr(a.name()))
    {
        return Err(crate::dds_link::LEGACY_ROS_BYPASS_REFUSED.into());
    }
    attributes(root, "deployment", &["id"])?;
    let name = attr(root, "id")?;
    if !id(name) {
        return Err("invalid deployment ID".into());
    }
    let mut processes = Vec::new();
    let mut lockfile = None;
    let mut drivers = Vec::new();
    let mut dds_links = Vec::new();
    let mut dds_endpoints = BTreeSet::new();
    let mut supervisor = None;
    let mut ids = BTreeSet::new();
    for node in root.children().filter(Node::is_element) {
        if crate::dds_link::is_forbidden_legacy_tag(node.tag_name().name())
            || node
                .attributes()
                .any(|a| crate::dds_link::is_forbidden_legacy_attr(a.name()))
        {
            return Err(crate::dds_link::LEGACY_ROS_BYPASS_REFUSED.into());
        }
        if node.tag_name().name() == "lockfile" {
            if lockfile.replace(offline::Lockfile::parse(node)?).is_some() {
                return Err("duplicate deployment lockfile".into());
            }
            continue;
        }
        if node.tag_name().name() == "dds-link" {
            if dds_links.len() >= 128 {
                return Err("dds-link count exceeds budget".into());
            }
            let raw_id = attr(node, "id")?;
            let link = parse_dds_link(node)?;
            if !ids.insert(raw_id) {
                return Err(format!("duplicate deployment identifier {raw_id:?}"));
            }
            if !dds_endpoints.insert((link.vm.clone(), link.domain_id, link.peer)) {
                return Err("duplicate DDS link endpoint on the same VM and domain".into());
            }
            dds_links.push(link);
            continue;
        }
        if node.tag_name().name() == "supervisor" {
            attributes(
                node,
                "supervisor",
                &["memory-bytes", "pids", "cpu-micros", "cpus", "memory-nodes"],
            )?;
            if supervisor.is_some() || node.children().any(|n| n.is_element()) {
                return Err("exactly one leaf supervisor configuration is permitted".into());
            }
            let memory_bytes = attr(node, "memory-bytes")?
                .parse::<u64>()
                .map_err(|_| "invalid supervisor memory budget")?;
            let pids = attr(node, "pids")?
                .parse::<u32>()
                .map_err(|_| "invalid supervisor task budget")?;
            let cpu_micros = attr(node, "cpu-micros")?
                .parse::<u32>()
                .map_err(|_| "invalid supervisor CPU budget")?;
            if memory_bytes < 16 * 1024 * 1024
                || !(8..=65536).contains(&pids)
                || !(1000..=100_000_000).contains(&cpu_micros)
            {
                return Err("invalid supervisor resource bounds".into());
            }
            supervisor = Some(Supervisor {
                memory_bytes,
                pids,
                cpu_micros,
                cpus: node
                    .attribute("cpus")
                    .map(crate::placement::Set::parse)
                    .transpose()?,
                memory_nodes: node
                    .attribute("memory-nodes")
                    .map(crate::placement::Set::parse)
                    .transpose()?,
            });
            continue;
        }
        if node.tag_name().name() == "driver" {
            attributes(
                node,
                "driver",
                &[
                    "id",
                    "file",
                    "sha256",
                    "vendor-version",
                    "kind",
                    "hardware-id",
                    "elf-signer",
                ],
            )?;
            let name = attr(node, "id")?;
            let key = attr(node, "hardware-id")?;
            let digest = attr(node, "sha256")?;
            let kind = attr(node, "kind")?;
            let version = attr(node, "vendor-version")?;
            if drivers.len() >= 128
                || !id(name)
                || !id(key)
                || !ids.insert(name)
                || !matches!(kind, "shared-library" | "executable")
                || digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || version.len() > 128
                || !version.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err("invalid driver".into());
            }
            let mut children = node.children().filter(Node::is_element);
            let attachment = children.next().map(driver_attachment).transpose()?;
            if children.next().is_some() || (attachment.is_some() && kind != "executable") {
                return Err("an executable driver may define one attachment".into());
            }
            let file_path = path(attr(node, "file")?)?;
            crate::dds_link::check_driver_not_legacy_ros(name, &file_path, key)?;
            drivers.push(DriverArtifact {
                id: name.into(),
                file: file_path,
                digest: digest.into(),
                hardware_id: key.into(),
                kind: kind.into(),
                vendor_version: version.into(),
                elf_signer: node.attribute("elf-signer").map(path).transpose()?,
                attachment,
            });
            continue;
        }
        let mut vm_attrs = vec![
            "id",
            "module-id",
            "module",
            "sha256",
            "policy",
            "vm-policy",
            "engine",
            "aot-policy",
            "aimdk-version", "agilex-version", "booster-version", "boston-dynamics-version", "clearpath-version", "deep-robotics-version", "dobot-version", "doosan-version", "elephant-version", "fanuc-version", "flexiv-version", "fourier-version", "franka-version", "hello-robot-version", "kinova-version", "kuka-version",
            "recommendations",
            "memory-bytes",
            "driver-budget-bytes",
            "pids",
            "start-on-boot",
            "restart-on-crash",
            "uid",
            "gid",
            "cpu-micros",
            "restart-limit",
            "restart-delay-ms",
            "cpus",
            "memory-nodes",
        ];
        for p in crate::agibot::EXTRA_PLATFORMS {
            vm_attrs.push(p.version_attr);
        }
        attributes(node, "vm", &vm_attrs)?;
        let name = attr(node, "id")?;
        let digest = attr(node, "sha256")?;
        if processes.len() >= 128
            || !id(name)
            || !ids.insert(name)
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("invalid or duplicate VM identity or digest".into());
        }
        let memory_bytes = attr(node, "memory-bytes")?
            .parse::<u64>()
            .map_err(|_| "invalid memory budget")?;
        let pids = attr(node, "pids")?
            .parse::<u32>()
            .map_err(|_| "invalid task budget")?;
        if memory_bytes == 0 || pids == 0 {
            return Err("process budgets must be positive".into());
        }
        let number = |key: &str, default: u32| -> Result<u32> {
            node.attribute(key)
                .map(|v| v.parse::<u32>().map_err(|_| format!("invalid {key}")))
                .unwrap_or(Ok(default))
        };
        let driver_budget_bytes = node.attribute("driver-budget-bytes")
            .map(|v| v.parse::<u64>().map_err(|_| "invalid VM driver registry budget"))
            .transpose()?.unwrap_or(1_048_576.min(memory_bytes));
        if driver_budget_bytes > memory_bytes {
            return Err("driver registry budget exceeds VM memory".into());
        }
        let identity = match (node.attribute("uid"), node.attribute("gid")) {
            (None, None) => None,
            (Some(_), Some(_)) => {
                let uid = number("uid", 0)?;
                let gid = number("gid", 0)?;
                if uid == 0 || gid == 0 || uid == u32::MAX || gid == u32::MAX {
                    return Err("guest uid and gid must be non-root identities".into());
                }
                if processes
                    .iter()
                    .any(|p: &Process| p.identity.is_some_and(|(u, g)| u == uid || g == gid))
                {
                    return Err("each VM needs a distinct uid and gid".into());
                }
                Some((uid, gid))
            }
            _ => return Err("uid and gid must be specified together".into()),
        };
        let cpu_micros = number("cpu-micros", 100_000)?;
        let restart_limit = number("restart-limit", 3)?;
        let restart_delay_ms = number("restart-delay-ms", 1000)?;
        if !(1000..=100_000_000).contains(&cpu_micros)
            || restart_limit > 32
            || !(100..=60_000).contains(&restart_delay_ms)
        {
            return Err("invalid CPU or restart bounds".into());
        }
        let engine = match node.attribute("engine").unwrap_or("aot") {
            "aot" => Engine::Aot,
            "interpreter" => Engine::Interpreter,
            _ => return Err("VM engine must be aot or interpreter".into()),
        };
        let aot_policy = match (engine, node.attribute("aot-policy")) {
            (_, None) => None,
            (Engine::Interpreter, Some(_)) => return Err("aot-policy requires the AOT engine".into()),
            (Engine::Aot, Some("default")) => Some("default"),
            (Engine::Aot, Some("fast-compile")) => Some("fast-compile"),
            (Engine::Aot, Some("balanced")) => Some("balanced"),
            (Engine::Aot, Some("max")) => Some("max"),
            _ => return Err("unknown deployment AOT policy".into()),
        };
        let module = path(attr(node, "module")?)?;
        let booster_version = node.attribute("booster-version").map(str::to_owned);
        if booster_version.as_ref().is_some_and(|v| !crate::agibot::BOOSTER_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Booster interface release".into());
        }
        let boston_dynamics_version = node.attribute("boston-dynamics-version").map(str::to_owned);
        if boston_dynamics_version.as_ref().is_some_and(|v| !crate::agibot::BOSTON_DYNAMICS_VERSIONS.contains(&v.as_str())) {
            return Err("unknown BostonDynamics interface release".into());
        }
        let clearpath_version = node.attribute("clearpath-version").map(str::to_owned);
        if clearpath_version.as_ref().is_some_and(|v| !crate::agibot::CLEARPATH_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Clearpath interface release".into());
        }
        let deep_robotics_version = node.attribute("deep-robotics-version").map(str::to_owned);
        if deep_robotics_version.as_ref().is_some_and(|v| !crate::agibot::DEEP_ROBOTICS_VERSIONS.contains(&v.as_str())) {
            return Err("unknown DeepRobotics interface release".into());
        }
        let dobot_version = node.attribute("dobot-version").map(str::to_owned);
        if dobot_version.as_ref().is_some_and(|v| !crate::agibot::DOBOT_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Dobot interface release".into());
        }
        let doosan_version = node.attribute("doosan-version").map(str::to_owned);
        if doosan_version.as_ref().is_some_and(|v| !crate::agibot::DOOSAN_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Doosan interface release".into());
        }
        let elephant_version = node.attribute("elephant-version").map(str::to_owned);
        if elephant_version.as_ref().is_some_and(|v| !crate::agibot::ELEPHANT_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Elephant interface release".into());
        }
        let fanuc_version = node.attribute("fanuc-version").map(str::to_owned);
        if fanuc_version.as_ref().is_some_and(|v| !crate::agibot::FANUC_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Fanuc interface release".into());
        }
        let flexiv_version = node.attribute("flexiv-version").map(str::to_owned);
        if flexiv_version.as_ref().is_some_and(|v| !crate::agibot::FLEXIV_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Flexiv interface release".into());
        }
        let fourier_version = node.attribute("fourier-version").map(str::to_owned);
        if fourier_version.as_ref().is_some_and(|v| !crate::agibot::FOURIER_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Fourier interface release".into());
        }
        let franka_version = node.attribute("franka-version").map(str::to_owned);
        if franka_version.as_ref().is_some_and(|v| !crate::agibot::FRANKA_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Franka interface release".into());
        }
        let hello_robot_version = node.attribute("hello-robot-version").map(str::to_owned);
        if hello_robot_version.as_ref().is_some_and(|v| !crate::agibot::HELLO_ROBOT_VERSIONS.contains(&v.as_str())) {
            return Err("unknown HelloRobot interface release".into());
        }
        let kinova_version = node.attribute("kinova-version").map(str::to_owned);
        if kinova_version.as_ref().is_some_and(|v| !crate::agibot::KINOVA_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Kinova interface release".into());
        }
        let kuka_version = node.attribute("kuka-version").map(str::to_owned);
        if kuka_version.as_ref().is_some_and(|v| !crate::agibot::KUKA_VERSIONS.contains(&v.as_str())) {
            return Err("unknown Kuka interface release".into());
        }
        let agilex_version = node.attribute("agilex-version").map(str::to_owned);
        if agilex_version.as_ref().is_some_and(|v| !crate::agibot::AGILEX_VERSIONS.contains(&v.as_str())) {
            return Err("unknown AgileX product release".into());
        }
        let aimdk_version = node.attribute("aimdk-version").map(str::to_owned);
        if aimdk_version.as_ref().is_some_and(|v| !crate::agibot::VERSIONS.contains(&v.as_str())) {
            return Err("unknown AgiBot X2 AimDK release".into());
        }
        let mut extra_platform_versions = BTreeMap::new();
        for p in crate::agibot::EXTRA_PLATFORMS {
            if let Some(v) = node.attribute(p.version_attr) {
                if !p.versions.contains(&v) {
                    return Err(format!("unknown {} interface release", p.id));
                }
                extra_platform_versions.insert(p.id, v.to_owned());
            }
        }
        let libraries = libraries::Libraries::parse(node, name, &module)?;
        let module_id = node.attribute("module-id");
        if module_id.is_some_and(|id| !libraries::identifier(id))
            || !libraries.ordered.is_empty() && (module_id.is_none()
                || libraries.ordered.iter().any(|lib| Some(lib.module_id.as_str()) == module_id))
        {
            return Err("a Wasm library graph requires a distinct explicit main module-id".into());
        }
        processes.push(Process {
            id: name.into(),
            engine,
            aot_policy,
            aimdk_version, agilex_version, booster_version, boston_dynamics_version, clearpath_version, deep_robotics_version, dobot_version, doosan_version, elephant_version, fanuc_version, flexiv_version, fourier_version, franka_version, hello_robot_version, kinova_version, kuka_version,
            extra_platform_versions,
            module,
            libraries,
            module_id: module_id.map(str::to_owned),
            digest: digest.into(),
            policy: path(attr(node, "policy")?)?,
            boot_start: flag(node, "start-on-boot")?,
            crash_restart: flag(node, "restart-on-crash")?,
            recommendations: node.attribute("recommendations").map(path).transpose()?,
            memory_bytes,
            driver_budget_bytes,
            pids,
            vm_policy: node.attribute("vm-policy").map(path).transpose()?,
            identity,
            cpu_micros,
            restart_limit,
            restart_delay_ms,
            cpus: node
                .attribute("cpus")
                .map(crate::placement::Set::parse)
                .transpose()?,
            memory_nodes: node
                .attribute("memory-nodes")
                .map(crate::placement::Set::parse)
                .transpose()?,
        })
    }
    if processes.is_empty() {
        return Err("empty deployment".into());
    }
    for link in &dds_links {
        if !processes.iter().any(|p| p.id == link.vm) {
            return Err(format!("dds-link {:?} references unknown VM {:?}", link.id, link.vm));
        }
    }
    validate_attachments(&processes, &drivers)?;
    Ok(Deployment {
        id: name.into(),
        lockfile,
        processes,
        drivers,
        dds_links,
        supervisor,
    })
}

impl Deployment {
    pub fn bind_driver_readers(&mut self, closure: &offline::Closure) -> Result<()> {
        for driver in &mut self.drivers {
            let Some(attachment) = &mut driver.attachment else { continue };
            let clients = closure.clients.iter().filter(|c| c.driver == driver.id);
            if clients.clone().next().is_some() && !clients.clone().any(|c| c.vm == attachment.vm) {
                return Err("driver client not approved".into());
            }
            attachment.readers = clients.filter(|c| c.vm != attachment.vm).map(|c| c.vm.clone()).collect();
        }
        validate_attachments(&self.processes, &self.drivers)
    }
}

fn validate_attachments(processes: &[Process], drivers: &[DriverArtifact]) -> Result<()> {
    let mut uids = processes.iter().filter_map(|p| p.identity.map(|(uid, _)| uid)).collect::<BTreeSet<_>>();
    let mut gids = processes.iter().filter_map(|p| p.identity.map(|(_, gid)| gid)).collect::<BTreeSet<_>>();
    let mut routes = BTreeSet::new();
    let mut sandboxes = Vec::<(&str, &Path)>::new();
    let mut reservations = BTreeMap::<&str, u64>::new();
    for attachment in drivers.iter().filter_map(|driver| driver.attachment.as_ref()) {
        if !uids.insert(attachment.identity.0) || !gids.insert(attachment.identity.1) {
            return Err("each VM and driver requires distinct host identities".into());
        }
        if attachment.shared() && attachment.aimdk.is_some() {
            return Err("only read-only buffer attachments may be shared".into());
        }
        let (vm_bytes, provider_bytes) = attachment.buffer_bytes();
        let provider_total = provider_bytes.checked_mul(attachment.clients().count() as u64)
            .ok_or("driver reservation overflow")?;
        for client in attachment.clients() {
            let vm = processes.iter().find(|p| p.id == client)
                .ok_or("driver attachment requires an existing VM")?;
            if attachment.shared() && (vm.crash_restart || vm.boot_start) {
                return Err("shared driver clients require a coordinated operator start".into());
            }
            if attachment.aimdk.is_some_and(|r| !r.selected_in(vm)) {
                return Err("platform attachment release differs from the VM selection".into());
            }
            if !routes.insert((client, &attachment.alias)) {
                return Err("duplicate driver attachment alias in one VM".into());
            }
            if sandboxes.iter().any(|&(target, path)| target == vm.id &&
                (path.starts_with(&attachment.sandbox) || attachment.sandbox.starts_with(path))) {
                return Err("drivers attached to the same VM require disjoint sandboxes".into());
            }
            sandboxes.push((&vm.id, &attachment.sandbox));
            let total = reservations.entry(&vm.id).or_default();
            *total = total.checked_add(vm_bytes).ok_or("driver reservation overflow")?;
            if *total > vm.driver_budget_bytes || provider_total > attachment.memory_bytes {
                return Err("attachment message buffers exceed the aggregate VM or individual provider memory budget".into());
            }
        }
    }
    // Check after collecting every VM and driver identity so the result is
    // independent of declaration order. The external source is a third principal.
    for endpoint in drivers.iter().filter_map(|driver| driver.attachment.as_ref()) {
        if endpoint.aimdk.is_some_and(|r| r.namespace() == crate::agibot::STATE_NAMESPACE) {
            let peer = endpoint.aimdk_peer_uid.ok_or("missing state source identity")?;
            if peer == 0 || uids.contains(&peer) {
                return Err("robot state source requires a separate non-root identity".into());
            }
            if endpoint.aimdk_frame_bytes > 15381 {
                return Err("robot state frame exceeds the maximum WRS1 record".into());
            }
        }
    }
    let mut hardware = BTreeSet::new();
    if drivers.iter().any(|driver| !hardware.insert(&driver.hardware_id)) {
        return Err("driver hardware owner conflict".into());
    }
    Ok(())
}
pub fn recommendations(s: &str) -> Result<BTreeMap<String, bool>> {
    let d = document(s)?;
    let root = d.root_element();
    attributes(root, "recommendations", &[])?;
    let mut grants = BTreeMap::new();
    for n in root.children().filter(Node::is_element) {
        if crate::dds_link::is_forbidden_legacy_tag(n.tag_name().name())
            || n.attributes()
                .any(|a| crate::dds_link::is_forbidden_legacy_attr(a.name()))
        {
            return Err(crate::dds_link::LEGACY_ROS_BYPASS_REFUSED.into());
        }
        let (key, decision) = match n.tag_name().name() {
            "interface" => {
                attributes(n, "interface", &["name", "expose"])?;
                let key = attr(n, "name")?;
                if native_preload_request(key) {
                    return Err(NATIVE_PRELOAD_REFUSED.into());
                }
                if !matches!(Permission::from_key(key), Some(Permission::RosInterface(_) | Permission::LegacyRosAbi { .. } | Permission::ClockInterface(_) | Permission::AimdkCodec | Permission::AgilexCodec | Permission::BoosterCodec | Permission::BostonDynamicsCodec | Permission::ClearpathCodec | Permission::DeepRoboticsCodec | Permission::DobotCodec | Permission::DoosanCodec | Permission::ElephantCodec | Permission::FanucCodec | Permission::FlexivCodec | Permission::FourierCodec | Permission::FrankaCodec | Permission::HelloRobotCodec | Permission::KinovaCodec | Permission::KukaCodec | Permission::PlatformCodec(_))) {
                    return Err("invalid interface".into());
                }
                (key.to_owned(), attr(n, "expose")?)
            }
            "wasip1-startup" => {
                attributes(n, "wasip1-startup", &["name", "expose"])?;
                let field = attr(n, "name")?;
                let key = format!("wasip1.startup.{field}");
                let expose = attr(n, "expose")?;
                if !matches!(Permission::from_key(&key), Some(Permission::StartupInterface(_)))
                    || (expose == "allow" && startup_grants(field).is_none()) {
                    return Err(format!("unsupported WASIp1 startup interface or decision: {field}"));
                }
                (key, expose)
            }
            "wasip1-grant" => {
                attributes(n, "wasip1-grant", &["name", "access"])?;
                let key = format!("wasip1.grant.{}", attr(n, "name")?);
                if !matches!(Permission::from_key(&key), Some(Permission::StartupGrant(_))) {
                    return Err("unsupported WASIp1 startup grant".into());
                }
                (key, attr(n, "access")?)
            }
            "wasip1-clock" => {
                attributes(n, "wasip1-clock", &["name", "access"])?;
                let key = format!("wasip1.clock.{}", attr(n, "name")?);
                if !matches!(Permission::from_key(&key), Some(Permission::ClockGrant(_))) {
                    return Err("invalid WASIp1 clock read permission".into());
                }
                (key, attr(n, "access")?)
            }
            "self-report" => {
                attributes(n, "self-report", &["selector", "access"])?;
                let key = format!("report/{}", attr(n, "selector")?);
                Permission::from_key(&key).ok_or("invalid permission-report selector")?;
                (key, attr(n, "access")?)
            }
            "driver-resource" => {
                attributes(n, "driver-resource", &["alias", "operation", "access"])?;
                let key = format!("driver/{}/{}", attr(n, "alias")?, attr(n, "operation")?);
                Permission::from_key(&key).ok_or("invalid driver resource or operation")?;
                (key, attr(n, "access")?)
            }
            "metadata" => {
                attributes(n, "metadata", &["type", "alias", "target", "operation", "access"])?;
                let (kind, alias, target, op) = (attr(n,"type")?, attr(n,"alias")?, attr(n,"target")?, attr(n,"operation")?);
                Permission::metadata(kind, alias, target, op).ok_or("invalid metadata target or operation")?;
                (format!("metadata/{kind}/{alias}/{target}/{op}"), attr(n,"access")?)
            }
            "local-resource" => {
                attributes(n, "local-resource", &["type", "alias", "operation", "access"])?;
                let (kind, alias, op) = (attr(n, "type")?, attr(n, "alias")?, attr(n, "operation")?);
                Permission::local(kind, alias, op).ok_or("invalid local resource or operation")?;
                (format!("local/{kind}/{alias}/{op}"), attr(n, "access")?)
            }
            #[cfg(feature = "scenario-isolated")]
            "communication-resource" => {
                attributes(n, "communication-resource", &["type", "alias", "operation", "access"])?;
                let (kind, alias, op) = (attr(n, "type")?, attr(n, "alias")?, attr(n, "operation")?);
                Permission::communication(kind, alias, op).ok_or("invalid communication resource or operation")?;
                (format!("communication/{kind}/{alias}/{op}"), attr(n, "access")?)
            }
            "scene-resource" => {
                attributes(n, "scene-resource", &["type", "alias", "target", "binding", "operation", "access"])?;
                let (kind, alias, target, binding, op) = (attr(n, "type")?, attr(n, "alias")?, attr(n, "target")?, attr(n, "binding")?, attr(n, "operation")?);
                let key = format!("scene/{kind}/{alias}/{target}/{binding}/{op}");
                Permission::from_key(&key).ok_or("invalid scene resource or operation")?;
                (key, attr(n, "access")?)
            }
            "dds-resource" => {
                attributes(n, "dds-resource", &["link", "type", "alias", "target", "wire-type", "operation", "access"])?;
                let (link, kind, alias, target, wire_type, op) = (
                    attr(n, "link")?,
                    attr(n, "type")?,
                    attr(n, "alias")?,
                    attr(n, "target")?,
                    attr(n, "wire-type")?,
                    attr(n, "operation")?,
                );
                let key = format!("dds/{link}/{kind}/{alias}/{target}@{wire_type}/{op}");
                Permission::from_key(&key).ok_or("invalid DDS resource, wire-type or operation")?;
                (key, attr(n, "access")?)
            }
            _ => return Err("unexpected recommendation element".into()),
        };
        if grants.len() >= MAX_PERMISSIONS || n.children().any(|x| x.is_element()) {
            return Err("invalid permission count or nested recommendation".into());
        }
        let (key, enabled) = match decision {
            "allow" => (key, true),
            "deny" => (key, false),
            "hidden" => (hidden_key(&key).ok_or("only abi and permission.report support explicit hiding")?.into(), true),
            _ => return Err("permission must be allow or deny; abi and permission.report also support hidden".into()),
        };
        if grants.insert(key, enabled).is_some() {
            return Err("duplicate interface".into());
        }
    }
    reviewed_grants(&grants)?;
    Ok(grants)
}

#[cfg(test)]
mod scenario_communication_tests {
    use super::*;
    #[test]
    fn communication_recommendations_are_feature_scoped_and_explicit() {
        let xml = r#"<recommendations><communication-resource type="topic" alias="ready-ack" operation="topic.publish" access="allow"/><communication-resource type="topic" alias="ready-ack" operation="topic.open" access="deny"/></recommendations>"#;
        assert!(Permission::from_key("scene/topic/ready-ack/ready-ack/native-communication/topic.publish").is_none());
        #[cfg(feature = "scenario-isolated")]
        {
            let rights = recommendations(xml).unwrap();
            assert!(validate_communication_scope(&rights, true).is_ok());
            assert!(validate_communication_scope(&rights, false).is_err());
            assert_eq!(rights.get("communication/topic/ready-ack/topic.publish"), Some(&true));
            assert_eq!(rights.get("communication/topic/ready-ack/topic.open"), Some(&false));
            let grants = reviewed_grants(&rights).unwrap();
            assert_eq!(grants["ready-ack"].binding, "native-communication");
            assert_eq!(grants["ready-ack"].operations, ["topic.publish"]);
            assert!(recommendations(&xml.replace("topic.publish", "driver.submit")).is_err());
            assert!(known_interface("communication.profile.describe"));
        }
        #[cfg(not(feature = "scenario-isolated"))]
        {
            assert!(recommendations(xml).is_err());
            assert!(!known_interface("communication.profile.describe"));
        }
    }
}
/// Resolve each component relative to a pinned directory descriptor. Symlinks
/// never acquire access outside the submitted bundle, even during replacement.
pub fn local_file(root: &File, relative: &Path) -> Result<File> {
    let mut directory = root.try_clone().map_err(|e| e.to_string())?;
    let mut parts = relative.components().peekable();
    while let Some(component) = parts.next() {
        let Component::Normal(part) = component else {
            return Err("invalid bundle path".into());
        };
        let last = parts.peek().is_none();
        let next = pin_path_at(Some(&directory), Path::new(part), !last)?;
        if last {
            return reopen_regular(next, u64::MAX);
        }
        directory = next;
    }
    Err("empty bundle path".into())
}

pub fn sha256(input: File) -> Result<String> {
    crate::fast_sha256::sha256_file_fd(&input, None).map(|x| x.0)
}
