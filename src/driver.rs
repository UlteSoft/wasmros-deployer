//! Native read-only provider launch with a dedicated filesystem and bootstrap.
use crate::attachment::{self, Binding, Credentials, Endpoint, Limits, Peer};
use crate::manifest::{DriverArtifact, Result};
use crate::supervisor::{retained, spawn_pinned};
use crate::verification::{self, NativeAdmission};
use std::ffi::CString;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::os::unix::fs::MetadataExt;
use std::os::unix::{ffi::OsStrExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
#[cfg(feature = "scenario-isolated")]
use std::time::Duration;

pub struct Launch {
    pub artifact: DriverArtifact,
    pub admission: NativeAdmission,
    sandbox: PathBuf,
    aimdk_peer_dir: Option<File>,
}
impl Launch {
    pub fn new(artifact: DriverArtifact, admission: NativeAdmission, root: &Path, bundle: &Path) -> Result<Self> {
        let attachment = artifact.attachment.as_ref().ok_or("run needs an explicit driver attachment")?;
        if attachment.shared() && admission.verdict() != crate::verdict::Signature::Verified {
            return Err("shared read-only drivers require a verified signature".into());
        }
        let root = verification::protected(root, bundle, true)?;
        if root == Path::new("/") || bundle.starts_with(&root) {
            return Err("driver sandbox root must be independent of the submitted bundle".into());
        }
        let sandbox = verification::protected(&root.join(&attachment.sandbox), bundle, true)?;
        crate::workload_fs::immutable_tree(&sandbox, 16384)?;
        let proc = verification::protected(&sandbox.join("proc"), bundle, true)?;
        if fs::read_dir(proc).map_err(|e| e.to_string())?.next().is_some() {
            return Err("driver sandbox needs an empty proc mountpoint".into());
        }
        let aimdk_peer_dir=if attachment.aimdk_peer_uid.is_some() {
            let directory=verification::protected(&root.join(if let Some(p)=attachment.aimdk.and_then(|r|r.extra_platform()) {p.peer_dir} else if attachment.aimdk.is_some_and(|r|r.is_kuka()) {"kuka-peers"} else if attachment.aimdk.is_some_and(|r|r.is_kinova()) {"kinova-peers"} else if attachment.aimdk.is_some_and(|r|r.is_hello_robot()) {"hello-robot-peers"} else if attachment.aimdk.is_some_and(|r|r.is_franka()) {"franka-peers"} else if attachment.aimdk.is_some_and(|r|r.is_fourier()) {"fourier-peers"} else if attachment.aimdk.is_some_and(|r|r.is_flexiv()) {"flexiv-peers"} else if attachment.aimdk.is_some_and(|r|r.is_fanuc()) {"fanuc-peers"} else if attachment.aimdk.is_some_and(|r|r.is_elephant()) {"elephant-peers"} else if attachment.aimdk.is_some_and(|r|r.is_doosan()) {"doosan-peers"} else if attachment.aimdk.is_some_and(|r|r.is_dobot()) {"dobot-peers"} else if attachment.aimdk.is_some_and(|r|r.is_deep_robotics()) {"deep-robotics-peers"} else if attachment.aimdk.is_some_and(|r|r.is_clearpath()) {"clearpath-peers"} else if attachment.aimdk.is_some_and(|r|r.is_boston_dynamics()) {"boston-dynamics-peers"} else if attachment.aimdk.is_some_and(|r|r.is_booster()) {"booster-peers"} else if attachment.aimdk.is_some_and(|r|r.is_agilex()) {"agilex-peers"} else {"aimdk-peers"}),bundle,true)?;
            Some(File::open(directory).map_err(|e|e.to_string())?)
        } else {None};
        Ok(Self { artifact, admission, sandbox, aimdk_peer_dir })
    }
}

/// A one-use bootstrap, retained only in the trusted supervisor.
pub(crate) struct Bootstrap {
    provider: Arc<Peer>,
    server: Endpoint,
    client: Endpoint,
    courier: File,
    binding: Binding,
    limits: Limits,
}

pub const IMPORTS: [&str; 4] = [
    "driver.connect", "driver.submit", "driver.result", "driver.disconnect",
];

fn hex(value: &[u8]) -> String {
    value.iter().map(|n| format!("{n:02x}")).collect()
}
impl Bootstrap {
    // Each client gets its own socket pair, keys, session and VM binding.
    // Only the supervisor retains this sequential bootstrap courier. No VM
    // can see another client's channel or bootstrap descriptors.
    pub(crate) fn additional_reader(&self) -> Result<Self> {
        let [client, server] = attachment::endpoints()?;
        let binding = Binding::fresh(self.binding.deployment, attachment::identifier()?,
            attachment::identifier()?, self.binding.provider, self.binding.contract)?;
        Ok(Self {
            provider: Arc::clone(&self.provider), client, server, binding, limits: self.limits,
            courier: self.courier.try_clone().map_err(|e| e.to_string())?,
        })
    }

    #[cfg(feature = "scenario-isolated")]
    pub(crate) fn session(&self) -> [u8; 16] { self.binding.session }

    pub(crate) fn vm_arguments(&self, launch: &Launch, vm: &str) -> (Vec<String>, [i32; 3]) {
        let config = launch.artifact.attachment.as_ref().unwrap();
        let alias = config.alias.as_str();
        let peer = self.provider.credentials();
        let inherited = [
            self.client.channel().as_raw_fd(),
            self.client.identity().as_raw_fd(),
            self.provider.clock().as_raw_fd(),
        ];
        let mut args = [
            "--ros-scene-driver-channel", vm, alias, vm,
        ].into_iter().map(str::to_owned).collect::<Vec<_>>();
        args.extend([
            inherited[0].to_string(), peer.pid.to_string(), peer.uid.to_string(), peer.gid.to_string(),
            hex(&self.binding.deployment), hex(&self.binding.vm), hex(&self.binding.scope),
            hex(&self.binding.provider), hex(&self.binding.session), hex(&self.binding.contract),
            self.limits.request_bytes.to_string(), self.limits.response_bytes.to_string(),
            self.limits.request_ns.to_string(), self.limits.session_until_ns.to_string(),
            inherited[1].to_string(), inherited[2].to_string(),
        ]);
        args.extend(["--ros-scene-driver-schema", vm, alias, config.operation(), "64", "64", "8"]
            .into_iter().map(str::to_owned));
        (args, inherited)
    }

    pub(crate) fn deliver(self, child: &Child, identity: (u32, u32), confirmed: bool) -> Result<()> {
        let vm = Peer::pin(Credentials { pid: child.id(), uid: identity.0, gid: identity.1 })?;
        let record = self.server.bootstrap(self.binding, self.limits, &self.provider, &vm)?;
        #[cfg(feature = "scenario-isolated")]
        if confirmed {
            return attachment::deliver_confirmed(&self.courier, self.server, record, &self.provider, &vm, Duration::from_secs(2));
        }
        #[cfg(not(feature = "scenario-isolated"))]
        if confirmed { return Err("confirmed simulation bootstrap is unavailable".into()); }
        attachment::deliver_until(&self.courier, self.server, record, &self.provider, &vm,
                                  None, crate::supervisor::stopping)
    }
}

pub(crate) fn start(launch: &Launch, enrollment: File, observation: Option<std::io::PipeWriter>) -> Result<((Child, File), Bootstrap)> {
    let config = launch.artifact.attachment.as_ref().ok_or("missing driver attachment")?;
    let [courier, delivery] = attachment::carrier()?;
    let [client, server] = attachment::endpoints()?;
    let binding = Binding::fresh(
        attachment::identifier()?, attachment::identifier()?, attachment::identifier()?,
        attachment::identifier()?, config.socket_contract,
    )?;
    let limits = Limits {
        request_bytes: config.request_bytes.into(), response_bytes: config.response_bytes.into(), request_ns: config.request_ns(),
        session_until_ns: attachment::NO_DEADLINE_NS,
    };
    let enrollment = retained(enrollment)?;
    let delivery = retained(delivery)?;
    let fd = delivery.as_raw_fd();
    let image = launch.admission.image.0.as_raw_fd();
    let identity = config.identity;
    let parent = unsafe { libc::getpid() };
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let sandbox = CString::new(launch.sandbox.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let proc_target = CString::new(launch.sandbox.join("proc").as_os_str().as_bytes())
        .map_err(|e| e.to_string())?;
    let mut arguments = vec![launch.artifact.id.clone(), fd.to_string(), parent.to_string(),
                uid.to_string(), gid.to_string(), config.aimdk.map_or("read-only",|r|r.key).into()];
    let mut robot_peer=None;
    if config.shared() {
        // The read-only provider receives one validated bootstrap per client.
        arguments.push(config.clients().count().to_string());
    }
    if let (Some(directory),Some(uid))=(&launch.aimdk_peer_dir,config.aimdk_peer_uid) {
        // Operator-owned directory and digest-only leaf. The sandbox receives one
        // connected descriptor. Its socket/connect/bind filters remain in force.
        let path=format!("/proc/self/fd/{}/{}",directory.as_raw_fd(),hex(&config.socket_contract));
        let stream=UnixStream::connect(path).map_err(|e|format!("platform peer: {e}"))?;
        let mut ucred=libc::ucred {pid:0,uid:0,gid:0};
        let mut size=std::mem::size_of_val(&ucred) as libc::socklen_t;
        let ok=unsafe { libc::getsockopt(stream.as_raw_fd(),libc::SOL_SOCKET,libc::SO_PEERCRED,
                                      (&mut ucred as *mut libc::ucred).cast(),&mut size)==0 };
        if !ok || size as usize!=std::mem::size_of_val(&ucred) || ucred.uid!=uid || ucred.pid<=0 {
            return Err("unapproved platform peer credentials".into());
        }
        let ns=|pid:&str|fs::metadata(format!("/proc/{pid}/ns/time")).map(|m|(m.dev(),m.ino())).map_err(|e|e.to_string());
        if ns("self")?!=ns(&ucred.pid.to_string())? { return Err("platform peer clock namespace differs".into()); }
        let descriptor=retained(File::from(OwnedFd::from(stream)))?;
        arguments.push(config.aimdk_frame_bytes.to_string());
        arguments.push(descriptor.as_raw_fd().to_string());
        robot_peer=Some(descriptor);
    } else if config.aimdk_frame_bytes!=0 {arguments.push(config.aimdk_frame_bytes.to_string());}
    if let Some(writer) = &observation {
        if robot_peer.is_none() || writer.as_raw_fd()<3 {
            return Err("observation receipt requires an isolated site descriptor".into());
        }
        arguments.push(writer.as_raw_fd().to_string());
    }
    let args = arguments
        .into_iter().map(CString::new).collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    let mut command = Command::new("/");
    command.env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            let fail = std::io::Error::last_os_error;
            if libc::write(enrollment.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1 {
                return Err(fail());
            }
            // The nonrecursive private bind excludes submounts of the curated root.
            if libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS |
                libc::CLONE_NEWCGROUP | libc::CLONE_NEWNS) != 0
                || libc::mount(std::ptr::null(), c"/".as_ptr(), std::ptr::null(),
                               libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) != 0
                || libc::mount(sandbox.as_ptr(), sandbox.as_ptr(), std::ptr::null(),
                               libc::MS_BIND, std::ptr::null()) != 0
                || libc::mount(std::ptr::null(), sandbox.as_ptr(), std::ptr::null(),
                               libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY |
                               libc::MS_NOSUID | libc::MS_NODEV, std::ptr::null()) != 0
                // Preserve PID credentials for IPC with the VM. Only the
                // dedicated UID's process entries are visible in this procfs.
                || libc::mount(c"proc".as_ptr(), proc_target.as_ptr(), c"proc".as_ptr(),
                               libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                               c"hidepid=2,subset=pid".as_ptr().cast()) != 0
                || libc::chroot(sandbox.as_ptr()) != 0
                || libc::chdir(c"/".as_ptr()) != 0
            {
                return Err(fail());
            }
            crate::supervisor::finish_child(identity, parent, crate::containment::Role::NativeDriver)?;
            if libc::fcntl(fd, libc::F_SETFD, 0) != 0 {
                return Err(fail());
            }
            if robot_peer.as_ref().is_some_and(|p|libc::fcntl(p.as_raw_fd(),libc::F_SETFD,0)!=0){return Err(fail());}
            if observation.as_ref().is_some_and(|p|libc::fcntl(p.as_raw_fd(),libc::F_SETFD,0)!=0){return Err(fail());}
            let mut argv=[std::ptr::null();10];
            for (slot,arg) in argv.iter_mut().zip(&args){*slot=arg.as_ptr();}
            let envp = [std::ptr::null::<libc::c_char>()];
            libc::syscall(libc::SYS_execveat, image, c"".as_ptr(), argv.as_ptr(),
                          envp.as_ptr(), libc::AT_EMPTY_PATH);
            Err(fail())
        });
    }
    // Verification runs after preparing resources and before starting any provider code.
    launch.admission.reverify().map_err(|error| format!("driver {:?} launch verification refused before exec: {error}", launch.artifact.id))?;
    if crate::supervisor::stopping() {
        return Err("operator stop cancelled driver launch".into());
    }
    let (mut child, pidfd) = spawn_pinned(command, "native driver")?;
    let provider = match Peer::pin(Credentials { pid: child.id(), uid: identity.0, gid: identity.1 }) {
        Ok(peer) => peer,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }
    };
    Ok(((child, pidfd), Bootstrap { provider: Arc::new(provider), server, client, courier, binding, limits }))
}
