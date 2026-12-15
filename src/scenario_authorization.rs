//! One-use authorization from the manager of the isolated simulation guest.
//! Compiled only into the separately provisioned simulation deployer.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::{Duration, Instant};
use wros_deployer::{manifest::Result, verification};

const KEY: &str = "/opt/wasmros/trust/scenario-authority.pub";
const PORT: &str = "org.wasmros.deployer-auth.1";
const DOMAIN: &str = "wros.scenario-deployer-permit.v1";

fn hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn uuid(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') ||
        b.iter().enumerate().any(|(i, &c)| ![8, 13, 18, 23].contains(&i) && !(c.is_ascii_digit() || (b'a'..=b'f').contains(&c))) { return false; }
    value == "00000000-0000-0000-0000-000000000000" || value == "ffffffff-ffff-ffff-ffff-ffffffffffff" ||
        (b'1'..=b'8').contains(&b[14]) && b"89ab".contains(&b[19])
}
fn nonce() -> Result<String> {
    let mut b = [0u8; 16];
    File::open("/dev/urandom").and_then(|mut file| file.read_exact(&mut b)).map_err(|_| "simulation challenge unavailable")?;
    b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
    Ok(format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15]))
}

pub struct Scope {
    fd: i32, witness: i32, run: String, attempt: String, generation: u64, job: String, plan: String, closure: String,
    rig: Option<Rig>,
}
struct Rig { path: String, case_id: String, image: String, production_permissions: String, candidate: String, dds: bool }
struct RigFacts { rig: String, case_id: String, image: String, production_permissions: String,
    effective_policy: String, modules: String, drivers: String, candidate: String, dds_environment: String,
    sros_template: Option<String>, communication_grants: Option<String> }

/// The preview and one-use execution authorization accept the same official
/// case and DDS combinations. An omitted DDS option is explicitly disabled.
pub fn validate_rig_profile(case_id: &str, dds: bool) -> Result<()> {
    if !matches!(case_id, "deployment" | "permission-denial" | "shared-driver-conflict" |
        "wasm-crash-isolation" | "deployment-recovery" | "message-surge" | "navigation-operation" | "alternate-driver" | "offline") ||
        (!dds && matches!(case_id, "permission-denial" | "message-surge" | "navigation-operation")) ||
        (dds && !matches!(case_id, "deployment" | "permission-denial" | "message-surge" | "navigation-operation")) {
        return Err("invalid simulation rig scope".into());
    }
    Ok(())
}
impl Scope {
    /// Mark the inherited port close-on-exec before any verifier or runtime probe starts.
    pub fn new(values: &BTreeMap<String, String>) -> Result<Self> {
        let get = |key: &str| values.get(key).ok_or_else(|| format!("missing {key}"));
        let fd: i32 = get("--scenario-permit-fd")?.parse().map_err(|_| "invalid simulation channel")?;
        if fd < 3 || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 { return Err("invalid simulation channel".into()); }
        let witness: i32 = get("--scenario-witness-fd")?.parse().map_err(|_| "invalid simulation witness")?;
        if witness < 3 || witness == fd || !private_witness(witness) || unsafe { libc::fcntl(witness, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err("simulation witness must be a private writable pipe or local stream".into());
        }
        let run = get("--scenario-run-id")?.to_ascii_lowercase();
        let attempt = get("--scenario-attempt-id")?.to_ascii_lowercase();
        let raw_generation = get("--scenario-generation")?;
        let generation: u64 = raw_generation.parse().map_err(|_| "invalid simulation generation")?;
        let job = get("--scenario-job-sha256")?.clone();
        let plan = get("--scenario-plan-sha256")?.clone();
        let closure = get("--scenario-closure-sha256")?.clone();
        if !uuid(&run) || !uuid(&attempt) || generation == 0 || generation > 9_007_199_254_740_991 ||
            generation.to_string() != *raw_generation || [&job, &plan, &closure].iter().any(|v| !hex(v, 64)) {
            return Err("invalid simulation task scope".into());
        }
        let rig = if values.contains_key("--scenario-rig") {
            let path = get("--scenario-rig")?.clone(); let case_id = get("--scenario-case")?.clone();
            let image = get("--scenario-image-sha256")?.clone();
            let production_permissions = get("--scenario-production-permissions-sha256")?.clone();
            let candidate = get("--scenario-candidate-sha256")?.clone();
            let dds = match values.get("--scenario-dds").map(String::as_str) { None | Some("false") => false, Some("true") => true, _ => return Err("invalid simulation DDS option".into()) };
            if !Path::new(&path).is_absolute() || !hex(&image, 64) || !hex(&production_permissions, 64) || !hex(&candidate, 64) {
                return Err("invalid simulation rig scope".into());
            }
            validate_rig_profile(&case_id, dds)?;
            Some(Rig { path, case_id, image, production_permissions, candidate, dds })
        } else {
            if values.keys().any(|key| matches!(key.as_str(), "--scenario-case" | "--scenario-image-sha256" | "--scenario-production-permissions-sha256" | "--scenario-candidate-sha256" | "--scenario-dds")) {
                return Err("partial simulation rig scope".into());
            }
            None
        };
        Ok(Self { fd, witness, run, attempt, generation, job, plan, closure, rig })
    }
    fn body(&self, schema: &str, challenge: &str, deployment: &str, binding: &str, module: &str, key: &str, rig: Option<&RigFacts>) -> String {
        if let Some(rig) = rig {
            let template = rig.sros_template.as_ref().map(|sha| format!(",\"srosTemplateSha256\":\"{sha}\"")).unwrap_or_default();
            let grants = rig.communication_grants.as_ref().map(|sha| format!(",\"communicationGrantsSha256\":\"{sha}\"")).unwrap_or_default();
            return format!("{{\"attemptId\":\"{}\",\"candidateSha256\":\"{}\",\"caseId\":\"{}\",\"challenge\":\"{}\",\"closureSha256\":\"{}\"{},\"ddsEnvironmentSha256\":\"{}\",\"deploymentSha256\":\"{}\",\"deviceDomain\":\"isolated-simulation\",\"driverFactsSha256\":\"{}\",\"effectivePolicySha256\":\"{}\",\"guestImageSha256\":\"{}\",\"issuerKeyId\":\"{}\",\"jobSha256\":\"{}\",\"leaseGeneration\":{},\"moduleFactsSha256\":\"{}\",\"moduleSha256\":\"{}\",\"planSha256\":\"{}\",\"productionPermissionsSha256\":\"{}\",\"profile\":\"official-rig\",\"reviewBindingSha256\":\"{}\",\"rigSha256\":\"{}\",\"runId\":\"{}\",\"schema\":\"{}\"{}}}",
                self.attempt, rig.candidate, rig.case_id, challenge, self.closure, grants, rig.dds_environment, deployment, rig.drivers, rig.effective_policy, rig.image, key,
                self.job, self.generation, rig.modules, module, self.plan, rig.production_permissions, binding, rig.rig, self.run, schema, template);
        }
        format!("{{\"attemptId\":\"{}\",\"challenge\":\"{}\",\"closureSha256\":\"{}\",\"deploymentSha256\":\"{}\",\"deviceDomain\":\"isolated-simulation\",\"issuerKeyId\":\"{}\",\"jobSha256\":\"{}\",\"leaseGeneration\":{},\"moduleSha256\":\"{}\",\"planSha256\":\"{}\",\"reviewBindingSha256\":\"{}\",\"runId\":\"{}\",\"schema\":\"{}\"}}",
            self.attempt, challenge, self.closure, deployment, key, self.job, self.generation, module, self.plan, binding, self.run, schema)
    }
    /// The private port is consumed and closed before any workload can be launched.
    pub fn authorize(self, bundle: &Path, deployment: &str, binding: &str, launch: &wros_deployer::supervisor::Launch,
        effective_policy: &str, rights: &BTreeMap<String, bool>) -> Result<Completion> {
        let module = wros_deployer::receipt::hash_frozen(&launch.module.0)?;
        if [deployment, binding, &module].iter().any(|value| !hex(value, 64)) { return Err("invalid simulation deployment binding".into()); }
        let dds = if let Some(rig) = self.rig.as_ref().filter(|rig| rig.dds) {
            let (uid, gid) = launch.process.identity.ok_or("simulation DDS identity missing")?;
            if uid == 10009 || gid == 10009 { return Err("simulation DDS worker identity must be separate from the application".into()); }
            Some(wros_deployer::simulation_dds::Dds::authorize(wros_deployer::simulation_dds::Context { run: self.run.clone(),
                attempt: self.attempt.clone(), generation: self.generation, job: self.job.clone(), candidate: rig.candidate.clone() }, 10009, bundle)?)
        } else { None };
        if self.rig.as_ref().is_some_and(|rig| rig.case_id == "deployment" && !rig.dds) {
            require_non_ros(launch, rights)?;
        }
        let template = self.rig.as_ref().filter(|rig| rig.dds).map(|rig| official_template(&rig.case_id, bundle)).transpose()?;
        let sros_template = template.as_ref().map(|template| template.sha.clone());
        let communication_grants = self.rig.as_ref().filter(|rig| rig.dds).map(|rig| {
            validate_communication(&rig.case_id, rights)?;
            communication_grants_sha256(rights)
        }).transpose()?;
        let facts = if let Some(rig) = &self.rig {
            let (modules, drivers) = rig_facts(launch)?;
            if !hex(effective_policy, 64) { return Err("invalid simulation effective policy".into()); }
            Some(RigFacts { rig: rig_digest(Path::new(&rig.path), bundle)?, case_id: rig.case_id.clone(), image: rig.image.clone(),
                production_permissions: rig.production_permissions.clone(), effective_policy: effective_policy.into(), modules, drivers,
                candidate: rig.candidate.clone(), dds_environment: dds.as_ref().map(|value| value.evidence.environment_sha256.clone())
                    .unwrap_or_else(|| format!("{:x}", Sha256::digest(b"{\"enabled\":false}"))), sros_template: sros_template.clone(), communication_grants })
        } else { None };
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let flags = unsafe { libc::fcntl(self.fd, libc::F_GETFL) };
        if flags < 0 || flags & libc::O_ACCMODE != libc::O_RDWR || unsafe { libc::fstat(self.fd, &mut stat) } != 0 || stat.st_mode & libc::S_IFMT != libc::S_IFCHR {
            return Err("simulation authorization requires the dedicated virtio character port".into());
        }
        let path = format!("/sys/dev/char/{}:{}/name", libc::major(stat.st_rdev), libc::minor(stat.st_rdev));
        if fs::read_to_string(path).map_err(|_| "simulation virtio identity unavailable")?.trim_end() != PORT {
            return Err("wrong simulation authorization port".into());
        }
        let key_path = verification::protected(Path::new(KEY), bundle, false)?;
        let key_bytes = fs::read(key_path).map_err(|_| "simulation authority unavailable")?;
        let key_raw: [u8; 32] = key_bytes.as_slice().try_into().map_err(|_| "invalid simulation authority key")?;
        let key = VerifyingKey::from_bytes(&key_raw).map_err(|_| "invalid simulation authority key")?;
        let key_id = format!("{:x}", Sha256::digest(&key_raw));
        let challenge = nonce()?;
        let request = self.body("wros.scenario-deployer-challenge.v1", &challenge, deployment, binding, &module, &key_id, facts.as_ref()) + "\n";
        let permit = self.body(DOMAIN, &challenge, deployment, binding, &module, &key_id, facts.as_ref());
        let mut channel = unsafe { File::from_raw_fd(self.fd) };
        if unsafe { libc::fcntl(channel.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 { return Err("cannot protect simulation channel".into()); }
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut sent = 0;
        while sent < request.len() {
            wait(channel.as_raw_fd(), libc::POLLOUT, deadline)?;
            match channel.write(&request.as_bytes()[sent..]) {
                Ok(0) => return Err("simulation authorization channel closed".into()),
                Ok(n) => sent += n,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {},
                Err(_) => return Err("simulation challenge delivery failed".into()),
            }
        }
        let mut received = Vec::new();
        loop {
            wait(channel.as_raw_fd(), libc::POLLIN, deadline)?;
            let mut buffer = [0u8; 1024];
            match channel.read(&mut buffer) {
                Ok(0) => return Err("simulation authorization channel closed".into()),
                Ok(n) => { received.extend_from_slice(&buffer[..n]); if received.len() > 4096 { return Err("simulation permit exceeds limit".into()); }
                    if received.contains(&b'\n') { break; } },
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {},
                Err(_) => return Err("simulation permit delivery failed".into()),
            }
        }
        drop(channel);
        verify_permit(&key, &permit, &received)?;
        let witness = unsafe { File::from_raw_fd(self.witness) };
        Ok(Completion { scope: self, deployment: deployment.into(), binding: binding.into(), module, rig_sha: facts.map(|fact| fact.rig), sros_template,
            template_image: template.map(|template| template.image), witness, started: None, drivers: Default::default(), running: false, crashed: false, cgroup_events: None, dds, dds_active: None, dds_ended: false })
    }
}

// These exact canonical digests are generated from the shared official
// scenarioSrosTemplateCanonical contract. Manager approval independently
// checks the same digest against the selected case and image.
fn official_template_digest(case_id: &str) -> Result<&'static str> {
    match case_id {
        "deployment" => Ok("f05d14f6c2aecb058739cba7cd6cd82b012c7838596bb17e4564798d4f1e4282"),
        "message-surge" => Ok("2b0e4e2c1016a7bf844841d0a85fcb6ca595693ed946ecc10816f3f448cacdae"),
        "navigation-operation" => Ok("1e819ce79b26039dde9a307a91b0f15afeaaf22c22e63e85aa418925c07efc55"),
        "permission-denial" => Ok("f265b4a35646dc02c029c4e21980823a67d9017930b4b616f17af77783c4deb0"),
        _ => Err("no official SROS template for this scenario".into()),
    }
}
struct Template { sha: String, image: verification::FrozenFile }
fn official_template(case_id: &str, bundle: &Path) -> Result<Template> {
    let expected = official_template_digest(case_id)?;
    let path = std::path::PathBuf::from(format!("/opt/wasmros/trust/sros/{case_id}.json"));
    let path = verification::protected(&path, bundle, false)?;
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path).map_err(|_| "official SROS template unavailable")?;
    let info = file.metadata().map_err(|_| "official SROS template unavailable")?;
    if !info.is_file() || info.uid() != 0 || info.nlink() != 1 || info.mode() & 0o022 != 0 || info.len() == 0 || info.len() > 65_536 {
        return Err("invalid official SROS template".into());
    }
    let image = verification::FrozenFile::copy(file, 65_536, Some(expected)).map_err(|_| "official SROS template differs from approved scenario")?;
    let image = verification::FrozenFile(wros_deployer::supervisor::retained(image.0)?);
    Ok(Template { sha: expected.into(), image })
}
pub fn template_digest(case_id: &str, bundle: &Path) -> Result<String> { Ok(official_template(case_id, bundle)?.sha) }
pub fn rig_digest(path: &Path, bundle: &Path) -> Result<String> {
    let path = verification::protected(path, bundle, false)?;
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path).map_err(|_| "simulation rig unavailable")?;
    let info = file.metadata().map_err(|_| "simulation rig unavailable")?;
    if !info.is_file() || info.uid() != 0 || info.nlink() != 1 || info.mode() & 0o022 != 0 || info.len() == 0 || info.len() > 1024 * 1024 {
        return Err("invalid simulation rig".into());
    }
    let mut bytes = Vec::new(); file.take(1024 * 1024 + 1).read_to_end(&mut bytes).map_err(|_| "simulation rig unavailable")?;
    if bytes.len() > 1024 * 1024 { return Err("invalid simulation rig size".into()); }
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}
/// Match reviewed resource decisions to this case's one official template.
/// A template provides no operation on its own: only explicit allow decisions
/// become native-communication grants in the reviewed VM plan.
pub fn validate_communication(case_id: &str, rights: &BTreeMap<String, bool>) -> Result<()> {
    use wros_deployer::manifest::Permission;
    let topic = |alias: &str| -> Option<&str> {
        match (case_id, alias) {
            ("deployment", "ready-challenge") | ("message-surge", "burst-in") |
            ("navigation-operation", "goal" | "position") | ("permission-denial", "control") => Some("subscription"),
            ("deployment", "ready-ack") | ("message-surge", "burst-ack") | ("navigation-operation", "velocity") => Some("publisher"),
            ("permission-denial", "forbidden-challenge") => Some("describe-only"),
            _ => None,
        }
    };
    for (key, &allow) in rights {
        let Some(Permission::Communication { kind, alias, operation }) = Permission::from_key(key) else { continue };
        let profile = match kind {
            "context" => alias == "sros-context",
            "node" => alias == "sros-node",
            "type" => match case_id {
                "deployment" | "message-surge" => alias == "sros-type-uint64",
                "navigation-operation" => matches!(alias, "sros-type-point" | "sros-type-twist"),
                "permission-denial" => alias == "sros-type-string",
                _ => false,
            },
            "topic" => topic(alias).is_some(),
            _ => false,
        };
        let complete = matches!(operation, "communication.open.take" | "communication.open.cancel" |
            "request.describe" | "request.release" | "resource.close");
        let description = operation == "communication.profile.describe";
        let action = match kind {
            "context" => description || matches!(operation, "context.open" | "resource.close"),
            "node" => description || operation == "node.open" || complete,
            "type" => description || operation == "type.describe",
            "topic" => match topic(alias) {
                Some("describe-only") => description,
                Some("publisher") => description || complete || matches!(operation, "topic.open" | "topic.publish"),
                Some("subscription") => description || complete || matches!(operation, "topic.open" | "topic.reserve" | "topic.acknowledge" | "topic.release"),
                _ => false,
            },
            _ => false,
        };
        if !profile || allow && !action { return Err("reviewed communication permission differs from the official scenario template".into()); }
    }
    Ok(())
}
pub fn communication_grants_sha256(rights: &BTreeMap<String, bool>) -> Result<String> {
    use wros_deployer::manifest::Permission;
    let mut grants = Vec::new();
    for (key, &enabled) in rights {
        if let Some(Permission::Communication { kind, alias, operation }) = Permission::from_key(key) {
            if enabled { grants.push((kind, alias, operation)); }
        }
    }
    grants.sort_unstable();
    let document = format!("[{}]", grants.iter().map(|(kind, alias, op)|
        format!("{{\"alias\":\"{alias}\",\"operation\":\"{op}\",\"type\":\"{kind}\"}}"))
        .collect::<Vec<_>>().join(","));
    Ok(format!("{:x}", Sha256::digest(document.as_bytes())))
}
pub fn require_non_ros(launch: &wros_deployer::supervisor::Launch, rights: &BTreeMap<String, bool>) -> Result<()> {
    use wros_deployer::{guest_imports::{self, ImportAssessment}, manifest::Permission};
    if !launch.drivers.is_empty() || rights.keys().any(|key| !matches!(Permission::from_key(key),
        Some(Permission::HideAbi | Permission::HideSelfReport | Permission::ClockInterface(_) | Permission::ClockGrant(_)))) {
        return Err("DDS-disabled deployment contains nonlocal effective permissions or a driver".into());
    }
    let library_names: std::collections::BTreeSet<_> = launch.process.libraries.ordered.iter().map(|item| item.namespace.as_str()).collect();
    let safe_wasi = ["args_get", "args_sizes_get", "environ_get", "environ_sizes_get", "clock_res_get", "clock_time_get",
        "fd_advise", "fd_allocate", "fd_close", "fd_datasync", "fd_fdstat_get", "fd_fdstat_set_flags", "fd_fdstat_set_rights",
        "fd_filestat_get", "fd_filestat_set_size", "fd_filestat_set_times", "fd_pread", "fd_prestat_get", "fd_prestat_dir_name",
        "fd_pwrite", "fd_read", "fd_readdir", "fd_renumber", "fd_seek", "fd_sync", "fd_tell", "fd_write",
        "path_create_directory", "path_filestat_get", "path_filestat_set_times", "path_link", "path_open", "path_readlink",
        "path_remove_directory", "path_rename", "path_symlink", "path_unlink_file", "poll_oneoff", "proc_exit", "proc_raise", "sched_yield", "random_get"];
    for image in std::iter::once(&launch.module).chain(launch.libraries.iter()) {
        let ImportAssessment::Complete { imports } = guest_imports::inspect(&image.0)? else {
            return Err("DDS-disabled deployment has incomplete module imports".into());
        };
        if imports.iter().any(|(namespace, field)| {
            if namespace == "wasi_snapshot_preview1" || namespace == "wasi_unstable" { !safe_wasi.contains(&field.as_str()) }
            else { !library_names.contains(namespace.as_str()) }
        }) { return Err("DDS-disabled deployment imports a ROS or unknown host interface".into()); }
    }
    Ok(())
}
fn identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && value.as_bytes()[0].is_ascii_alphanumeric() &&
        value.bytes().all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}
pub fn rig_facts(launch: &wros_deployer::supervisor::Launch) -> Result<(String, String)> {
    let main = launch.process.module_id.as_deref().ok_or("simulation main module identity missing")?;
    if !identifier(main) || launch.libraries.len() != launch.process.libraries.ordered.len() || launch.libraries.len() > 7 {
        return Err("invalid simulation module facts".into());
    }
    let mut modules = vec![format!("{{\"moduleId\":\"{}\",\"role\":\"main\",\"sha256\":\"{}\"}}", main,
        wros_deployer::receipt::hash_frozen(&launch.module.0)?)];
    for (library, image) in launch.process.libraries.ordered.iter().zip(&launch.libraries) {
        if !identifier(&library.module_id) { return Err("invalid simulation library identity".into()); }
        modules.push(format!("{{\"moduleId\":\"{}\",\"role\":\"library\",\"sha256\":\"{}\"}}", library.module_id,
            wros_deployer::receipt::hash_frozen(&image.0)?));
    }
    let mut drivers = Vec::new();
    for driver in &launch.drivers {
        let artifact = &driver.artifact;
        if driver.admission.verdict() != wros_deployer::verdict::Signature::Verified ||
            !identifier(&artifact.id) || !identifier(&artifact.vendor_version) || !hex(&artifact.digest, 64) ||
            !matches!(artifact.hardware_id.as_str(), "virtio-blk" | "virtio-serial" | "virtio-gpu") {
            return Err("simulation driver is outside the virtual-device profile".into());
        }
        // NativeAdmission has already verified and retained the exact declared image.
        drivers.push(format!("{{\"hardwareId\":\"{}\",\"id\":\"{}\",\"sha256\":\"{}\",\"version\":\"{}\"}}",
            artifact.hardware_id, artifact.id, artifact.digest, artifact.vendor_version));
    }
    let modules = format!("[{}]", modules.join(",")); let drivers = format!("[{}]", drivers.join(","));
    Ok((format!("{:x}", Sha256::digest(modules.as_bytes())), format!("{:x}", Sha256::digest(drivers.as_bytes()))))
}
fn verify_permit(key: &VerifyingKey, permit: &str, received: &[u8]) -> Result<()> {
    let response = std::str::from_utf8(received).map_err(|_| "invalid simulation permit")?;
    let (prefix, suffix) = if let Some((before, after)) = permit.split_once(",\"srosTemplateSha256\":") {
        (format!("{before},\"signature\":\""), format!("\",\"srosTemplateSha256\":{after}\n"))
    } else { (format!("{},\"signature\":\"", &permit[..permit.len()-1]), "\"}\n".to_string()) };
    let signature = response.strip_prefix(&prefix).and_then(|v| v.strip_suffix(&suffix)).ok_or("simulation permit scope differs")?;
    if !hex(signature, 128) { return Err("invalid simulation permit signature".into()); }
    let signature: Vec<u8> = (0..128).step_by(2).map(|i| u8::from_str_radix(&signature[i..i+2], 16).unwrap()).collect();
    let signature = Signature::from_slice(&signature).map_err(|_| "invalid simulation permit signature")?;
    let signed = format!("{DOMAIN}\n{permit}");
    key.verify_strict(signed.as_bytes(), &signature).map_err(|_| "simulation permit signature rejected".to_string())
}
fn private_witness(fd: i32) -> bool {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fstat(fd, &mut stat) } != 0 { return false; }
    match stat.st_mode & libc::S_IFMT {
        libc::S_IFIFO => flags & libc::O_ACCMODE == libc::O_WRONLY,
        libc::S_IFSOCK if flags & libc::O_ACCMODE == libc::O_RDWR => unsafe {
            let mut local: libc::sockaddr_storage = std::mem::zeroed();
            let mut peer: libc::sockaddr_storage = std::mem::zeroed();
            let mut local_len = std::mem::size_of_val(&local) as libc::socklen_t;
            let mut peer_len = std::mem::size_of_val(&peer) as libc::socklen_t;
            let mut kind: libc::c_int = 0; let mut kind_len = std::mem::size_of_val(&kind) as libc::socklen_t;
            libc::getsockname(fd, (&mut local as *mut libc::sockaddr_storage).cast(), &mut local_len) == 0 &&
                libc::getpeername(fd, (&mut peer as *mut libc::sockaddr_storage).cast(), &mut peer_len) == 0 &&
                local.ss_family as i32 == libc::AF_UNIX && peer.ss_family as i32 == libc::AF_UNIX &&
                libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, (&mut kind as *mut libc::c_int).cast(), &mut kind_len) == 0 && kind == libc::SOCK_STREAM
        },
        _ => false,
    }
}
pub struct Completion { scope: Scope, deployment: String, binding: String, module: String, rig_sha: Option<String>, sros_template: Option<String>, template_image: Option<verification::FrozenFile>, witness: File, started: Option<(String, u128, u32)>, drivers: std::collections::BTreeSet<String>, running: bool, crashed: bool, cgroup_events: Option<String>, dds: Option<wros_deployer::simulation_dds::Dds>,
    dds_active: Option<(wros_deployer::supervisor::SimulationDdsObservation, u64)>, dds_ended: bool }
impl Completion {
    pub fn prepare_dds(&self, bundle: &Path) -> Result<Option<wros_deployer::supervisor::PreparedDds>> {
        match (&self.dds, &self.template_image, &self.sros_template) {
            (None, None, None) => Ok(None),
            (Some(dds), Some(template), Some(sha)) => {
                self.check_rig(bundle)?;
                let case_id = &self.scope.rig.as_ref().ok_or("missing DDS rig")?.case_id;
                let prepared = wros_deployer::supervisor::prepare_simulation_dds(case_id, dds, template, sha, self.scope.generation, bundle)?;
                self.check_rig(bundle)?;
                Ok(Some(prepared))
            }
            _ => Err("incomplete authorized DDS preparation".into()),
        }
    }
    pub fn check_rig(&self, bundle: &Path) -> Result<()> {
        if let Some(rig) = &self.scope.rig {
            if self.rig_sha.as_deref() != Some(rig_digest(Path::new(&rig.path), bundle)?.as_str()) {
                return Err("simulation rig changed after authorization".into());
            }
        }
        if let Some(dds) = &self.dds { dds.revalidate()?; }
        if let Some(rig) = self.scope.rig.as_ref().filter(|rig| rig.dds) {
            if self.sros_template.as_deref() != Some(official_template(&rig.case_id, bundle)?.sha.as_str()) {
                return Err("official SROS template changed after authorization".into());
            }
        }
        Ok(())
    }
    pub fn started(&mut self, pid: u32) -> Result<()> {
        if self.started.is_some() || pid == 0 || pid > i32::MAX as u32 { return Err("invalid simulation start observation".into()); }
        let instance = nonce()?;
        let start_ticks = process_start(pid)?;
        let network = fs::metadata(format!("/proc/{pid}/ns/net")).map_err(|_| "simulation network namespace unavailable")?;
        if process_start(pid)? != start_ticks { return Err("simulation process identity changed".into()); }
        let mut now: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 || now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1_000_000_000 {
            return Err("simulation monotonic clock unavailable".into());
        }
        let nanos = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
        let value = format!("{{\"schema\":\"wros.scenario-deployer-started.v1\",\"runId\":\"{}\",\"attemptId\":\"{}\",\"leaseGeneration\":{},\"jobSha256\":\"{}\",\"planSha256\":\"{}\",\"closureSha256\":\"{}\",\"deploymentSha256\":\"{}\",\"reviewBindingSha256\":\"{}\",\"moduleSha256\":\"{}\",\"instanceId\":\"{}\",\"pid\":{},\"startedNs\":\"{}\",\"startTicks\":\"{}\",\"netnsDevice\":\"{}\",\"netnsInode\":\"{}\"}}\n",
            self.scope.run, self.scope.attempt, self.scope.generation, self.scope.job, self.scope.plan, self.scope.closure,
            self.deployment, self.binding, self.module, instance, pid, nanos, start_ticks, network.dev(), network.ino());
        self.write_frame(&value)?; self.started = Some((instance, nanos, pid)); Ok(())
    }
    fn dds_fields(&self, worker: &wros_deployer::supervisor::SimulationDdsObservation) -> Result<String> {
        let (instance, _, _) = self.started.as_ref().ok_or("simulation DDS worker preceded startup")?;
        let rig = self.scope.rig.as_ref().filter(|rig| rig.dds).ok_or("simulation DDS is outside its approved rig")?;
        let dds = self.dds.as_ref().ok_or("simulation DDS authorization missing")?;
        let session = worker.session.iter().map(|b| format!("{b:02x}")).collect::<String>();
        Ok(format!("\"runId\":\"{}\",\"attemptId\":\"{}\",\"leaseGeneration\":{},\"jobSha256\":\"{}\",\"planSha256\":\"{}\",\"closureSha256\":\"{}\",\"deploymentSha256\":\"{}\",\"reviewBindingSha256\":\"{}\",\"moduleSha256\":\"{}\",\"instanceId\":\"{}\",\"candidateSha256\":\"{}\",\"sessionId\":\"{}\",\"pid\":{},\"uid\":10009,\"gid\":10009,\"startTicks\":\"{}\",\"cgroupDevice\":\"{}\",\"cgroupInode\":\"{}\",\"netnsDevice\":\"{}\",\"netnsInode\":\"{}\",\"workerSha256\":\"{}\",\"domainId\":{},\"policySha256\":\"{}\",\"applicationSpkiSha256\":\"{}\",\"authorizationSha256\":\"{}\"",
            self.scope.run, self.scope.attempt, self.scope.generation, self.scope.job, self.scope.plan, self.scope.closure,
            self.deployment, self.binding, self.module, instance, rig.candidate, session, worker.pid, worker.start_ticks,
            worker.cgroup_device, worker.cgroup_inode, worker.netns_device, worker.netns_inode, worker.worker_sha256,
            dds.evidence.domain, dds.evidence.policy_sha256, dds.evidence.application_spki_sha256, dds.evidence.authorization_sha256))
    }
    pub fn dds_active(&mut self, worker: &wros_deployer::supervisor::SimulationDdsObservation) -> Result<u64> {
        let (_, began, app) = self.started.as_ref().ok_or("simulation DDS worker preceded startup")?;
        if self.dds_active.is_some() || self.dds_ended || self.running || self.crashed || worker.session == [0; 16] ||
            worker.pid == 0 || worker.pid > i32::MAX as u32 || worker.start_ticks == 0 || worker.cgroup_inode == 0 || worker.netns_inode == 0 ||
            !hex(&worker.worker_sha256, 64) { return Err("invalid simulation DDS worker observation".into()); }
        let peer = wros_deployer::attachment::Peer::pin(wros_deployer::attachment::Credentials { pid: worker.pid, uid: 10009, gid: 10009 })?;
        let app_net = fs::metadata(format!("/proc/{app}/ns/net")).map_err(|_| "application network unavailable")?;
        let worker_net = fs::metadata(format!("/proc/{}/ns/net", worker.pid)).map_err(|_| "worker network unavailable")?;
        let executable = File::open(format!("/proc/{}/exe", worker.pid)).map_err(|_| "worker executable unavailable")?;
        if (app_net.dev(), app_net.ino()) != (worker.netns_device, worker.netns_inode) ||
            (worker_net.dev(), worker_net.ino()) != (worker.netns_device, worker.netns_inode) ||
            process_start(worker.pid)? != worker.start_ticks || wros_deployer::receipt::hash_frozen(&executable)? != worker.worker_sha256 || !peer.live() {
            return Err("simulation DDS worker identity changed".into());
        }
        let active = wros_deployer::attachment::monotonic_ns()?;
        if active == 0 || u128::from(active) < *began { return Err("invalid simulation DDS start time".into()); }
        let value = format!("{{\"schema\":\"wros.scenario-deployer-dds-active.v1\",{},\"activeNs\":\"{}\"}}\n", self.dds_fields(worker)?, active);
        self.write_frame(&value)?; self.dds_active = Some((worker.clone(), active)); Ok(active)
    }
    pub fn dds_terminal(&mut self, exit_code: Option<u8>, signal: Option<u8>, reason: &str,
        operations: &[wros_deployer::supervisor::SimulationDdsOperation]) -> Result<()> {
        let (worker, active) = self.dds_active.as_ref().ok_or("simulation DDS terminal preceded startup")?;
        if self.dds_ended || exit_code.is_some() == signal.is_some() || signal.is_some_and(|n| n == 0 || n > 64) ||
            !matches!(reason, "stopped" | "failed") || operations.len() > 54 { return Err("invalid simulation DDS terminal".into()); }
        let finished = wros_deployer::attachment::monotonic_ns()?;
        if finished < *active { return Err("invalid simulation DDS finish time".into()); }
        let mut entries = Vec::with_capacity(operations.len()); let mut seen = std::collections::BTreeSet::new();
        for item in operations {
            let key = (&item.topic, &item.action, &item.result);
            let payload = item.action != "subscribe" && item.result == "allowed";
            if !["/wros/test/ready/challenge", "/wros/test/ready/ack", "/wros/test/challenge", "/wros/test/ack", "/wros/test/goal",
                "/wros/test/position", "/wros/test/cmd_vel", "/wasmros_qualification/control", "/wasmros_qualification/challenge"].contains(&item.topic.as_str()) ||
                !matches!(item.action.as_str(), "subscribe" | "take" | "publish") || !matches!(item.result.as_str(), "allowed" | "denied") ||
                item.count == 0 || item.count > 100_000_000 || item.first_ns < *active || item.last_ns < item.first_ns || item.last_ns > finished ||
                !seen.insert(key) || [item.first_payload.as_ref(), item.last_payload.as_ref(), item.payload_chain.as_ref()].iter()
                    .any(|v| v.is_some() != payload || v.is_some_and(|s| !hex(s, 64))) {
                return Err("invalid simulation DDS operation aggregate".into());
            }
            let json = |value: &Option<String>| value.as_ref().map(|v| format!("\"{v}\"")).unwrap_or("null".into());
            entries.push(format!("{{\"topic\":\"{}\",\"action\":\"{}\",\"result\":\"{}\",\"count\":{},\"firstNs\":\"{}\",\"lastNs\":\"{}\",\"firstPayloadSha256\":{},\"lastPayloadSha256\":{},\"payloadChainSha256\":{}}}",
                item.topic, item.action, item.result, item.count, item.first_ns, item.last_ns, json(&item.first_payload), json(&item.last_payload), json(&item.payload_chain)));
        }
        let number = |value: Option<u8>| value.map(|n| n.to_string()).unwrap_or("null".into());
        let value = format!("{{\"schema\":\"wros.scenario-deployer-dds-terminal.v1\",{},\"finishedNs\":\"{}\",\"exitCode\":{},\"signal\":{},\"reason\":\"{}\",\"operations\":[{}]}}\n",
            self.dds_fields(worker)?, finished, number(exit_code), number(signal), reason, entries.join(","));
        self.write_frame(&value)?; self.dds_ended = true; Ok(())
    }
    pub fn driver(&mut self, driver: &wros_deployer::supervisor::SimulationDriverObservation) -> Result<()> {
        let (instance, began, _) = self.started.as_ref().ok_or("simulation driver preceded startup")?;
        if self.scope.rig.is_none() || self.dds.is_some() && self.dds_active.is_none() || self.running || self.crashed || self.drivers.len() >= 128 || !identifier(&driver.id) ||
            !identifier(&driver.version) || !hex(&driver.sha256, 64) || !hex(&driver.signer_sha256, 64) ||
            !matches!(driver.hardware_id.as_str(), "virtio-blk" | "virtio-serial" | "virtio-gpu") ||
            driver.pid == 0 || driver.pid > i32::MAX as u32 || driver.uid == 0 || driver.gid == 0 ||
            driver.cgroup_inode == 0 || driver.session == [0; 16] || driver.contract == [0; 32] ||
            !self.drivers.insert(driver.id.clone()) {
            return Err("invalid simulation driver observation".into());
        }
        let mut now: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 || now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1_000_000_000 {
            return Err("simulation monotonic clock unavailable".into());
        }
        let nanos = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
        if nanos < *began { return Err("simulation monotonic clock moved backwards".into()); }
        let session = driver.session.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let contract = driver.contract.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        let value = format!("{{\"schema\":\"wros.scenario-deployer-driver.v1\",\"runId\":\"{}\",\"attemptId\":\"{}\",\"leaseGeneration\":{},\"jobSha256\":\"{}\",\"planSha256\":\"{}\",\"closureSha256\":\"{}\",\"deploymentSha256\":\"{}\",\"reviewBindingSha256\":\"{}\",\"moduleSha256\":\"{}\",\"instanceId\":\"{}\",\"driverId\":\"{}\",\"version\":\"{}\",\"driverSha256\":\"{}\",\"signerSha256\":\"{}\",\"hardwareId\":\"{}\",\"pid\":{},\"uid\":{},\"gid\":{},\"startTicks\":\"{}\",\"cgroupDevice\":\"{}\",\"cgroupInode\":\"{}\",\"sessionId\":\"{}\",\"contractSha256\":\"{}\",\"observedNs\":\"{}\",\"bootstrap\":\"acknowledged\"}}\n",
            self.scope.run, self.scope.attempt, self.scope.generation, self.scope.job, self.scope.plan, self.scope.closure,
            self.deployment, self.binding, self.module, instance, driver.id, driver.version, driver.sha256, driver.signer_sha256,
            driver.hardware_id, driver.pid, driver.uid, driver.gid, driver.start_ticks, driver.cgroup_device, driver.cgroup_inode,
            session, contract, nanos);
        driver.publish_lease(&value)?;
        self.write_frame(&value)
    }
    pub fn running(&mut self) -> Result<()> {
        if self.running || self.crashed || self.dds.is_some() && self.dds_active.is_none() { return Err("duplicate or late simulation running observation".into()); }
        let (instance, began, _) = self.started.as_ref().ok_or("simulation running preceded startup")?;
        let mut now: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 || now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1_000_000_000 {
            return Err("simulation monotonic clock unavailable".into());
        }
        let nanos = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
        if nanos < *began { return Err("simulation monotonic clock moved backwards".into()); }
        let value = format!("{{\"schema\":\"wros.scenario-deployer-running.v1\",\"runId\":\"{}\",\"attemptId\":\"{}\",\"leaseGeneration\":{},\"jobSha256\":\"{}\",\"planSha256\":\"{}\",\"closureSha256\":\"{}\",\"deploymentSha256\":\"{}\",\"reviewBindingSha256\":\"{}\",\"moduleSha256\":\"{}\",\"instanceId\":\"{}\",\"runningNs\":\"{}\"}}\n",
            self.scope.run, self.scope.attempt, self.scope.generation, self.scope.job, self.scope.plan, self.scope.closure,
            self.deployment, self.binding, self.module, instance, nanos);
        self.write_frame(&value)?; self.running = true; Ok(())
    }
    pub fn crash(&mut self, pid: u32, record: &str) -> Result<()> {
        let (instance, began, main_pid) = self.started.as_ref().ok_or("simulation crash preceded startup")?;
        let wire = format!("{record}\n");
        if self.scope.rig.as_ref().is_none_or(|rig| rig.case_id != "wasm-crash-isolation") || self.crashed ||
            pid != *main_pid || !wros_deployer::scenario_crash::unreachable(&wire, pid) {
            return Err("simulation crash observation is outside its approved scope".into());
        }
        let mut now: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 || now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1_000_000_000 {
            return Err("simulation monotonic clock unavailable".into());
        }
        let nanos = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
        if nanos < *began { return Err("simulation monotonic clock moved backwards".into()); }
        let value = format!("{{\"schema\":\"wros.scenario-deployer-crash.v1\",\"runId\":\"{}\",\"attemptId\":\"{}\",\"leaseGeneration\":{},\"jobSha256\":\"{}\",\"planSha256\":\"{}\",\"closureSha256\":\"{}\",\"deploymentSha256\":\"{}\",\"reviewBindingSha256\":\"{}\",\"moduleSha256\":\"{}\",\"instanceId\":\"{}\",\"pid\":{},\"observedNs\":\"{}\",\"nativeRecord\":{}}}\n",
            self.scope.run, self.scope.attempt, self.scope.generation, self.scope.job, self.scope.plan, self.scope.closure,
            self.deployment, self.binding, self.module, instance, pid, nanos, record);
        self.write_frame(&value)?; self.crashed = true; Ok(())
    }
    pub fn cgroup_events(&mut self, value: &str) -> Result<()> {
        if self.cgroup_events.is_some() || value.is_empty() || value.len() > 1024 || !value.ends_with('\n') ||
            value.lines().filter(|line| *line == "populated 0").count() != 1 ||
            value.lines().any(|line| {
                let Some((key, number)) = line.split_once(' ') else { return true; };
                key.is_empty() || !key.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') || number.is_empty() ||
                    !number.bytes().all(|c| c.is_ascii_digit()) || key == "populated" && number != "0"
            }) { return Err("simulation deployment cgroup has not drained".into()); }
        self.cgroup_events = Some(value.into()); Ok(())
    }
    pub fn finish(mut self, outcome: &str) -> Result<()> {
        if !matches!(outcome, "completed" | "stopped" | "failed") { return Err("invalid simulation outcome".into()); }
        if self.crashed && outcome != "failed" || self.dds.is_some() && !self.dds_ended { return Err("simulation witness sequence is incomplete".into()); }
        let (instance, began, _) = self.started.as_ref().ok_or("simulation did not start")?;
        let mut now: libc::timespec = unsafe { std::mem::zeroed() };
        if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 || now.tv_sec < 0 || now.tv_nsec < 0 || now.tv_nsec >= 1_000_000_000 {
            return Err("simulation monotonic clock unavailable".into());
        }
        let finished = now.tv_sec as u128 * 1_000_000_000 + now.tv_nsec as u128;
        if finished < *began { return Err("simulation monotonic clock moved backwards".into()); }
        let events = self.cgroup_events.as_ref().ok_or("missing simulation cgroup evidence")?.replace('\n', "\\n");
        let value = format!("{{\"schema\":\"wros.scenario-deployer-terminal.v1\",\"runId\":\"{}\",\"attemptId\":\"{}\",\"leaseGeneration\":{},\"jobSha256\":\"{}\",\"planSha256\":\"{}\",\"closureSha256\":\"{}\",\"deploymentSha256\":\"{}\",\"reviewBindingSha256\":\"{}\",\"moduleSha256\":\"{}\",\"instanceId\":\"{}\",\"finishedNs\":\"{}\",\"cgroupEvents\":\"{}\",\"outcome\":\"{}\"}}\n",
            self.scope.run, self.scope.attempt, self.scope.generation, self.scope.job, self.scope.plan, self.scope.closure,
            self.deployment, self.binding, self.module, instance, finished, events, outcome);
        self.write_frame(&value)
    }
    fn write_frame(&mut self, value: &str) -> Result<()> {
        let fd = self.witness.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 { return Err("cannot protect simulation witness".into()); }
        let deadline = Instant::now() + Duration::from_secs(2); let mut sent = 0;
        while sent < value.len() {
            // A stopped process still has to report its terminal state.
            if Instant::now() >= deadline { return Err("simulation witness timed out".into()); }
            let mut item = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
            let polled = unsafe { libc::poll(&mut item, 1, 100) };
            if polled < 0 && std::io::Error::last_os_error().kind() != ErrorKind::Interrupted { return Err("simulation witness polling failed".into()); }
            if polled > 0 && item.revents & libc::POLLOUT != 0 {
                match self.witness.write(&value.as_bytes()[sent..]) {
                    Ok(0) => return Err("simulation witness closed".into()), Ok(n) => sent += n,
                    Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {},
                    Err(_) => return Err("simulation witness delivery failed".into()),
                }
            } else if polled > 0 && item.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 { return Err("simulation witness closed".into()); }
        }
        Ok(())
    }
}
fn process_start(pid: u32) -> Result<u64> {
    let content = fs::read_to_string(format!("/proc/{pid}/stat")).map_err(|_| "simulation process unavailable")?;
    let rest = content.rsplit_once(')').ok_or("invalid simulation process status")?.1.trim_start();
    let fields: Vec<_> = rest.split_ascii_whitespace().collect();
    if fields.first().is_none_or(|state| *state == "Z" || *state == "X") { return Err("simulation process is not active".into()); }
    fields.get(19).ok_or("missing simulation process start time")?.parse().map_err(|_| "invalid simulation process start time".into())
}
fn wait(fd: i32, events: i16, deadline: Instant) -> Result<()> {
    loop {
        if Instant::now() >= deadline || wros_deployer::supervisor::stopping() { return Err("simulation authorization timed out or was cancelled".into()); }
        let millis = deadline.saturating_duration_since(Instant::now()).as_millis().min(250) as i32;
        let mut item = libc::pollfd { fd, events, revents: 0 };
        let result = unsafe { libc::poll(&mut item, 1, millis) };
        if result < 0 && std::io::Error::last_os_error().kind() != ErrorKind::Interrupted { return Err("simulation channel polling failed".into()); }
        if result > 0 && item.revents & events != 0 { return Ok(()); }
        if result > 0 && item.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 { return Err("simulation authorization channel closed".into()); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixStream;

    fn sample() -> Scope {
        Scope { fd: -1, witness: -1, run: "4f5e3d2c-1234-4def-89ab-001122334455".into(),
            attempt: "12345678-1234-4def-89ab-001122334455".into(), generation: 3,
            job: "1".repeat(64), plan: "2".repeat(64), closure: "3".repeat(64), rig: None }
    }
    #[test]
    fn preview_and_execution_share_official_case_dds_combinations() {
        for case in ["deployment-recovery", "wasm-crash-isolation", "shared-driver-conflict", "alternate-driver", "offline"] {
            assert!(validate_rig_profile(case, false).is_ok());
            assert!(validate_rig_profile(case, true).is_err());
        }
        for case in ["permission-denial", "message-surge", "navigation-operation"] {
            assert!(validate_rig_profile(case, true).is_ok());
            assert!(validate_rig_profile(case, false).is_err());
        }
        assert!(validate_rig_profile("deployment", false).is_ok());
        assert!(validate_rig_profile("deployment", true).is_ok());
        assert!(validate_rig_profile("unknown", false).is_err());
    }
    #[test]
    fn signed_permit_is_bound_to_exact_challenge_and_deployment() {
        let scope = sample(); let key = SigningKey::from_bytes(&[7; 32]);
        let challenge = "12345678-1234-4def-89ab-001122334456";
        let (deployment, binding, module, issuer) = ("4".repeat(64), "5".repeat(64), "6".repeat(64), "7".repeat(64));
        let body = scope.body(DOMAIN, challenge, &deployment, &binding, &module, &issuer, None);
        // This digest is also fixed by the shared TypeScript scenarioDeployerPermitCanonical contract.
        assert_eq!(format!("{:x}", Sha256::digest(format!("{DOMAIN}\n{body}").as_bytes())),
            "b5990da419c94c8a46826743c45bda0b1a8ecc8f14fc19fe46df52353f246374");
        let signature = key.sign(format!("{DOMAIN}\n{body}").as_bytes());
        let signature = signature.to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let wire = format!("{},\"signature\":\"{}\"}}\n", &body[..body.len()-1], signature);
        assert!(verify_permit(&key.verifying_key(), &body, wire.as_bytes()).is_ok());
        let next = scope.body(DOMAIN, "12345678-1234-4def-89ab-001122334457", &deployment, &binding, &module, &issuer, None);
        assert!(verify_permit(&key.verifying_key(), &next, wire.as_bytes()).is_err());
        let changed = scope.body(DOMAIN, challenge, &"8".repeat(64), &binding, &module, &issuer, None);
        assert!(verify_permit(&key.verifying_key(), &changed, wire.as_bytes()).is_err());
        assert!(verify_permit(&SigningKey::from_bytes(&[8; 32]).verifying_key(), &body, wire.as_bytes()).is_err());
    }
    #[test]
    fn reviewed_communication_grants_are_exact_scoped_and_canonical() {
        let mut rights = BTreeMap::from([
            ("communication/context/sros-context/context.open".into(), true),
            ("communication/topic/ready-ack/topic.publish".into(), true),
            ("communication/topic/ready-challenge/topic.open".into(), false),
        ]);
        assert!(validate_communication("deployment", &rights).is_ok());
        assert_eq!(communication_grants_sha256(&rights).unwrap(), "0a990dcf35308039088e76a0a08b3b8808a0c77eeaaf17d3c03d6ed640f51fca");
        rights.insert("communication/topic/ready-challenge/topic.publish".into(), true);
        assert!(validate_communication("deployment", &rights).is_err());
        let denied = BTreeMap::from([("communication/topic/forbidden-challenge/communication.profile.describe".into(), true),
            ("communication/topic/forbidden-challenge/topic.open".into(), false)]);
        assert!(validate_communication("permission-denial", &denied).is_ok());
        let mut escalation = denied; escalation.insert("communication/topic/forbidden-challenge/topic.open".into(), true);
        assert!(validate_communication("permission-denial", &escalation).is_err());
        assert!(validate_communication("message-surge", &escalation).is_err());
    }
    #[test]
    fn dds_disabled_deployment_scans_imports_and_effective_permissions() {
        fn image(namespace: Option<&str>, field: &str) -> verification::FrozenFile {
            let fd = unsafe { libc::memfd_create(c"non-ros-test".as_ptr(), libc::MFD_CLOEXEC) };
            let mut file = unsafe { File::from_raw_fd(fd) };
            let mut bytes = b"\0asm\x01\0\0\0".to_vec();
            if let Some(namespace) = namespace {
                bytes.extend_from_slice(&[1, 5, 1, 0x60, 0, 1, 0x7f]);
                let mut section = vec![1, namespace.len() as u8]; section.extend_from_slice(namespace.as_bytes());
                section.push(field.len() as u8); section.extend_from_slice(field.as_bytes()); section.extend_from_slice(&[0, 0]);
                bytes.extend_from_slice(&[2, section.len() as u8]); bytes.extend_from_slice(&section);
            }
            file.write_all(&bytes).unwrap(); verification::FrozenFile(file)
        }
        let xml = format!("<deployment id=\"scenario\"><vm id=\"app\" module=\"main.wasm\" sha256=\"{}\" policy=\"p\" memory-bytes=\"134217728\" pids=\"8\"/></deployment>", "a".repeat(64));
        let process = wros_deployer::manifest::deployment(&xml).unwrap().processes.remove(0);
        let mut launch = wros_deployer::supervisor::Launch { process, module: image(None, ""), libraries: vec![], arguments: vec![], drivers: vec![], private_workspace: false, attestation: None };
        let mut rights = BTreeMap::from([("hide/abi".into(), true), ("hide/permission.report".into(), true)]);
        assert!(require_non_ros(&launch, &rights).is_ok());
        rights.insert("driver/foo/buffer.read".into(), true);
        assert!(require_non_ros(&launch, &rights).is_err()); rights.remove("driver/foo/buffer.read");
        launch.module = image(Some("uwvm_ros1_v1"), "abi_version");
        assert!(require_non_ros(&launch, &rights).is_err());
        launch.module = image(Some("unknown"), "transport");
        assert!(require_non_ros(&launch, &rights).is_err());
    }
    #[test]
    fn rig_permit_uses_the_shared_canonical_wire_and_binds_its_facts() {
        let scope = sample(); let key = SigningKey::from_bytes(&[7; 32]);
        let challenge = "12345678-1234-4def-89ab-001122334456";
        let facts = RigFacts { case_id: "deployment".into(), image: "8".repeat(64), rig: "9".repeat(64),
            production_permissions: "a".repeat(64), effective_policy: "b".repeat(64), modules: "c".repeat(64), drivers: "d".repeat(64),
            candidate: "e".repeat(64), dds_environment: "f".repeat(64), sros_template: None, communication_grants: None };
        let body = scope.body(DOMAIN, challenge, &"4".repeat(64), &"5".repeat(64), &"6".repeat(64), &"7".repeat(64), Some(&facts));
        assert_eq!(format!("{:x}", Sha256::digest(format!("{DOMAIN}\n{body}").as_bytes())),
            "a694b91f2e0f24054770ff47a8caf3a441fe5d4929e743e31fbaea48c68e56d2");
        let signature = key.sign(format!("{DOMAIN}\n{body}").as_bytes()).to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let wire = format!("{},\"signature\":\"{}\"}}\n", &body[..body.len()-1], signature);
        assert!(verify_permit(&key.verifying_key(), &body, wire.as_bytes()).is_ok());
        let altered = RigFacts { drivers: "e".repeat(64), ..facts };
        let changed = scope.body(DOMAIN, challenge, &"4".repeat(64), &"5".repeat(64), &"6".repeat(64), &"7".repeat(64), Some(&altered));
        assert!(verify_permit(&key.verifying_key(), &changed, wire.as_bytes()).is_err());
        let with_template = RigFacts { sros_template: Some(official_template_digest("deployment").unwrap().into()), ..altered };
        let body = scope.body(DOMAIN, challenge, &"4".repeat(64), &"5".repeat(64), &"6".repeat(64), &"7".repeat(64), Some(&with_template));
        assert_eq!(format!("{:x}", Sha256::digest(format!("{DOMAIN}\n{body}").as_bytes())),
            "7647ad5c857aa8d2a6d77131a2714da7896cbbc2b7ec67cecd34e49060ec4763");
        let signature = key.sign(format!("{DOMAIN}\n{body}").as_bytes()).to_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        let (prefix, suffix) = body.split_once(",\"srosTemplateSha256\":").unwrap();
        let wire = format!("{prefix},\"signature\":\"{signature}\",\"srosTemplateSha256\":{suffix}\n");
        assert!(verify_permit(&key.verifying_key(), &body, wire.as_bytes()).is_ok());
        let tampered = wire.replace(official_template_digest("deployment").unwrap(), &"0".repeat(64));
        assert!(verify_permit(&key.verifying_key(), &body, tampered.as_bytes()).is_err());
        let with_grants = RigFacts { communication_grants: Some("0a990dcf35308039088e76a0a08b3b8808a0c77eeaaf17d3c03d6ed640f51fca".into()), ..with_template };
        let body = scope.body(DOMAIN, challenge, &"4".repeat(64), &"5".repeat(64), &"6".repeat(64), &"7".repeat(64), Some(&with_grants));
        assert_eq!(format!("{:x}", Sha256::digest(format!("{DOMAIN}\n{body}").as_bytes())),
            "beb589f7c7bdf002980c3ad1e9def08fdcd02daef23cd6cc0abe1312d319d17f");
    }
    #[test]
    fn terminal_is_written_only_to_a_private_stream() {
        let (mut read, write) = UnixStream::pair().unwrap();
        let mut scope = sample(); scope.witness = write.into_raw_fd();
        assert!(private_witness(scope.witness));
        let witness = unsafe { File::from_raw_fd(scope.witness) };
        let mut completion = Completion { scope, deployment: "4".repeat(64), binding: "5".repeat(64), module: "6".repeat(64), rig_sha: None, sros_template: None, template_image: None, witness, started: None, drivers: Default::default(), running: false, crashed: false, cgroup_events: None, dds: None, dds_active: None, dds_ended: false };
        assert!(completion.running().is_err());
        completion.started(std::process::id()).unwrap(); completion.running().unwrap();
        assert!(completion.running().is_err());
        assert!(completion.cgroup_events("populated 1\nfrozen 0\n").is_err());
        completion.cgroup_events("populated 0\nfrozen 0\n").unwrap(); completion.finish("completed").unwrap();
        let mut result = String::new(); read.read_to_string(&mut result).unwrap();
        assert!(result.contains("\"outcome\":\"completed\""));
        assert!(result.contains("\"schema\":\"wros.scenario-deployer-started.v1\""));
        assert!(result.contains("\"schema\":\"wros.scenario-deployer-running.v1\""));
        assert!(result.contains("\"schema\":\"wros.scenario-deployer-terminal.v1\""));
    }
    #[test]
    fn driver_witness_is_ordered_scoped_and_emitted_once() {
        let (mut read, write) = UnixStream::pair().unwrap();
        let mut scope = sample(); scope.witness = write.into_raw_fd();
        scope.rig = Some(Rig { path: "/protected/rig".into(), case_id: "offline".into(), image: "8".repeat(64),
            production_permissions: "9".repeat(64), candidate: "a".repeat(64), dds: false });
        let witness = unsafe { File::from_raw_fd(scope.witness) };
        let mut completion = Completion { scope, deployment: "4".repeat(64), binding: "5".repeat(64), module: "6".repeat(64),
            rig_sha: None, sros_template: None, template_image: None, witness, started: None, drivers: Default::default(), running: false, crashed: false, cgroup_events: None, dds: None, dds_active: None, dds_ended: false };
        let driver = wros_deployer::supervisor::SimulationDriverObservation { id: "driver1".into(), version: "1.2".into(),
            sha256: "7".repeat(64), signer_sha256: "8".repeat(64), hardware_id: "virtio-gpu".into(), pid: 51, uid: 52,
            gid: 53, start_ticks: 54, cgroup_device: 55, cgroup_inode: 56, session: [57; 16], contract: [58; 32],
            lease: Some(unsafe { File::from_raw_fd(libc::memfd_create(c"driver-witness-test".as_ptr(), libc::MFD_CLOEXEC)) }) };
        assert!(completion.driver(&driver).is_err());
        completion.started(std::process::id()).unwrap();
        completion.driver(&driver).unwrap();
        assert!(completion.driver(&driver).is_err());
        completion.running().unwrap();
        completion.cgroup_events("populated 0\nfrozen 0\n").unwrap();
        completion.finish("completed").unwrap();
        let mut result = String::new(); read.read_to_string(&mut result).unwrap();
        let lines: Vec<_> = result.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("wros.scenario-deployer-started.v1"));
        assert!(lines[1].contains("wros.scenario-deployer-driver.v1"));
        assert!(lines[1].contains("\"bootstrap\":\"acknowledged\""));
        assert!(lines[1].contains("\"hardwareId\":\"virtio-gpu\""));
        assert!(lines[2].contains("wros.scenario-deployer-running.v1"));
        assert!(lines[3].contains("wros.scenario-deployer-terminal.v1"));
    }
    #[test]
    fn crash_witness_requires_the_started_instance_and_diagnostic_record() {
        let (mut read, write) = UnixStream::pair().unwrap();
        let mut scope = sample(); scope.witness = write.into_raw_fd();
        scope.rig = Some(Rig { path: "/protected/rig".into(), case_id: "wasm-crash-isolation".into(), image: "8".repeat(64),
            production_permissions: "9".repeat(64), candidate: "a".repeat(64), dds: false });
        let witness = unsafe { File::from_raw_fd(scope.witness) };
        let mut completion = Completion { scope, deployment: "4".repeat(64), binding: "5".repeat(64), module: "6".repeat(64),
            rig_sha: None, sros_template: None, template_image: None, witness, started: None, drivers: Default::default(), running: false, crashed: false, cgroup_events: None, dds: None, dds_active: None, dds_ended: false };
        let pid = std::process::id();
        let raw = format!("{{\"schema\":\"uwvm.crash.v2\",\"category\":\"unreachable\",\"reason\":\"unreachable\",\"exit_status\":120,\"backend\":2,\"pid\":{pid},\"module\":0,\"function\":1,\"wasm_offset\":null,\"asynchronous\":false,\"fault_address_available\":false,\"memory\":null,\"pause_requested\":false}}");
        assert!(completion.crash(pid, &raw).is_err());
        completion.started(pid).unwrap();
        assert!(completion.crash(pid + 1, &raw).is_err());
        completion.crash(pid, &raw).unwrap();
        assert!(completion.crash(pid, &raw).is_err());
        assert!(completion.running().is_err());
        completion.cgroup_events("populated 0\n").unwrap(); completion.finish("failed").unwrap();
        let mut result = String::new(); read.read_to_string(&mut result).unwrap();
        let lines: Vec<_> = result.lines().collect(); assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("wros.scenario-deployer-started.v1"));
        assert!(lines[1].contains("wros.scenario-deployer-crash.v1"));
        assert!(lines[2].contains("\"outcome\":\"failed\""));
    }
}
