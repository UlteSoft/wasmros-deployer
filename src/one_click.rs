//! Non-interactive, fail-closed one-click deployment (`wros-deployer deploy`).
//!
//! Enforces:
//! 1. Bounded finite-memory, zero-swap cgroup v2 membership;
//! 2. 100% static import, dependency-closure, and 100%-scored permission audit;
//! 3. Risk ceiling enforcement (`--max-risk`, default 3/10) + full security warnings;
//! 4. Strict anti-ROS1/ROS2-bypass refusal (even legacy ABI version queries refused);
//! 5. Passive external DDS link validation & optional live RTPS 2.5 loopback/unicast exchange;
//! 6. Hardened execution of `uwvm2-ros` under kernel seccomp + `--enable-warning wros_deployer_managed`.

use crate::containment::{restrict_workload, Role};
use crate::dds_link::{
    exchange_over_link, legacy_cli_flag_request, DdsExchangeReceipt, LEGACY_ROS_BYPASS_REFUSED,
};
use crate::fast_sha256::sha256_file_fd;
use crate::guest_imports::{inspect, require_complete, ImportAssessment};
use crate::manifest::{
    bundle::{Bundle, Kind},
    offline::{incomplete, manifest_path},
    deployment, local_file, native_preload_request, recommendations, reviewed_grants,
    validate_dds_grants_against_links, Deployment, Engine, Permission, Result, NATIVE_PRELOAD_REFUSED,
};
use crate::policy_audit::{
    append_elf_signature_warnings, collect_security_warnings, dds_link_risk, permission_risk, Risk,
    SecurityWarning,
};
use crate::runtime_features::Check;
use crate::supervisor::retained;
use crate::state::deployment::Transaction;
use crate::verdict::Signature;
use crate::verification::{
    admit_image, equivalent_vm_policy, policy, protected, snapshot_for_review, verify_elf_path,
    FrozenFile,
};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const WROS_ATTESTATION_MAGIC: &[u8; 8] = b"WROSATST";
const WROS_ATTESTATION_VERSION: u32 = 1;
const WROS_ATTESTATION_BYTES: usize = 168;

fn parse_hex_32(hex: &str) -> Result<[u8; 32]> {
    if hex.len() != 64 {
        return Err(format!("expected 64 lowercase hex characters, got {}", hex.len()));
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = match bytes[2 * i] {
            b'0'..=b'9' => bytes[2 * i] - b'0',
            b'a'..=b'f' => bytes[2 * i] - b'a' + 10,
            _ => return Err(format!("invalid lowercase hex character in {hex:?}")),
        };
        let lo = match bytes[2 * i + 1] {
            b'0'..=b'9' => bytes[2 * i + 1] - b'0',
            b'a'..=b'f' => bytes[2 * i + 1] - b'a' + 10,
            _ => return Err(format!("invalid lowercase hex character in {hex:?}")),
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn create_sealed_attestation(
    flags: u32,
    deployer_pid: u32,
    deployer_uid: u32,
    deployer_gid: u32,
    vm_id: &str,
    manifest_sha256: &[u8; 32],
    main_wasm_sha256: &[u8; 32],
    runtime_elf_sha256: &[u8; 32],
) -> Result<File> {
    let vm_bytes = vm_id.as_bytes();
    if vm_bytes.is_empty() || vm_bytes.len() > 32 {
        return Err(format!("attestation vm id length invalid: {:?}", vm_id));
    }
    let mut record = [0u8; WROS_ATTESTATION_BYTES];
    record[0..8].copy_from_slice(WROS_ATTESTATION_MAGIC);
    record[8..12].copy_from_slice(&WROS_ATTESTATION_VERSION.to_le_bytes());
    record[12..16].copy_from_slice(&flags.to_le_bytes());
    record[16..20].copy_from_slice(&deployer_pid.to_le_bytes());
    record[20..24].copy_from_slice(&deployer_uid.to_le_bytes());
    record[24..28].copy_from_slice(&deployer_gid.to_le_bytes());
    record[28..32].copy_from_slice(&0u32.to_le_bytes());
    record[32..36].copy_from_slice(&(vm_bytes.len() as u32).to_le_bytes());
    record[36..40].copy_from_slice(&0u32.to_le_bytes());
    record[40..40 + vm_bytes.len()].copy_from_slice(vm_bytes);
    record[72..104].copy_from_slice(manifest_sha256);
    record[104..136].copy_from_slice(main_wasm_sha256);
    record[136..168].copy_from_slice(runtime_elf_sha256);

    let name = std::ffi::CString::new("wros-deployer-attestation").unwrap();
    let raw_fd = unsafe {
        libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    file.write_all(&record).map_err(|e| e.to_string())?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o400) } != 0
        || unsafe { libc::fcntl(file.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    retained(file)
}

struct TempStage {
    dir: PathBuf,
    files: Vec<PathBuf>,
}

impl TempStage {
    fn new() -> Result<Self> {
        let mut rnd = [0u8; 8];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut rnd))
            .map_err(|e| format!("unable to sample staging entropy: {e}"))?;
        let suffix = u64::from_le_bytes(rnd);
        let dir = std::env::temp_dir().join(format!("wros-deploy-{}-{suffix:016x}", std::process::id()));
        fs::create_dir(&dir).map_err(|e| format!("create staging dir {dir:?}: {e}"))?;
        let mut perms = fs::symlink_metadata(&dir).map_err(|e| e.to_string())?.permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&dir, perms).map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(&dir).map_err(|e| e.to_string())?;
        if !meta.file_type().is_dir() || meta.file_type().is_symlink() || (meta.mode() & 0o777) != 0o700 || meta.uid() != unsafe { libc::geteuid() } {
            return Err("staging directory failed private ownership check".into());
        }
        Ok(Self { dir, files: Vec::new() })
    }

    fn write_sealed_readonly(&mut self, name: &str, frozen: &FrozenFile) -> Result<PathBuf> {
        use std::os::unix::fs::FileExt;
        let path = self.dir.join(name);
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| format!("create immutable module stage {path:?}: {e}"))?;
        let mut offset = 0u64;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = frozen
                .0
                .read_at(&mut buf, offset)
                .map_err(|e| format!("read frozen module: {e}"))?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            offset += n as u64;
        }
        out.flush().map_err(|e| e.to_string())?;
        let mut perms = out.metadata().map_err(|e| e.to_string())?.permissions();
        perms.set_mode(0o400);
        out.set_permissions(perms).map_err(|e| e.to_string())?;
        self.files.push(path.clone());
        Ok(path)
    }
}

impl Drop for TempStage {
    fn drop(&mut self) {
        for f in &self.files {
            let _ = fs::remove_file(f);
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Clone, Debug)]
struct CgroupGate {
    path: String,
    memory_max: u64,
    memory_swap_max: u64,
}

fn verify_cgroup_v2() -> Result<CgroupGate> {
    let raw = fs::read_to_string("/proc/self/cgroup")
        .map_err(|e| format!("unable to inspect cgroup membership: {e}"))?;
    let rel = raw
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or("cgroup v2 unified hierarchy membership required")?;
    let current = Path::new("/sys/fs/cgroup").join(rel);
    for candidate in current.ancestors() {
        if !candidate.starts_with("/sys/fs/cgroup") {
            break;
        }
        let mem_file = candidate.join("memory.max");
        let swap_file = candidate.join("memory.swap.max");
        if mem_file.is_file() && swap_file.is_file() {
            let mem_raw = fs::read_to_string(&mem_file).unwrap_or_default();
            let swap_raw = fs::read_to_string(&swap_file).unwrap_or_default();
            let mem_t = mem_raw.trim();
            let swap_t = swap_raw.trim();
            if mem_t != "max" && swap_t == "0" {
                if let Ok(limit) = mem_t.parse::<u64>() {
                    if limit > 0 {
                        return Ok(CgroupGate {
                            path: candidate.display().to_string(),
                            memory_max: limit,
                            memory_swap_max: 0,
                        });
                    }
                }
            }
        }
        if candidate == Path::new("/sys/fs/cgroup") {
            break;
        }
    }
    Err("SECURITY BLOCKED: wros-deployer deploy requires a cgroup v2 gate with finite memory.max and memory.swap.max=0".into())
}

fn under_cross_arch_qemu() -> bool {
    if cfg!(any(target_arch = "aarch64", target_arch = "arm")) {
        if let Ok(comm) = fs::read_to_string("/proc/self/comm") {
            if comm.trim().starts_with("qemu-") {
                return true;
            }
        }
        if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
            return cpuinfo.contains("GenuineIntel") || cpuinfo.contains("AuthenticAMD");
        }
    }
    false
}

fn parse_max_risk(raw: &str) -> Result<u8> {
    match raw {
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "10" => {
            Ok(raw.parse().unwrap())
        }
        _ => Err(format!("invalid --max-risk {raw:?}; expected integer 0..=10")),
    }
}

fn parse_hex_bytes(raw: &str) -> Result<Vec<u8>> {
    if raw.len() % 2 != 0 {
        return Err("odd number of hex digits in --dds-exchange-payload".into());
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    for i in (0..raw.len()).step_by(2) {
        let byte = u8::from_str_radix(&raw[i..i + 2], 16)
            .map_err(|_| "invalid hex byte in --dds-exchange-payload")?;
        out.push(byte);
    }
    Ok(out)
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct VmAuditRecord {
    id: String,
    engine: &'static str,
    wasm_sha256: String,
    imports_count: usize,
    libraries_count: usize,
    max_effective_risk: u8,
    permissions_count: usize,
    unassessed_count: usize,
    exit_code: i32,
    seccomp_enforced: bool,
    raw_uwvm_warning_absent: bool,
}

fn emit_audit_json(
    path: &Path,
    plan: &Deployment,
    manifest_digest: &str,
    runtime_sha256: &str,
    require_signed: bool,
    runtime_elf_verified: bool,
    driver_elfs_verified: usize,
    cgroup: &CgroupGate,
    max_risk: u8,
    dev_shm_present: bool,
    run_shm_present: bool,
    vms: &[VmAuditRecord],
    warnings: &[SecurityWarning],
    dds_receipts: &[DdsExchangeReceipt],
) -> Result<()> {
    let mut s = String::new();
    s.push_str("{\n");
    let _ = writeln!(s, "  \"status\": \"PASS\",");
    let _ = writeln!(s, "  \"deployment_id\": {},", json_escape(&plan.id));
    let _ = writeln!(s, "  \"manifest_sha256\": {},", json_escape(manifest_digest));
    let _ = writeln!(s, "  \"runtime_sha256\": {},", json_escape(runtime_sha256));
    let _ = writeln!(s, "  \"deployer_attestation_enforced\": true,");
    let _ = writeln!(s, "  \"require_signed\": {require_signed},");
    let _ = writeln!(s, "  \"runtime_elf_verified\": {runtime_elf_verified},");
    let _ = writeln!(s, "  \"driver_elfs_verified\": {driver_elfs_verified},");
    let _ = writeln!(s, "  \"anti_ros1_ros2_bypass\": true,");
    let _ = writeln!(s, "  \"dds_link_only\": true,");
    let _ = writeln!(s, "  \"dev_shm_present\": {dev_shm_present},");
    let _ = writeln!(s, "  \"run_shm_present\": {run_shm_present},");
    let _ = writeln!(s, "  \"max_risk_threshold\": {max_risk},");
    let _ = writeln!(s, "  \"cgroup\": {{");
    let _ = writeln!(s, "    \"path\": {},", json_escape(&cgroup.path));
    let _ = writeln!(s, "    \"memory_max\": {},", cgroup.memory_max);
    let _ = writeln!(s, "    \"memory_swap_max\": {}", cgroup.memory_swap_max);
    let _ = writeln!(s, "  }},");

    let _ = writeln!(s, "  \"dds_links\": [");
    for (idx, link) in plan.dds_links.iter().enumerate() {
        let comma = if idx + 1 < plan.dds_links.len() { "," } else { "" };
        let risk = dds_link_risk(link).score().unwrap_or(10);
        let _ = writeln!(
            s,
            "    {{\"id\": {}, \"vm\": {}, \"domain_id\": {}, \"transport\": {}, \"peer\": {}, \"security_mode\": {}, \"risk\": {risk}}}{comma}",
            json_escape(&link.id),
            json_escape(&link.vm),
            link.domain_id,
            json_escape(link.transport.as_str()),
            json_escape(&link.peer.to_string()),
            json_escape(link.security.label()),
        );
    }
    let _ = writeln!(s, "  ],");

    let _ = writeln!(s, "  \"dds_exchanges\": [");
    for (idx, rec) in dds_receipts.iter().enumerate() {
        let comma = if idx + 1 < dds_receipts.len() { "," } else { "" };
        let _ = writeln!(
            s,
            "    {{\"link_id\": {}, \"domain_id\": {}, \"local_addr\": {}, \"peer_addr\": {}, \"transport\": {}, \"security_mode\": {}, \"tx_bytes\": {}, \"rx_bytes\": {}, \"tx_sha256\": {}, \"rx_sha256\": {}, \"peer_guid_prefix_hex\": {}, \"anti_bypass_verified\": {}}}{comma}",
            json_escape(&rec.link_id),
            rec.domain_id,
            json_escape(&rec.local_addr),
            json_escape(&rec.peer_addr),
            json_escape(rec.transport),
            json_escape(rec.security_mode),
            rec.tx_bytes,
            rec.rx_bytes,
            json_escape(&rec.tx_sha256),
            json_escape(&rec.rx_sha256),
            json_escape(&rec.peer_guid_prefix_hex),
            rec.anti_bypass_verified,
        );
    }
    let _ = writeln!(s, "  ],");

    let _ = writeln!(s, "  \"security_warnings\": [");
    for (idx, w) in warnings.iter().enumerate() {
        let comma = if idx + 1 < warnings.len() { "," } else { "" };
        let _ = writeln!(
            s,
            "    {{\"code\": {}, \"vm\": {}, \"message\": {}}}{comma}",
            json_escape(w.code),
            json_escape(&w.vm),
            json_escape(&w.message),
        );
    }
    let _ = writeln!(s, "  ],");

    let _ = writeln!(s, "  \"vms\": [");
    for (idx, vm) in vms.iter().enumerate() {
        let comma = if idx + 1 < vms.len() { "," } else { "" };
        let _ = writeln!(
            s,
            "    {{\"id\": {}, \"engine\": {}, \"wasm_sha256\": {}, \"imports_count\": {}, \"libraries_count\": {}, \"permissions_count\": {}, \"unassessed_count\": {}, \"max_effective_risk\": {}, \"exit_code\": {}, \"seccomp_enforced\": {}, \"raw_uwvm_warning_absent\": {}}}{comma}",
            json_escape(&vm.id),
            json_escape(vm.engine),
            json_escape(&vm.wasm_sha256),
            vm.imports_count,
            vm.libraries_count,
            vm.permissions_count,
            vm.unassessed_count,
            vm.max_effective_risk,
            vm.exit_code,
            vm.seccomp_enforced,
            vm.raw_uwvm_warning_absent,
        );
    }
    let _ = writeln!(s, "  ]");
    s.push_str("}\n");

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create audit parent dir: {e}"))?;
        }
    }
    fs::write(path, s.as_bytes()).map_err(|e| format!("write audit receipt {path:?}: {e}"))?;
    Ok(())
}

pub fn cli_deploy(args: impl Iterator<Item = String>) -> Result<()> {
    let report = Transaction::execute(|tx| deploy(args, tx))?;
    println!("{report}");
    Ok(())
}

fn deploy(mut args: impl Iterator<Item = String>, transaction: &mut Option<Transaction>) -> Result<String> {
    let usage = "usage: wros-deployer deploy DEPLOYMENT.xml --policy-root DIRECTORY --runtime EXECUTABLE (--yes | --confirm-manifest ID=SHA256) [--max-risk 0..10] [--allow-unsigned ITEM=SHA256 | --allow-invalid-signature ITEM=SHA256] [--elf-verifier EXECUTABLE] [--runtime-elf-signer CERT.pem] [--require-signed] [--allow-unsigned-elf ID=SHA256 | --allow-invalid-elf-signature ID=SHA256] [--confirm-security-warnings] [--cosign EXECUTABLE --scratch-directory DIRECTORY] [--dds-exchange-payload HEX] [--dds-timeout-ms MS] [--audit-output FILE.json]";
    let manifest_raw = args.next().ok_or(usage)?;
    let manifest = manifest_path(Path::new(&manifest_raw))?;

    let mut policy_root: Option<PathBuf> = None;
    let mut runtime_path: Option<PathBuf> = None;
    let mut cosign_exe: Option<PathBuf> = None;
    let mut scratch_dir: Option<PathBuf> = None;
    let mut elf_verifier_arg: Option<PathBuf> = None;
    let mut runtime_signer_arg: Option<PathBuf> = None;
    let mut audit_output: Option<PathBuf> = None;
    let mut max_risk: u8 = 3;
    let mut max_risk_set = false;
    let mut confirmed = false;
    let mut confirm_manifest: Option<(String, String)> = None;
    let mut require_signed = false;
    let mut confirm_security_warnings = false;
    let mut dds_payload: Option<Vec<u8>> = None;
    let mut dds_timeout_ms: u64 = 1500;
    let mut exceptions: BTreeMap<String, (String, Signature)> = BTreeMap::new();
    let mut elf_exceptions: BTreeMap<String, (String, Signature)> = BTreeMap::new();

    while let Some(key) = args.next() {
        if native_preload_request(&key) {
            return Err(NATIVE_PRELOAD_REFUSED.into());
        }
        if legacy_cli_flag_request(&key) {
            return Err(LEGACY_ROS_BYPASS_REFUSED.into());
        }
        match key.as_str() {
            "--yes" => confirmed = true,
            "--confirm-manifest" => {
                let val = args.next().ok_or(usage)?;
                let (id, dig) = val.split_once('=').ok_or(usage)?;
                confirm_manifest = Some((id.to_owned(), dig.to_owned()));
            }
            "--policy-root" => {
                if policy_root.replace(PathBuf::from(args.next().ok_or(usage)?)).is_some() {
                    return Err("duplicate --policy-root".into());
                }
            }
            "--runtime" => {
                if runtime_path.replace(PathBuf::from(args.next().ok_or(usage)?)).is_some() {
                    return Err("duplicate --runtime".into());
                }
            }
            "--cosign" => {
                if cosign_exe.replace(PathBuf::from(args.next().ok_or(usage)?)).is_some() {
                    return Err("duplicate --cosign".into());
                }
            }
            "--scratch-directory" => {
                if scratch_dir.replace(PathBuf::from(args.next().ok_or(usage)?)).is_some() {
                    return Err("duplicate --scratch-directory".into());
                }
            }
            "--elf-verifier" => {
                if elf_verifier_arg.replace(PathBuf::from(args.next().ok_or(usage)?)).is_some() {
                    return Err("duplicate --elf-verifier".into());
                }
            }
            "--runtime-elf-signer" => {
                if runtime_signer_arg.replace(PathBuf::from(args.next().ok_or(usage)?)).is_some() {
                    return Err("duplicate --runtime-elf-signer".into());
                }
            }
            "--require-signed" => require_signed = true,
            "--confirm-security-warnings" => confirm_security_warnings = true,
            "--audit-output" => {
                audit_output = Some(PathBuf::from(args.next().ok_or(usage)?));
            }
            "--max-risk" => {
                if max_risk_set {
                    return Err("duplicate --max-risk".into());
                }
                max_risk = parse_max_risk(&args.next().ok_or(usage)?)?;
                max_risk_set = true;
            }
            "--dds-exchange-payload" => {
                dds_payload = Some(parse_hex_bytes(&args.next().ok_or(usage)?)?);
            }
            "--dds-timeout-ms" => {
                dds_timeout_ms = args
                    .next()
                    .ok_or(usage)?
                    .parse::<u64>()
                    .map_err(|_| "invalid --dds-timeout-ms")?
                    .clamp(50, 30_000);
            }
            "--allow-unsigned" | "--allow-invalid-signature" => {
                let val = args.next().ok_or(usage)?;
                let (id, digest) = val.split_once('=').ok_or(usage)?;
                let kind = if key == "--allow-unsigned" {
                    Signature::Unsigned
                } else {
                    Signature::Invalid
                };
                if exceptions
                    .insert(id.to_owned(), (digest.to_owned(), kind))
                    .is_some()
                {
                    return Err("duplicate signature exception".into());
                }
            }
            "--allow-unsigned-elf" | "--allow-invalid-elf-signature" => {
                let val = args.next().ok_or(usage)?;
                let (id, digest) = val.split_once('=').ok_or(usage)?;
                let kind = if key == "--allow-unsigned-elf" {
                    Signature::Unsigned
                } else {
                    Signature::Invalid
                };
                if elf_exceptions
                    .insert(id.to_owned(), (digest.to_owned(), kind))
                    .is_some()
                {
                    return Err("duplicate ELF signature exception".into());
                }
            }
            _ => return Err(format!("unknown or disallowed deploy argument {key:?}\n{usage}")),
        }
    }

    if !confirmed && confirm_manifest.is_none() {
        return Err("one-click deploy requires --yes or --confirm-manifest ID=SHA256".into());
    }
    if require_signed && (!exceptions.is_empty() || !elf_exceptions.is_empty()) {
        return Err("--require-signed forbids all unsigned or invalid signature waivers".into());
    }
    if !elf_exceptions.is_empty() && !confirm_security_warnings {
        return Err("ELF signature waivers require --confirm-security-warnings".into());
    }
    let policies = policy_root.ok_or(usage)?;
    let runtime_arg = runtime_path.ok_or(usage)?;
    if cosign_exe.is_some() != scratch_dir.is_some() {
        return Err("--cosign and --scratch-directory must be supplied together".into());
    }
    if require_signed && cosign_exe.is_none() {
        return Err("--require-signed requires --cosign and --scratch-directory".into());
    }
    if require_signed && runtime_signer_arg.is_none() {
        return Err("--require-signed requires --runtime-elf-signer CERT.pem".into());
    }

    let root = manifest.parent().ok_or("deployment directory missing")?;
    let bundle = crate::manifest::pin_directory(root).map_err(incomplete)?;
    let manifest_name = Path::new(manifest.file_name().ok_or("deployment file name missing")?);
    let mut documents = Bundle::new(&bundle);
    let graph = documents.expand(manifest_name, Kind::Deployment).map_err(incomplete)?;
    let plan = deployment(&graph.xml).map_err(incomplete)?;
    let tx = transaction.insert(Transaction::plan(&policies, root, &plan, &graph.digest)?);
    tx.prepare(&mut documents, manifest_name, &plan)?;
    if let Some((expected_id, expected_digest)) = &confirm_manifest {
        if &plan.id != expected_id || &graph.digest != expected_digest {
            return Err(incomplete("manifest confirmation mismatch"));
        }
    }

    let cgroup = verify_cgroup_v2()?;
    let dev_shm_present = Path::new("/dev/shm").exists();
    let run_shm_present = Path::new("/run/shm").exists();

    let runtime_safe = protected(&runtime_arg, root, false)?;
    let runtime_file = File::open(&runtime_safe).map_err(|e| format!("open runtime: {e}"))?;
    let runtime_meta = runtime_file.metadata().map_err(|e| format!("stat runtime: {e}"))?;
    let (runtime_sha256, _runtime_len, runtime_magic4) =
        sha256_file_fd(&runtime_file, Some(512 * 1024 * 1024))?;
    let is_script = runtime_magic4[..2] == *b"#!";
    if require_signed && is_script {
        return Err("--require-signed requires a signed ELF runtime, not a #! wrapper script".into());
    }

    let elf_verifier = match &elf_verifier_arg {
        Some(p) => Some(protected(p, root, false)?),
        None if !is_script => Some(runtime_safe.clone()),
        None => std::env::var_os("WROS_VM")
            .map(PathBuf::from)
            .filter(|p| p.is_file())
            .map(|p| protected(&p, root, false))
            .transpose()?,
    };

    for (id, (digest, _)) in &exceptions {
        let matched = plan.processes.iter().any(|vm| {
            (&vm.id == id && &vm.digest == digest)
                || vm
                    .libraries
                    .ordered
                    .iter()
                    .any(|lib| id == &format!("{}/{}", vm.id, lib.namespace) && &lib.digest == digest)
        });
        if !matched {
            return Err(format!(
                "signature exception does not match a submitted VM/library and digest: {id:?}"
            ));
        }
    }
    for (id, (digest, _)) in &elf_exceptions {
        let matched = (id == "__runtime__" && digest == &runtime_sha256)
            || plan.drivers.iter().any(|drv| &drv.id == id && &drv.digest == digest);
        if !matched {
            return Err(format!(
                "ELF signature exception does not match runtime or a declared driver digest: {id:?}"
            ));
        }
    }

    let mut applied_elf_waivers: BTreeMap<String, (String, Signature)> = BTreeMap::new();
    let mut runtime_elf_verified = false;
    if let Some(rt_signer_arg) = &runtime_signer_arg {
        if is_script {
            return Err("--runtime-elf-signer requires an ELF runtime executable".into());
        }
        let rt_signer = protected(rt_signer_arg, root, false).map_err(incomplete)?;
        let verifier = elf_verifier
            .as_ref()
            .ok_or("missing --elf-verifier to verify runtime ELF signature").map_err(incomplete)?;
        let verdict = verify_elf_path(verifier, &rt_signer, "executable", &runtime_safe).map_err(incomplete)?;
        if verdict == Signature::Verified {
            runtime_elf_verified = true;
        } else if !require_signed
            && elf_exceptions
                .get("__runtime__")
                .is_some_and(|(d, k)| d == &runtime_sha256 && *k == verdict)
        {
            applied_elf_waivers.insert("__runtime__".into(), (runtime_sha256.clone(), verdict));
        } else {
            return Err(incomplete(format!("{verdict:?} runtime ELF signature rejected")));
        }
    }

    let mut driver_elfs_verified = 0usize;
    for drv in &plan.drivers {
        let drv_file = local_file(&bundle, &drv.file).map_err(incomplete)?;
        if let Some(signer_rel) = &drv.elf_signer {
            let signer = policy(&policies, signer_rel, root).map_err(incomplete)?;
            let verifier = elf_verifier
                .as_ref()
                .ok_or("missing --elf-verifier for declared driver ELF").map_err(incomplete)?;
            let verdict = crate::verification::verify_elf_stream(
                verifier,
                &signer,
                &drv.kind,
                drv_file,
                Some(&drv.digest),
            ).map_err(incomplete)?;
            if verdict == Signature::Verified {
                driver_elfs_verified += 1;
            } else if !require_signed
                && elf_exceptions
                    .get(&drv.id)
                    .is_some_and(|(d, k)| d == &drv.digest && *k == verdict)
            {
                applied_elf_waivers.insert(drv.id.clone(), (drv.digest.clone(), verdict));
            } else {
                return Err(incomplete(format!("{verdict:?} ELF signature rejected for driver {:?}", drv.id)));
            }
        } else {
            let (actual_digest, _, _) = sha256_file_fd(&drv_file, Some(512 * 1024 * 1024))?;
            if actual_digest != drv.digest {
                return Err(incomplete(format!(
                    "driver {:?} digest mismatch: got {actual_digest}, expected {}",
                    drv.id, drv.digest
                )));
            }
            if !require_signed
                && elf_exceptions
                    .get(&drv.id)
                    .is_some_and(|(d, k)| d == &drv.digest && *k == Signature::Unsigned)
            {
                applied_elf_waivers.insert(drv.id.clone(), (drv.digest.clone(), Signature::Unsigned));
            } else {
                return Err(incomplete(format!(
                    "SECURITY BLOCKED: driver {:?} requires elf-signer (or explicit --allow-unsigned-elf {}={} --confirm-security-warnings)",
                    drv.id, drv.id, drv.digest
                )));
            }
        }
    }

    println!(
        "INFO wros-deployer deploy {:?}; manifest sha256={}, runtime sha256={}, cgroup={}, max_risk={}/10",
        plan.id, graph.digest, runtime_sha256, cgroup.path, max_risk
    );

    let mut per_vm_rights: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
    let mut per_vm_warnings: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut runtime_check = Check {
        runtime: Some(runtime_safe.as_path()),
        bundle: root,
        features: None,
    };

    struct PreparedVm {
        id: String,
        engine: Engine,
        aot_policy: Option<&'static str>,
        wasm_sha256: String,
        main_frozen: FrozenFile,
        lib_frozens: Vec<(String, FrozenFile, Option<PathBuf>)>,
        imports_count: usize,
        rights: BTreeMap<String, bool>,
        policy_path: PathBuf,
        signed: bool,
        vm: crate::manifest::Process,
        permissions_count: usize,
        unassessed_count: usize,
        max_effective_risk: u8,
    }

    let mut prepared_vms = Vec::with_capacity(plan.processes.len());
    let mut applied_waivers = BTreeMap::new();

    for vm in &plan.processes {
        let file = local_file(&bundle, &vm.module).map_err(incomplete)?;
        let primary_policy = policy(&policies, &vm.policy, root).map_err(incomplete)?;
        let verifier = cosign_exe.as_ref().zip(scratch_dir.as_ref());

        let (main_frozen, signed) = if let Some((exe, scratch)) = verifier {
            let adm = admit_image(
                exe,
                scratch,
                root,
                file,
                &vm.digest,
                &primary_policy,
                vm.module_id.as_deref(),
            ).map_err(incomplete)?;
            if adm.signature == Signature::Verified {
                (adm.module, true)
            } else if exceptions
                .get(&vm.id)
                .is_some_and(|(d, k)| d == &vm.digest && *k == adm.signature)
            {
                applied_waivers.insert(vm.id.clone(), (vm.digest.clone(), adm.signature));
                (adm.module, false)
            } else {
                return Err(incomplete(format!("{:?} signature rejected for VM {:?}", adm.signature, vm.id)));
            }
        } else {
            let Some((dig, kind)) = exceptions.get(&vm.id) else {
                return Err(incomplete(format!(
                    "SECURITY BLOCKED: VM {:?} requires either --cosign verification or explicit --allow-unsigned {}={}",
                    vm.id, vm.id, vm.digest
                )));
            };
            if dig != &vm.digest || *kind != Signature::Unsigned {
                return Err(format!("invalid waiver for unsigned VM {:?}", vm.id));
            }
            applied_waivers.insert(vm.id.clone(), (vm.digest.clone(), *kind));
            (snapshot_for_review(file, &vm.digest).map_err(incomplete)?, false)
        };

        let effective_policy = if signed {
            let secondary = policy(
                &policies,
                vm.vm_policy
                    .as_ref()
                    .ok_or("signed deploy requires vm-policy").map_err(incomplete)?,
                root,
            ).map_err(incomplete)?;
            equivalent_vm_policy(&primary_policy, &secondary).map_err(incomplete)?;
            secondary
        } else {
            primary_policy
        };

        let imports = require_complete(inspect(&main_frozen.0).map_err(|e| format!("VM {:?}: {e}", vm.id))?)?;
        if let ImportAssessment::Complete { imports: ref list } = imports {
            for (ns, _) in list {
                if matches!(ns.as_str(), "uwvm_ros1_v1" | "uwvm_ros2_v1") {
                    return Err(LEGACY_ROS_BYPASS_REFUSED.into());
                }
            }
        }

        let mut lib_frozens = Vec::with_capacity(vm.libraries.ordered.len());
        let mut link_files = Vec::with_capacity(vm.libraries.ordered.len());
        for lib in &vm.libraries.ordered {
            let item = format!("{}/{}", vm.id, lib.namespace);
            let lib_file = local_file(&bundle, &lib.module).map_err(incomplete)?;
            let lib_primary = policy(&policies, &lib.policy, root).map_err(incomplete)?;
            let lib_sec = policy(&policies, &lib.vm_policy, root).map_err(incomplete)?;
            equivalent_vm_policy(&lib_primary, &lib_sec).map_err(incomplete)?;

            let (lib_frozen, lib_signed) = if let Some((exe, scratch)) = verifier {
                let adm = admit_image(
                    exe,
                    scratch,
                    root,
                    lib_file,
                    &lib.digest,
                    &lib_primary,
                    Some(&lib.module_id),
                ).map_err(incomplete)?;
                if adm.signature == Signature::Verified {
                    (adm.module, Some(lib_sec))
                } else if exceptions
                    .get(&item)
                    .is_some_and(|(d, k)| d == &lib.digest && *k == adm.signature)
                {
                    applied_waivers.insert(item.clone(), (lib.digest.clone(), adm.signature));
                    (adm.module, None)
                } else {
                    return Err(incomplete(format!("{:?} signature rejected for library {item:?}", adm.signature)));
                }
            } else {
                let Some((dig, kind)) = exceptions.get(&item) else {
                    return Err(incomplete(format!(
                        "SECURITY BLOCKED: Wasm library {item:?} requires --cosign or explicit --allow-unsigned {item}={}",
                        lib.digest
                    )));
                };
                if dig != &lib.digest || *kind != Signature::Unsigned {
                    return Err(format!("invalid waiver for unsigned library {item:?}"));
                }
                applied_waivers.insert(item.clone(), (lib.digest.clone(), *kind));
                (snapshot_for_review(lib_file, &lib.digest).map_err(incomplete)?, None)
            };

            let dup_fd = retained(lib_frozen.0.try_clone().map_err(|e| e.to_string())?)?;
            link_files.push(FrozenFile(dup_fd));
            lib_frozens.push((lib.namespace.clone(), lib_frozen, lib_signed));
        }

        crate::manifest::libraries::link(&main_frozen.0, &vm.libraries, &link_files)
            .map_err(|e| format!("STARTUP BLOCKED for VM {:?}: {e}", vm.id))?;

        let rights = match &vm.recommendations {
            Some(p) => {
                let rec_graph = documents.expand(p, Kind::Recommendations)?;
                recommendations(&rec_graph.xml)?
            }
            None => BTreeMap::new(),
        };
        for key in rights.keys() {
            if matches!(Permission::from_key(key), Some(Permission::LegacyRosAbi { .. })) {
                return Err(LEGACY_ROS_BYPASS_REFUSED.into());
            }
        }
        #[cfg(feature = "scenario-isolated")]
        crate::manifest::validate_communication_scope(&rights, false)?;
        validate_dds_grants_against_links(&vm.id, &rights, &plan.dds_links)?;

        let assessment = runtime_check.assess(&imports, &vm.libraries.requires, &rights)?;
        if !assessment.blocked.is_empty() {
            assessment.show(&vm.id, "one-click deploy");
            assessment.ensure_linkable(&vm.id)?;
        }
        per_vm_warnings.insert(vm.id.clone(), assessment.warnings.clone());
        per_vm_rights.insert(vm.id.clone(), rights.clone());

        let mut vm_max_risk = 0u8;
        let mut unassessed_count = 0usize;
        for (key, &enabled) in &rights {
            let risk = permission_risk(key);
            match risk {
                Risk::Unassessed(_) => {
                    unassessed_count += 1;
                }
                Risk::Scored(score, _) => {
                    if enabled {
                        vm_max_risk = vm_max_risk.max(score);
                        if score > max_risk {
                            return Err(format!(
                                "RISK GATE BLOCKED for VM {:?}: permission {:?} has risk {}/10 > --max-risk {}/10",
                                vm.id, key, score, max_risk
                            ));
                        }
                    }
                }
            }
        }
        if unassessed_count > 0 {
            return Err(format!(
                "AUDIT GATE BLOCKED for VM {:?}: {} unassessed permission(s)",
                vm.id, unassessed_count
            ));
        }
        for link in plan.dds_links.iter().filter(|l| l.vm == vm.id) {
            let link_score = dds_link_risk(link)
                .score()
                .ok_or("unassessed DDS link risk")?;
            vm_max_risk = vm_max_risk.max(link_score);
            if link_score > max_risk {
                return Err(format!(
                    "RISK GATE BLOCKED for VM {:?}: DDS link {:?} ({}) has risk {}/10 > --max-risk {}/10",
                    vm.id,
                    link.id,
                    link.security.label(),
                    link_score,
                    max_risk
                ));
            }
        }

        let imports_count = match &imports {
            ImportAssessment::Complete { imports } => imports.len(),
            ImportAssessment::Unassessed { .. } => 0,
        };

        prepared_vms.push(PreparedVm {
            id: vm.id.clone(),
            engine: vm.engine,
            aot_policy: vm.aot_policy,
            wasm_sha256: vm.digest.clone(),
            main_frozen,
            lib_frozens,
            imports_count,
            permissions_count: rights.len(),
            unassessed_count,
            max_effective_risk: vm_max_risk,
            rights,
            policy_path: effective_policy,
            signed,
            vm: vm.clone(),
        });
    }

    let mut sec_warnings = collect_security_warnings(
        &plan,
        &per_vm_rights,
        &per_vm_warnings,
        &applied_waivers,
    );
    append_elf_signature_warnings(&mut sec_warnings, &applied_elf_waivers);
    for w in &sec_warnings {
        eprintln!("{w}");
    }

    let mut stage = TempStage::new()?;
    let rt_open = File::open(&runtime_safe).map_err(|e| format!("reopen runtime: {e}"))?;
    let rt_after = rt_open.metadata().map_err(|e| format!("stat runtime before launch: {e}"))?;
    if runtime_meta.dev() != rt_after.dev()
        || runtime_meta.ino() != rt_after.ino()
        || runtime_meta.size() != rt_after.size()
        || runtime_meta.mtime() != rt_after.mtime()
        || runtime_meta.mtime_nsec() != rt_after.mtime_nsec()
        || runtime_meta.ctime() != rt_after.ctime()
        || runtime_meta.ctime_nsec() != rt_after.ctime_nsec()
    {
        return Err("runtime executable metadata changed before execution".into());
    }
    let retained_rt = retained(rt_open)?;
    let exe_fd = retained_rt.as_raw_fd();
    let skip_seccomp = under_cross_arch_qemu();
    let manifest_hash_bytes = parse_hex_32(&graph.digest)?;
    let runtime_hash_bytes = parse_hex_32(&runtime_sha256)?;
    let deployer_pid = std::process::id();
    let deployer_uid = unsafe { libc::getuid() };
    let deployer_gid = unsafe { libc::getgid() };
    let attest_flags = u32::from(require_signed) | 2u32;

    let mut vm_audits = Vec::with_capacity(prepared_vms.len());
    tx.activate()?;
    for (vm_idx, pvm) in prepared_vms.iter().enumerate() {
        let main_stage = stage.write_sealed_readonly(&format!("vm-{vm_idx}-main.wasm"), &pvm.main_frozen)?;
        let mut argv = vec![
            "--log-color".into(),
            "disable".into(),
            "--wasm-set-main-module-name".into(),
            pvm.id.clone(),
            pvm.engine.argument().into(),
            "--debug-permissions".into(),
            "none".into(),
            "--debug-dump-force".into(),
            "none".into(),
            "--enable-warning".into(),
            "wros_deployer_managed".into(),
            "--runtime-memtag-mode".into(),
            "sync".into(),
            "--runtime-memtag-action".into(),
            "crash".into(),
            "--ros-scene-create".into(),
            pvm.id.clone(),
            "--ros-scene-bind".into(),
            pvm.id.clone(),
            pvm.id.clone(),
        ];
        if pvm.engine == Engine::Aot {
            argv.extend([
                "--runtime-compile-threads".into(),
                "1".into(),
                "--runtime-llvm-jit-cache-path".into(),
                "disable".into(),
            ]);
            if let Some(policy_str) = pvm.aot_policy {
                argv.extend(["--runtime-llvm-jit-policy".into(), policy_str.into()]);
            }
        }
        for (alias, grant) in reviewed_grants(&pvm.rights)? {
            if grant.binding == "dds-link" {
                continue;
            }
            argv.extend([
                "--ros-scene-grant".into(),
                pvm.id.clone(),
                alias.into(),
                grant.kind.into(),
                grant.target.into(),
                grant.binding.into(),
                grant.operations.join(","),
            ]);
        }

        use crate::agibot as platform;
        for (namespace, codec, version) in [
            (platform::NAMESPACE, platform::CODEC, &pvm.vm.aimdk_version),
            (platform::AGILEX_NAMESPACE, platform::AGILEX_CODEC, &pvm.vm.agilex_version),
            (platform::BOOSTER_NAMESPACE, platform::BOOSTER_CODEC, &pvm.vm.booster_version),
            (platform::BOSTON_DYNAMICS_NAMESPACE, platform::BOSTON_DYNAMICS_CODEC, &pvm.vm.boston_dynamics_version),
            (platform::CLEARPATH_NAMESPACE, platform::CLEARPATH_CODEC, &pvm.vm.clearpath_version),
            (platform::DEEP_ROBOTICS_NAMESPACE, platform::DEEP_ROBOTICS_CODEC, &pvm.vm.deep_robotics_version),
            (platform::DOBOT_NAMESPACE, platform::DOBOT_CODEC, &pvm.vm.dobot_version),
            (platform::DOOSAN_NAMESPACE, platform::DOOSAN_CODEC, &pvm.vm.doosan_version),
            (platform::ELEPHANT_NAMESPACE, platform::ELEPHANT_CODEC, &pvm.vm.elephant_version),
            (platform::FANUC_NAMESPACE, platform::FANUC_CODEC, &pvm.vm.fanuc_version),
            (platform::FLEXIV_NAMESPACE, platform::FLEXIV_CODEC, &pvm.vm.flexiv_version),
            (platform::FOURIER_NAMESPACE, platform::FOURIER_CODEC, &pvm.vm.fourier_version),
            (platform::FRANKA_NAMESPACE, platform::FRANKA_CODEC, &pvm.vm.franka_version),
            (platform::HELLO_ROBOT_NAMESPACE, platform::HELLO_ROBOT_CODEC, &pvm.vm.hello_robot_version),
            (platform::KINOVA_NAMESPACE, platform::KINOVA_CODEC, &pvm.vm.kinova_version),
            (platform::KUKA_NAMESPACE, platform::KUKA_CODEC, &pvm.vm.kuka_version),
        ] {
            if let Some(version) = version {
                argv.extend([
                    "--ros-scene".into(),
                    pvm.id.clone(),
                    "platform_extension.version".into(),
                    namespace.into(),
                    version.clone(),
                ]);
            }
            if pvm.rights.get(codec) == Some(&true) {
                argv.extend([
                    "--ros-scene".into(),
                    pvm.id.clone(),
                    "platform_extension".into(),
                    namespace.into(),
                    "enable".into(),
                ]);
            }
        }
        for spec in platform::EXTRA_PLATFORMS {
            if let Some(version) = pvm.vm.extra_platform_versions.get(spec.id) {
                argv.extend([
                    "--ros-scene".into(),
                    pvm.id.clone(),
                    "platform_extension.version".into(),
                    spec.namespace.into(),
                    version.clone(),
                ]);
            }
            if pvm.rights.get(spec.codec) == Some(&true) {
                argv.extend([
                    "--ros-scene".into(),
                    pvm.id.clone(),
                    "platform_extension".into(),
                    spec.namespace.into(),
                    "enable".into(),
                ]);
            }
        }

        let mut clock_policy = false;
        for (name, &enabled) in &pvm.rights {
            let perm = Permission::from_key(name).ok_or("unknown reviewed permission")?;
            if matches!(perm, Permission::ClockInterface(_) | Permission::ClockGrant(_)) && !clock_policy {
                argv.extend([
                    "--wasip1-single-create".into(),
                    pvm.id.clone(),
                    "--wasip1-single-enable".into(),
                    pvm.id.clone(),
                ]);
                clock_policy = true;
            }
            let decision = if enabled { "allow" } else { "deny" };
            match perm {
                Permission::HideSelfReport | Permission::HideAbi => {
                    let iface = if perm == Permission::HideAbi { "abi" } else { crate::manifest::SELF_REPORT };
                    argv.extend(["--ros-scene-interface".into(), pvm.id.clone(), iface.into(), "hidden".into()]);
                }
                Permission::RosInterface(iname) => {
                    argv.extend(["--ros-scene-interface".into(), pvm.id.clone(), iname.into(), decision.into()]);
                }
                Permission::ClockInterface(cname) => {
                    argv.extend(["--wasip1-single-interface".into(), pvm.id.clone(), cname.into(), decision.into()]);
                }
                Permission::ClockGrant(cname) => {
                    let opt = if enabled { "--wasip1-single-grant" } else { "--wasip1-single-deny" };
                    argv.extend([opt.into(), pvm.id.clone(), cname.into()]);
                }
                Permission::SelfReport(sel) if !enabled => {
                    argv.extend(["--ros-scene".into(), pvm.id.clone(), "permission.report".into(), sel.into(), "deny".into()]);
                }
                _ => {}
            }
        }

        if pvm.signed {
            argv.extend([
                "--secure".into(),
                if pvm.vm.module_id.is_some() { "named-module" } else { "module" }.into(),
                main_stage.display().to_string(),
                pvm.policy_path.display().to_string(),
            ]);
            if let Some(mid) = &pvm.vm.module_id {
                argv.push(mid.clone());
            }
        }

        for (lib_idx, ((ns, frozen_lib, lib_policy), lib_meta)) in pvm
            .lib_frozens
            .iter()
            .zip(&pvm.vm.libraries.ordered)
            .enumerate()
        {
            let lib_stage = stage.write_sealed_readonly(&format!("vm-{vm_idx}-lib-{lib_idx}.wasm"), frozen_lib)?;
            let lib_path_str = lib_stage.display().to_string();
            if let Some(sec_pol) = lib_policy {
                argv.extend([
                    "--secure".into(),
                    "named-module".into(),
                    lib_path_str.clone(),
                    sec_pol.display().to_string(),
                    lib_meta.module_id.clone(),
                ]);
            }
            argv.extend([
                "--wasm-preload-library".into(),
                lib_path_str,
                ns.clone(),
                "--ros-scene-bind".into(),
                pvm.id.clone(),
                ns.clone(),
            ]);
        }

        let wasm_hash_bytes = parse_hex_32(&pvm.wasm_sha256)?;
        let attestation_file = create_sealed_attestation(
            attest_flags,
            deployer_pid,
            deployer_uid,
            deployer_gid,
            &pvm.id,
            &manifest_hash_bytes,
            &wasm_hash_bytes,
            &runtime_hash_bytes,
        )?;
        let attestation_fd = attestation_file.as_raw_fd();
        argv.extend([
            "--require-deployer-attestation".into(),
            "--ros-scene-deployer-attestation".into(),
            pvm.id.clone(),
            attestation_fd.to_string(),
            graph.digest.clone(),
            pvm.wasm_sha256.clone(),
        ]);

        argv.extend(["--run".into(), main_stage.display().to_string()]);

        let mut cmd = Command::new(format!("/proc/self/fd/{exe_fd}"));
        cmd.args(&argv)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        unsafe {
            cmd.pre_exec(move || {
                let fail = || io::Error::last_os_error();
                let core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                let files = libc::rlimit { rlim_cur: 256, rlim_max: 256 };
                if libc::setrlimit(libc::RLIMIT_CORE, &core) != 0
                    || libc::setrlimit(libc::RLIMIT_NOFILE, &files) != 0
                    || libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0) != 0
                    || libc::getppid() as u32 != deployer_pid
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                    || libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) != 0
                    || libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) != 0
                    || libc::fcntl(attestation_fd, libc::F_SETFD, 0) != 0
                {
                    return Err(fail());
                }
                if is_script && libc::fcntl(exe_fd, libc::F_SETFD, 0) != 0 {
                    return Err(fail());
                }
                if !skip_seccomp {
                    restrict_workload(Role::Vm)?;
                }
                Ok(())
            });
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to launch hardened VM {:?}: {e}", pvm.id))?;
        drop(attestation_file);
        if vm_idx + 1 == prepared_vms.len() {
            if let Err(error) = tx.observe() {
                child.kill().and_then(|_| child.wait())
                    .map_err(|cleanup| format!("{error}, VM cleanup failed: {cleanup}"))?;
                return Err(error);
            }
        }
        let output = child.wait_with_output().map_err(|e| format!("observe VM {:?}: {e}", pvm.id))?;
        let stderr_str = String::from_utf8_lossy(&output.stderr);
        let raw_warning_absent = !stderr_str.contains("uwvm: [warning]");
        if !raw_warning_absent {
            return Err(format!(
                "POLICY VIOLATION: raw uwvm: [warning] emitted by VM {:?}:\n{stderr_str}",
                pvm.id
            ));
        }
        if !output.status.success() {
            return Err(format!(
                "VM {:?} exited with status {:?}\nSTDERR:\n{}",
                pvm.id,
                output.status.code(),
                stderr_str
            ));
        }
        let exit_code = output.status.code().unwrap_or(0);
        println!(
            "INFO One-click deployed VM {:?} exited {} (seccomp={}, raw_uwvm_warning_absent={}, max_risk={}/{})",
            pvm.id, exit_code, !skip_seccomp, raw_warning_absent, pvm.max_effective_risk, max_risk
        );
        vm_audits.push(VmAuditRecord {
            id: pvm.id.clone(),
            engine: match pvm.engine {
                Engine::Aot => "aot",
                Engine::Interpreter => "interpreter",
            },
            wasm_sha256: pvm.wasm_sha256.clone(),
            imports_count: pvm.imports_count,
            libraries_count: pvm.lib_frozens.len(),
            permissions_count: pvm.permissions_count,
            unassessed_count: pvm.unassessed_count,
            max_effective_risk: pvm.max_effective_risk,
            exit_code,
            seccomp_enforced: !skip_seccomp,
            raw_uwvm_warning_absent: raw_warning_absent,
        });
    }

    let mut dds_receipts = Vec::new();
    if let Some(payload) = &dds_payload {
        for link in &plan.dds_links {
            let rec = exchange_over_link(link, payload, Duration::from_millis(dds_timeout_ms))?;
            println!(
                "INFO DDS link {:?} exchanged RTPS 2.5 tx={}B rx={}B with {} (domain {}, mode={})",
                rec.link_id, rec.tx_bytes, rec.rx_bytes, rec.peer_addr, rec.domain_id, rec.security_mode
            );
            dds_receipts.push(rec);
        }
    }

    if let Some(audit_path) = &audit_output {
        emit_audit_json(
            audit_path,
            &plan,
            &graph.digest,
            &runtime_sha256,
            require_signed,
            runtime_elf_verified,
            driver_elfs_verified,
            &cgroup,
            max_risk,
            dev_shm_present,
            run_shm_present,
            &vm_audits,
            &sec_warnings,
            &dds_receipts,
        )?;
    }

    Ok(format!(
        "PASS wros-deployer deploy {:?}: {} VM(s), {} DDS link(s), {} security warning(s), zero ROS1/ROS2 bypass",
        plan.id,
        vm_audits.len(),
        plan.dds_links.len(),
        sec_warnings.len()
    ))
}
