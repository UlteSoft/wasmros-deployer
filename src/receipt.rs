//! Optional machine observations on a private caller-owned pipe. Observations
//! do not grant authority; a supported `running` event proves a main-guest
//! WASI call, not business readiness or health.
use crate::manifest::Result;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::FileExt;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Module { pub role: String, pub name: String, pub sha256: String }
fn digest(value: &str) -> bool { value.len() == 64 && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
fn name(value: &str) -> bool { !value.is_empty() && value.len() <= 128 && value.as_bytes()[0].is_ascii_alphanumeric()
    && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) }
fn uuid(value: &str) -> bool { value.len() == 36 && value.bytes().enumerate().all(|(i, b)|
    if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_digit() || (b'a'..=b'f').contains(&b) }) }
pub fn parse_module(value: &str) -> Result<Module> {
    let (key, sha256) = value.split_once('=').ok_or("invalid receipt module")?;
    let (role, name) = key.split_once(':').ok_or("invalid receipt module")?;
    if !matches!(role, "main" | "library") || !self::name(name) || !digest(sha256) { return Err("invalid receipt module".into()); }
    Ok(Module { role: role.into(), name: name.into(), sha256: sha256.into() })
}
/// Hash the sealed admission file without changing its shared file offset.
pub fn hash_frozen(file: &File) -> Result<String> {
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > crate::manifest::libraries::MAX_IMAGE_BYTES { return Err("invalid admitted receipt image".into()); }
    let mut hash = Sha256::new(); let mut offset = 0u64; let mut buffer = [0u8; 32768];
    while offset < metadata.len() {
        let n = file.read_at(&mut buffer, offset).map_err(|e| e.to_string())?;
        if n == 0 { return Err("truncated admitted receipt image".into()); }
        hash.update(&buffer[..n]); offset += n as u64;
    }
    Ok(format!("{:x}", hash.finalize()))
}
pub fn policy_digest(binding: &str, approved: &BTreeMap<String, crate::state::Entry>) -> String {
    let mut hash = Sha256::new();
    let mut add = |bytes: &[u8]| { hash.update((bytes.len() as u64).to_le_bytes()); hash.update(bytes); };
    add(b"wros local effective deployment policy v1"); add(binding.as_bytes());
    add(&(approved.len() as u64).to_le_bytes());
    for (id, entry) in approved {
        add(id.as_bytes());
        add(&(entry.rights.len() as u64).to_le_bytes());
        for (permission, allowed) in &entry.rights { add(permission.as_bytes()); add(&[u8::from(*allowed)]); }
        add(format!("{:?}", entry.waiver).as_bytes());
        add(&(entry.library_waivers.len() as u64).to_le_bytes());
        for (library, waiver) in &entry.library_waivers { add(library.as_bytes()); add(format!("{waiver:?}").as_bytes()); }
    }
    format!("{:x}", hash.finalize())
}
pub struct Receipt {
    sink: File, socket: bool, operation: String, bundle: String, expected: Vec<Module>, expected_policy: String, observed: Vec<Module>,
    deployment: Option<String>, binding: Option<String>, policy: Option<String>, permissions: Vec<(String, String, bool)>,
    planned: Vec<(String, String, bool, Option<bool>)>, sequence: u64, phase: Option<&'static str>,
}
impl Receipt {
    pub fn new(fd: RawFd, operation: &str, bundle: &str, expected_policy: &str, expected: Vec<Module>) -> Result<Self> {
        if fd < 3 || !uuid(operation) || !digest(bundle) || !digest(expected_policy) || expected.is_empty() || expected.len() > 8
            || expected.iter().filter(|m| m.role == "main").count() != 1
            || expected[0].role != "main" || expected.iter().skip(1).any(|m| m.role != "library")
            || expected.iter().any(|m| !matches!(m.role.as_str(), "main" | "library") || !name(&m.name) || !digest(&m.sha256)) { return Err("invalid receipt handoff".into()); }
        let names: BTreeSet<_> = expected.iter().map(|m| &m.name).collect();
        if names.len() != expected.len() { return Err("duplicate receipt module".into()); }
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fstat(fd, &mut stat) } != 0 { return Err("invalid receipt descriptor".into()); }
        let socket = stat.st_mode & libc::S_IFMT == libc::S_IFSOCK;
        if socket {
            if flags & libc::O_ACCMODE != libc::O_RDWR || !connected_unix_stream(fd) { return Err("receipt socket must be a connected local stream".into()); }
        } else if flags & libc::O_ACCMODE != libc::O_WRONLY || stat.st_mode & libc::S_IFMT != libc::S_IFIFO {
            return Err("receipt descriptor must be a writable private pipe or local socket".into());
        }
        let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if copy < 0 { return Err(std::io::Error::last_os_error().to_string()); }
        let sink = unsafe { File::from_raw_fd(copy) };
        if unsafe { libc::fcntl(copy, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err("cannot protect receipt descriptor".into());
        }
        Ok(Self { sink, socket, operation: operation.into(), bundle: bundle.into(), expected_policy: expected_policy.into(), expected, observed: Vec::new(),
            deployment: None, binding: None, policy: None, permissions: Vec::new(), planned: Vec::new(), sequence: 0, phase: None })
    }
    pub fn admitted(&mut self, deployment: &str, binding: &str, observed: Vec<Module>) -> Result<()> {
        if !name(deployment) || !digest(binding) { return Err("invalid receipt scope".into()); }
        if observed != self.expected { return Err("frozen modules differ from receipt handoff".into()); }
        self.deployment = Some(deployment.into()); self.binding = Some(binding.into()); self.observed = observed; Ok(())
    }
    pub fn effective_policy(&mut self, value: String, approved: &BTreeMap<String, crate::state::Entry>) -> Result<()> {
        if !digest(&value) || self.binding.is_none() || value != self.expected_policy { return Err("effective local policy differs from receipt handoff".into()); }
        self.permissions = approved.iter().flat_map(|(vm, entry)| entry.rights.iter().map(move |(permission, allowed)| (vm.clone(), permission.clone(), *allowed))).collect();
        self.policy = Some(value); Ok(())
    }
    pub fn main_sha256(&self, name: &str) -> Option<&str> {
        self.observed.first().filter(|item| item.role == "main" && item.name == name).map(|item| item.sha256.as_str())
    }
    /// Recommendations are proposals only; a missing prior decision is not an approval.
    pub fn permission_plan(&mut self, rows: Vec<(String, String, bool, Option<bool>)>) -> Result<()> {
        if self.binding.is_none() || self.phase.is_some() || rows.len() > 256 ||
            rows.iter().any(|(vm, permission, _, _)| !name(vm) || permission.is_empty() || permission.chars().count() > 2048) {
            return Err("invalid receipt permission plan".into());
        }
        self.planned = rows; Ok(())
    }
    fn write_record(&mut self, phase: &str, permission: Option<usize>, deadline: std::time::Instant) -> Result<()> {
        self.sequence = self.sequence.checked_add(1).ok_or("receipt sequence exhausted")?;
        let modules = self.observed.iter().map(|m| format!("{{\"role\":{},\"name\":{},\"sha256\":{}}}", json(&m.role), json(&m.name), json(&m.sha256))).collect::<Vec<_>>().join(",");
        let optional = |v: &Option<String>| v.as_ref().map_or_else(|| "null".into(), |s| json(s));
        let plan = matches!(phase, "awaiting_approval" | "permission_plan");
        let decision = permission.map_or_else(|| "null".into(), |i| {
            if plan {
                let (vm, permission, allowed, previous) = &self.planned[i];
                let previous = previous.map_or_else(|| "null".into(), |value| value.to_string());
                format!("{{\"vm\":{},\"name\":{},\"allowed\":{allowed},\"previous_allowed\":{previous}}}", json(vm), json(permission))
            } else {
                let (vm, permission, allowed) = &self.permissions[i];
                format!("{{\"vm\":{},\"name\":{},\"allowed\":{allowed}}}", json(vm), json(permission))
            }
        });
        let permission_count = if plan { self.planned.len() } else { self.permissions.len() };
        let index = permission.map_or_else(|| "null".into(), |i| i.to_string());
        let record = format!("{{\"version\":1,\"kind\":\"wros-deployment-observation\",\"operation_id\":{},\"bundle_digest\":{},\"sequence\":{},\"phase\":{},\"deployment\":{},\"review_binding_sha256\":{},\"policy_sha256\":{},\"modules\":[{}],\"permission_count\":{},\"permission_index\":{},\"permission\":{}}}\n",
            json(&self.operation), json(&self.bundle), self.sequence, json(phase), optional(&self.deployment), optional(&self.binding), optional(&self.policy), modules, permission_count, index, decision);
        if record.len() > 4096 { return Err("receipt exceeds atomic pipe limit".into()); }
        let mut offset = 0;
        loop {
            match send(self.sink.as_raw_fd(), &record.as_bytes()[offset..], self.socket) {
                Ok(0) => return Err("receipt delivery failed".into()),
                Ok(count) => { offset += count; if offset == record.len() { return Ok(()); } },
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < deadline => {
                    let mut pollfd = libc::pollfd { fd: self.sink.as_raw_fd(), events: libc::POLLOUT, revents: 0 };
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now()).as_millis().min(2000) as i32;
                    if unsafe { libc::poll(&mut pollfd, 1, remaining) } < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted { return Err("receipt delivery failed".into()); }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted && std::time::Instant::now() < deadline => {},
                Err(_) => return Err("receipt delivery failed".into()),
            }
            if std::time::Instant::now() >= deadline { return Err("receipt delivery timed out".into()); }
        }
    }
    pub fn emit(&mut self, phase: &'static str) -> Result<()> {
        let transition = matches!((self.phase, phase),
            (None, "awaiting_approval" | "verified" | "failed_recoverable") |
            (Some("awaiting_approval" | "verified"), "approved" | "deploying" | "not_started" | "failed_recoverable") |
            (Some("deploying"), "running" | "stopped" | "failed_recoverable") |
            (Some("running"), "stopped"));
        if !transition
            || (phase != "failed_recoverable" && self.binding.is_none())
            || (matches!(phase, "approved" | "deploying" | "running" | "stopped") && self.policy.is_none()) { return Err("invalid receipt transition".into()); }
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        if matches!(phase, "approved" | "deploying") { for i in 0..self.permissions.len() { self.write_record("permission", Some(i), deadline)?; } }
        self.write_record(phase, None, deadline)?;
        if phase == "awaiting_approval" { for i in 0..self.planned.len() { self.write_record("permission_plan", Some(i), deadline)?; } }
        self.phase = Some(phase);
        Ok(())
    }
    /// Once startup was attempted, the caller must reconcile the supervisor's
    /// cleanup rather than infer a terminal outcome from an error or lost pipe.
    pub fn fail_before_start(&mut self) -> Result<bool> {
        if matches!(self.phase, None | Some("awaiting_approval" | "verified")) {
            self.emit("failed_recoverable")?; return Ok(true);
        }
        Ok(false)
    }
}
fn connected_unix_stream(fd: RawFd) -> bool {
    unsafe {
        let mut local: libc::sockaddr_storage = std::mem::zeroed();
        let mut peer: libc::sockaddr_storage = std::mem::zeroed();
        let mut local_len = std::mem::size_of_val(&local) as libc::socklen_t;
        let mut peer_len = std::mem::size_of_val(&peer) as libc::socklen_t;
        let mut kind: libc::c_int = 0; let mut kind_len = std::mem::size_of_val(&kind) as libc::socklen_t;
        libc::getsockname(fd, (&mut local as *mut libc::sockaddr_storage).cast(), &mut local_len) == 0
            && libc::getpeername(fd, (&mut peer as *mut libc::sockaddr_storage).cast(), &mut peer_len) == 0
            && local.ss_family as i32 == libc::AF_UNIX && peer.ss_family as i32 == libc::AF_UNIX
            && libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, (&mut kind as *mut libc::c_int).cast(), &mut kind_len) == 0
            && kind == libc::SOCK_STREAM
    }
}
fn send(fd: RawFd, bytes: &[u8], socket: bool) -> std::io::Result<usize> {
    unsafe {
        if socket {
            let n = libc::send(fd, bytes.as_ptr().cast(), bytes.len(), libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT);
            return if n < 0 { Err(std::io::Error::last_os_error()) } else { Ok(n as usize) };
        }
        // A broken FIFO must be reported rather than killing the supervisor.
        let mut blocked: libc::sigset_t = std::mem::zeroed(); let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut blocked); libc::sigaddset(&mut blocked, libc::SIGPIPE);
        let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut old);
        if rc != 0 { return Err(std::io::Error::from_raw_os_error(rc)); }
        let mut pending: libc::sigset_t = std::mem::zeroed();
        let was_pending = libc::sigpending(&mut pending) == 0 && libc::sigismember(&pending, libc::SIGPIPE) == 1;
        let n = libc::write(fd, bytes.as_ptr().cast(), bytes.len());
        let error = if n < 0 { Some(std::io::Error::last_os_error()) } else { None };
        if !was_pending && error.as_ref().and_then(|e| e.raw_os_error()) == Some(libc::EPIPE) {
            let timeout = libc::timespec { tv_sec: 0, tv_nsec: 0 }; libc::sigtimedwait(&blocked, std::ptr::null_mut(), &timeout);
        }
        let restore = libc::pthread_sigmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
        if restore != 0 { return Err(std::io::Error::from_raw_os_error(restore)); }
        match error { Some(e) => Err(e), None => Ok(n as usize) }
    }
}
fn json(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() { match ch { '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
        c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)), c => out.push(c) } }
    out.push('"'); out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn handoff_checks_frozen_bytes_and_terminal_events() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        let frozen = crate::verification::FrozenFile::copy(File::open(path).unwrap(), 65536, None).unwrap();
        let actual = hash_frozen(&frozen.0).unwrap(); assert_eq!(actual, format!("{:x}", Sha256::digest(std::fs::read(path).unwrap())));
        let (reader, writer) = std::io::pipe().unwrap();
        let expected = parse_module(&format!("main:app={actual}")).unwrap();
        let mut receipt = Receipt::new(writer.as_raw_fd(), "01234567-89ab-4cde-8fab-0123456789ab", &"f".repeat(64), &"c".repeat(64), vec![expected.clone()]).unwrap();
        assert!(receipt.admitted("app", &"b".repeat(64), vec![Module { sha256: "0".repeat(64), ..expected.clone() }]).is_err());
        receipt.admitted("app", &"b".repeat(64), vec![expected]).unwrap();
        assert_eq!(receipt.main_sha256("app"), Some(actual.as_str())); assert!(receipt.main_sha256("other").is_none());
        receipt.emit("awaiting_approval").unwrap();
        let approved = BTreeMap::from([("app".into(), crate::state::Entry::reviewed(BTreeMap::from([("clock.read".into(), true)]), None))]);
        assert!(receipt.emit("stopped").is_err()); assert!(receipt.effective_policy("d".repeat(64), &approved).is_err()); receipt.effective_policy("c".repeat(64), &approved).unwrap();
        receipt.emit("deploying").unwrap(); assert!(!receipt.fail_before_start().unwrap());
        receipt.emit("running").unwrap(); assert!(receipt.emit("running").is_err()); receipt.emit("stopped").unwrap(); assert!(receipt.emit("deploying").is_err());
        drop(receipt); drop(writer); let mut bytes = String::new(); use std::io::Read; let mut reader = reader; reader.read_to_string(&mut bytes).unwrap();
        assert_eq!(bytes.lines().count(), 5); assert!(bytes.contains("\"phase\":\"stopped\""));
        assert!(bytes.contains("\"permission\":{\"vm\":\"app\",\"name\":\"clock.read\",\"allowed\":true}"));
    }
    #[test]
    fn handoff_requires_the_exact_preload_order() {
        let (_reader, writer) = std::io::pipe().unwrap();
        let modules = ["main:app", "library:one", "library:two"].map(|name| parse_module(&format!("{name}={}", "a".repeat(64))).unwrap()).to_vec();
        let mut receipt = Receipt::new(writer.as_raw_fd(), "01234567-89ab-4cde-8fab-0123456789ab", &"f".repeat(64), &"c".repeat(64), modules.clone()).unwrap();
        assert!(receipt.admitted("app", &"b".repeat(64), vec![modules[0].clone(), modules[2].clone(), modules[1].clone()]).is_err());
        assert!(receipt.admitted("app", &"b".repeat(64), modules).is_ok());
    }
    #[test]
    fn permission_plan_is_distinct_from_effective_authority() {
        let (reader, writer) = std::io::pipe().unwrap();
        let module = parse_module(&format!("main:app={}", "a".repeat(64))).unwrap();
        let mut receipt = Receipt::new(writer.as_raw_fd(), "01234567-89ab-4cde-8fab-0123456789ab", &"f".repeat(64), &"c".repeat(64), vec![module.clone()]).unwrap();
        receipt.admitted("app", &"b".repeat(64), vec![module]).unwrap();
        receipt.permission_plan(vec![("app".into(), "clock.read".into(), true, Some(false))]).unwrap();
        receipt.emit("awaiting_approval").unwrap(); receipt.emit("failed_recoverable").unwrap();
        drop(receipt); drop(writer); let mut text = String::new(); use std::io::Read; let mut reader = reader; reader.read_to_string(&mut text).unwrap();
        let lines = text.lines().collect::<Vec<_>>(); assert_eq!(lines.len(), 3);
        assert!(lines[0].contains("\"permission_count\":1"));
        assert!(lines[1].contains("\"phase\":\"permission_plan\""));
        assert!(lines[1].contains("\"allowed\":true,\"previous_allowed\":false"));
        assert!(lines[1].contains("\"policy_sha256\":null"));
    }
    #[test]
    fn connected_unix_socket_is_accepted_and_peer_loss_is_reported() {
        let (reader, writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let module = parse_module(&format!("main:app={}", "a".repeat(64))).unwrap();
        let mut receipt = Receipt::new(writer.as_raw_fd(), "01234567-89ab-4cde-8fab-0123456789ab", &"f".repeat(64), &"c".repeat(64), vec![module.clone()]).unwrap();
        receipt.admitted("app", &"b".repeat(64), vec![module]).unwrap(); receipt.emit("awaiting_approval").unwrap();
        drop(reader); assert!(receipt.emit("failed_recoverable").is_err());
    }
    #[test]
    fn network_socket_is_not_a_receipt_channel() {
        use std::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let sender = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_peer, _) = listener.accept().unwrap();
        let module = parse_module(&format!("main:app={}", "a".repeat(64))).unwrap();
        assert!(Receipt::new(sender.as_raw_fd(), "01234567-89ab-4cde-8fab-0123456789ab", &"f".repeat(64), &"c".repeat(64), vec![module]).is_err());
    }
}
