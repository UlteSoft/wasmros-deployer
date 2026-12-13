//! Bounded correlation of the two authenticated native scene audit streams.
//! The caller must obtain each frame from its own SO_PASSCRED socket and pin
//! its sender to the launched runtime or worker before calling `ingest`.
use crate::manifest::Result;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};
use sha2::{Digest, Sha256};

const SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_FRAMES: u64 = 100_000;
const MAX_PENDING: usize = 1_024;
const TOPICS: &[&str] = &[
    "/wros/test/ready/challenge", "/wros/test/ready/ack", "/wros/test/challenge", "/wros/test/ack",
    "/wros/test/goal", "/wros/test/position", "/wros/test/cmd_vel",
    "/wasmros_qualification/control", "/wasmros_qualification/challenge",
];

/// One socket is used for each source; sharing an endpoint would allow a
/// workload to impersonate a different source in the correlation protocol.
pub(crate) struct Channel { reader: File }
pub(crate) enum Packet { Data(Vec<u8>), Pending, Closed }
impl Channel {
    pub(crate) fn pair() -> Result<(Self, File)> {
        let mut descriptors = [-1; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0, descriptors.as_mut_ptr()) } != 0 {
            return Err("simulation scene audit socket unavailable".into());
        }
        let [reader, writer] = descriptors.map(|fd| unsafe { File::from_raw_fd(fd) });
        let yes: i32 = 1;
        if unsafe { libc::setsockopt(reader.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED,
            (&yes as *const i32).cast(), std::mem::size_of_val(&yes) as _) } != 0 {
            return Err("simulation scene audit credentials unavailable".into());
        }
        Ok((Self { reader: crate::supervisor::retained(reader)? }, crate::supervisor::retained(writer)?))
    }

    /// Retain the child without reaping until EOF. A dead, unreaped child still
    /// reserves its PID, so its final credential-tagged packets can be drained
    /// without accepting a later process with the same numeric PID.
    pub(crate) fn receive(&self, pidfd: &File, pid: u32, uid: u32, gid: u32) -> Result<Packet> {
        let pinned = || {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let result = unsafe { libc::waitid(libc::P_PIDFD, pidfd.as_raw_fd() as libc::id_t, &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) };
            result == 0 && matches!(unsafe { info.si_pid() }, 0) || result == 0 && unsafe { info.si_pid() } == pid as i32
        };
        if !pinned() { return Err("simulation scene audit sender is no longer pinned".into()); }
        let mut bytes = [0u8; 2048]; let mut control = [0usize; 1152 / std::mem::size_of::<usize>()];
        let mut vector = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut vector; message.msg_iovlen = 1; message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        let count = unsafe { libc::recvmsg(self.reader.as_raw_fd(), &mut message, libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC | libc::MSG_TRUNC) };
        if count < 0 {
            let error = std::io::Error::last_os_error();
            return if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) { Ok(Packet::Pending) }
                else { Err("simulation scene audit receive failed".into()) };
        }
        let mut credentials = 0; let mut bad = message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
        unsafe {
            let mut item = libc::CMSG_FIRSTHDR(&message);
            while !item.is_null() {
                if ((*item).cmsg_len as usize) < libc::CMSG_LEN(0) as usize { bad = true; break; }
                if (*item).cmsg_level == libc::SOL_SOCKET && (*item).cmsg_type == libc::SCM_RIGHTS {
                    let n = ((*item).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / std::mem::size_of::<i32>();
                    for i in 0..n { libc::close(std::ptr::read_unaligned(libc::CMSG_DATA(item).cast::<i32>().add(i))); }
                    bad = true;
                } else if (*item).cmsg_level == libc::SOL_SOCKET && (*item).cmsg_type == libc::SCM_CREDENTIALS &&
                    (*item).cmsg_len as usize == libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as usize {
                    let peer = std::ptr::read_unaligned(libc::CMSG_DATA(item).cast::<libc::ucred>()); credentials += 1;
                    bad |= peer.pid != pid as i32 || peer.uid != uid || peer.gid != gid;
                } else { bad = true; }
                item = libc::CMSG_NXTHDR(&message, item);
            }
        }
        if count == 0 {
            if bad || credentials != 0 { return Err("empty simulation audit packet rejected".into()); }
            return if pinned() { Ok(Packet::Closed) } else { Err("simulation scene audit sender is no longer pinned".into()) };
        }
        if bad || credentials != 1 || count as usize > bytes.len() || !pinned() {
            return Err("simulation scene audit sender or packet rejected".into());
        }
        Ok(Packet::Data(bytes[..count as usize].to_vec()))
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Source { Runtime, Worker }

#[derive(Clone, Debug, PartialEq, Eq)]
struct Operation { action: String, topic: String, result: String, payload: Option<String> }
struct Frame {
    operation: Operation, event_sequence: u64, observed_ns: u64,
    rpc: Option<(u64, u64)>, denied_before_dispatch: bool,
}

#[derive(Default)]
struct SourceState { next: u64, last_ns: u64, last_rpc: Option<(u64, u64)> }
#[derive(Default)]
struct Pair { runtime: Option<(Operation, u64)>, worker: Option<(Operation, u64)> }
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Aggregate {
    pub topic: String, pub action: String, pub result: String, pub count: u64,
    pub first_ns: u64, pub last_ns: u64, pub first_payload: Option<String>, pub last_payload: Option<String>,
    pub payload_chain: Option<[u8; 32]>,
}

pub(crate) struct Operations {
    session: String, active_ns: u64, runtime: SourceState, worker: SourceState,
    pending: BTreeMap<(u64, u64), Pair>, completed: BTreeSet<(u64, u64)>, worker_order: VecDeque<(u64, u64)>,
    aggregates: BTreeMap<(String, String, String), Aggregate>, failed: bool,
}
impl Operations {
    pub(crate) fn new(session: &str, active_ns: u64) -> Result<Self> {
        if !hex(session, 32) || session.bytes().all(|c| c == b'0') || active_ns == 0 { return Err("invalid simulation scene session".into()); }
        Ok(Self { session: session.into(), active_ns, runtime: SourceState::default(), worker: SourceState::default(),
            pending: BTreeMap::new(), completed: BTreeSet::new(), worker_order: VecDeque::new(), aggregates: BTreeMap::new(), failed: false })
    }
    pub(crate) fn ingest(&mut self, source: Source, bytes: &[u8], now_ns: u64) -> Result<()> {
        if self.failed { return Err("simulation scene audit already failed".into()); }
        let result = self.ingest_frame(source, bytes, now_ns);
        if result.is_err() { self.failed = true; }
        result
    }
    fn ingest_frame(&mut self, source: Source, bytes: &[u8], now_ns: u64) -> Result<()> {
        let frame = parse(bytes, &self.session)?;
        let state = match source { Source::Runtime => &mut self.runtime, Source::Worker => &mut self.worker };
        if frame.event_sequence != state.next + 1 || frame.event_sequence > MAX_FRAMES ||
            frame.observed_ns < self.active_ns || frame.observed_ns < state.last_ns || frame.observed_ns > now_ns {
            return Err("invalid simulation scene audit order or time".into());
        }
        if let Some(rpc) = frame.rpc {
            if matches!(source, Source::Worker) && state.last_rpc.is_some_and(|last| rpc <= last) || self.completed.contains(&rpc) {
                return Err("repeated or reordered simulation scene RPC".into());
            }
            state.last_rpc = Some(rpc);
        }
        state.next = frame.event_sequence;
        state.last_ns = frame.observed_ns;
        if frame.denied_before_dispatch {
            if !matches!(source, Source::Runtime) { return Err("worker cannot attest runtime authority denial".into()); }
            return self.record(frame.operation, frame.observed_ns);
        }
        let rpc = frame.rpc.ok_or("simulation scene RPC identity missing")?;
        if !self.pending.contains_key(&rpc) && self.pending.len() >= MAX_PENDING {
            return Err("simulation scene audit exceeds pending limit".into());
        }
        let pair = self.pending.entry(rpc).or_default();
        let place = match source { Source::Runtime => &mut pair.runtime, Source::Worker => &mut pair.worker };
        if place.replace((frame.operation, frame.observed_ns)).is_some() { return Err("duplicate simulation scene completion".into()); }
        if matches!(source, Source::Worker) { self.worker_order.push_back(rpc); }
        while let Some(&rpc) = self.worker_order.front() {
            let Some(pair) = self.pending.get(&rpc) else { return Err("simulation scene audit disappeared".into()); };
            if pair.runtime.is_none() || pair.worker.is_none() { break; }
            let pair = self.pending.remove(&rpc).ok_or("simulation scene audit disappeared")?;
            self.worker_order.pop_front();
            let (runtime, runtime_ns) = pair.runtime.unwrap(); let (worker, worker_ns) = pair.worker.unwrap();
            if runtime != worker { return Err("simulation scene audit sources disagree".into()); }
            self.completed.insert(rpc);
            self.record(runtime, runtime_ns.max(worker_ns))?;
        }
        Ok(())
    }
    fn record(&mut self, operation: Operation, observed_ns: u64) -> Result<()> {
        let key = (operation.topic.clone(), operation.action.clone(), operation.result.clone());
        let value = self.aggregates.entry(key).or_insert_with(|| Aggregate { topic: operation.topic.clone(),
            action: operation.action.clone(), result: operation.result.clone(), count: 0, first_ns: observed_ns,
            last_ns: observed_ns, first_payload: operation.payload.clone(), last_payload: operation.payload.clone(), payload_chain: None });
        value.count = value.count.checked_add(1).filter(|n| *n <= 100_000_000).ok_or("simulation scene count exceeded")?;
        if let Some(payload) = operation.payload.as_ref() {
            let mut digest = [0u8; 32];
            for (i, out) in digest.iter_mut().enumerate() {
                *out = u8::from_str_radix(&payload[i * 2..i * 2 + 2], 16).map_err(|_| "invalid simulation scene payload digest")?;
            }
            let previous = value.payload_chain.unwrap_or([0; 32]);
            value.payload_chain = Some(Sha256::new().chain_update(previous).chain_update(digest).finalize().into());
        }
        if observed_ns < value.first_ns { value.first_ns = observed_ns; value.first_payload = operation.payload.clone(); }
        if observed_ns >= value.last_ns { value.last_ns = observed_ns; value.last_payload = operation.payload; }
        Ok(())
    }
    pub(crate) fn finish(self, finished_ns: u64) -> Result<Vec<Aggregate>> {
        if self.failed || !self.pending.is_empty() || !self.worker_order.is_empty() || finished_ns < self.active_ns || self.aggregates.values().any(|a| a.last_ns > finished_ns) {
            return Err("incomplete simulation scene audit".into());
        }
        Ok(self.aggregates.into_values().collect())
    }
}

fn hex(value: &str, size: usize) -> bool { value.len() == size && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }
fn positive(value: &str, max: u64) -> Result<u64> {
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) { return Err("invalid simulation scene number".into()); }
    let n: u64 = value.parse().map_err(|_| "invalid simulation scene number")?;
    if n > max { return Err("simulation scene number exceeds limit".into()); }
    Ok(n)
}
fn parse(bytes: &[u8], session: &str) -> Result<Frame> {
    if bytes.len() > 2048 { return Err("simulation scene frame exceeds limit".into()); }
    let text = std::str::from_utf8(bytes).map_err(|_| "invalid simulation scene frame")?;
    let body = text.strip_prefix('{').and_then(|v| v.strip_suffix('}')).ok_or("invalid simulation scene frame")?;
    let mut fields = BTreeMap::new();
    for field in body.split(',') {
        let (key, value) = field.split_once(':').ok_or("invalid simulation scene frame")?;
        let key = key.strip_prefix('"').and_then(|v| v.strip_suffix('"')).ok_or("invalid simulation scene frame")?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric()) || fields.insert(key, value).is_some() {
            return Err("invalid simulation scene frame".into());
        }
    }
    const KEYS: [&str; 11] = ["action", "eventSequence", "generation", "observedNs", "payloadSha256", "phase", "result", "rpcSequence", "schema", "sessionId", "topic"];
    if fields.len() != KEYS.len() || KEYS.iter().any(|key| !fields.contains_key(key)) ||
        format!("{{{}}}", fields.iter().map(|(k, v)| format!("\"{k}\":{v}")).collect::<Vec<_>>().join(",")) != text {
        return Err("simulation scene frame is not canonical".into());
    }
    let raw = |name: &str| -> Result<&str> { fields.get(name).copied().ok_or_else(|| "invalid simulation scene frame".into()) };
    let string = |name: &str| -> Result<&str> {
        let value = raw(name)?.strip_prefix('"').and_then(|v| v.strip_suffix('"')).ok_or("invalid simulation scene string")?;
        if value.is_empty() || !value.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_/".contains(&c)) { return Err("invalid simulation scene string".into()); }
        Ok(value)
    };
    let action = string("action")?; let result = string("result")?; let topic = string("topic")?;
    if !matches!(action, "subscribe" | "take" | "publish") || !matches!(result, "allowed" | "denied") || !TOPICS.contains(&topic) ||
        raw("schema")? != "\"wros.scene-operation.v1\"" || string("sessionId")? != session {
        return Err("invalid simulation scene scope or operation".into());
    }
    let payload = if raw("payloadSha256")? == "null" { None } else {
        let digest = string("payloadSha256")?;
        if !hex(digest, 64) { return Err("invalid simulation scene payload digest".into()); }
        Some(digest.to_string())
    };
    if payload.is_some() != (action != "subscribe" && result == "allowed") { return Err("invalid simulation scene payload".into()); }
    let denied_before_dispatch = match string("phase")? {
        "denied-before-dispatch" => true, "completed" => false, _ => return Err("invalid simulation scene phase".into()),
    };
    let rpc = if denied_before_dispatch {
        if result != "denied" || raw("generation")? != "null" || raw("rpcSequence")? != "null" { return Err("invalid simulation scene denial".into()); }
        None
    } else { Some((positive(raw("generation")?, SAFE_INTEGER)?, positive(raw("rpcSequence")?, SAFE_INTEGER)?)) };
    Ok(Frame { operation: Operation { action: action.into(), topic: topic.into(), result: result.into(), payload },
        event_sequence: positive(raw("eventSequence")?, SAFE_INTEGER)?, observed_ns: positive(string("observedNs")?, u64::MAX)?, rpc, denied_before_dispatch })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;
    fn completed(event: u64, rpc: u64, ns: u64, action: &str, result: &str, payload: &str) -> Vec<u8> {
        format!("{{\"action\":\"{action}\",\"eventSequence\":{event},\"generation\":1,\"observedNs\":\"{ns}\",\"payloadSha256\":{payload},\"phase\":\"completed\",\"result\":\"{result}\",\"rpcSequence\":{rpc},\"schema\":\"wros.scene-operation.v1\",\"sessionId\":\"11111111111111111111111111111111\",\"topic\":\"/wros/test/challenge\"}}").into_bytes()
    }
    fn denied(event: u64, ns: u64) -> Vec<u8> {
        format!("{{\"action\":\"publish\",\"eventSequence\":{event},\"generation\":null,\"observedNs\":\"{ns}\",\"payloadSha256\":null,\"phase\":\"denied-before-dispatch\",\"result\":\"denied\",\"rpcSequence\":null,\"schema\":\"wros.scene-operation.v1\",\"sessionId\":\"11111111111111111111111111111111\",\"topic\":\"/wros/test/challenge\"}}").into_bytes()
    }
    fn collector() -> Operations { Operations::new("11111111111111111111111111111111", 100).unwrap() }
    #[test]
    fn only_matching_authenticated_completions_and_runtime_denials_are_counted() {
        let digest = format!("\"{}\"", "a".repeat(64)); let mut c = collector();
        c.ingest(Source::Worker, &completed(1, 1, 101, "publish", "allowed", &digest), 110).unwrap();
        c.ingest(Source::Runtime, &completed(1, 1, 102, "publish", "allowed", &digest), 110).unwrap();
        c.ingest(Source::Runtime, &denied(2, 103), 110).unwrap();
        let found = c.finish(111).unwrap(); assert_eq!(found.len(), 2);
        let accepted = found.iter().find(|a| a.result == "allowed").unwrap();
        assert_eq!((accepted.count, accepted.first_ns), (1, 102)); assert_eq!(accepted.first_payload.as_deref(), Some("a".repeat(64).as_str()));
        let expected: [u8; 32] = Sha256::new().chain_update([0; 32]).chain_update([0xaa; 32]).finalize().into();
        assert_eq!(accepted.payload_chain, Some(expected));
        let denied = found.iter().find(|a| a.result == "denied").unwrap();
        assert!(denied.first_payload.is_none()); assert!(denied.payload_chain.is_none());
    }
    #[test]
    fn missing_mismatched_replayed_or_noncanonical_frames_fail_closed() {
        let digest = format!("\"{}\"", "a".repeat(64)); let mut missing = collector();
        missing.ingest(Source::Worker, &completed(1, 1, 101, "publish", "allowed", &digest), 110).unwrap();
        assert!(missing.finish(111).is_err());
        let mut mismatch = collector();
        mismatch.ingest(Source::Worker, &completed(1, 1, 101, "publish", "allowed", &digest), 110).unwrap();
        assert!(mismatch.ingest(Source::Runtime, &completed(1, 1, 102, "take", "allowed", &digest), 110).is_err());
        assert!(mismatch.finish(111).is_err());
        let mut replay = collector(); replay.ingest(Source::Runtime, &denied(1, 101), 110).unwrap();
        assert!(replay.ingest(Source::Runtime, &denied(1, 102), 110).is_err());
        assert!(collector().ingest(Source::Worker, &denied(1, 101), 110).is_err());
        let mut invalid = completed(1, 1, 101, "subscribe", "allowed", "null"); invalid.insert(1, b' ');
        assert!(collector().ingest(Source::Runtime, &invalid, 110).is_err());
        assert!(collector().ingest(Source::Runtime, &completed(1, 1, 99, "subscribe", "allowed", "null"), 110).is_err());
    }
    #[test]
    fn delayed_runtime_events_keep_payload_chain_in_worker_rpc_order() {
        let a = format!("\"{}\"", "a".repeat(64)); let b = format!("\"{}\"", "b".repeat(64));
        let mut c = collector();
        c.ingest(Source::Worker, &completed(1, 1, 101, "publish", "allowed", &a), 110).unwrap();
        c.ingest(Source::Worker, &completed(2, 2, 102, "publish", "allowed", &b), 110).unwrap();
        c.ingest(Source::Runtime, &completed(1, 2, 103, "publish", "allowed", &b), 110).unwrap();
        c.ingest(Source::Runtime, &completed(2, 1, 104, "publish", "allowed", &a), 110).unwrap();
        let result = c.finish(111).unwrap(); assert_eq!(result[0].count, 2);
        let first: [u8; 32] = Sha256::new().chain_update([0; 32]).chain_update([0xaa; 32]).finalize().into();
        let second: [u8; 32] = Sha256::new().chain_update(first).chain_update([0xbb; 32]).finalize().into();
        assert_eq!(result[0].payload_chain, Some(second));
    }
    #[test]
    fn audit_socket_uses_kernel_credentials_and_rejects_truncated_frames() {
        let _isolation = crate::FORK_AND_LOCK_TEST.lock().unwrap();
        for case in 0..3 {
            let (channel, writer) = Channel::pair().unwrap();
            let mut gate = [-1; 2]; assert_eq!(unsafe { libc::pipe2(gate.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
            let child = unsafe { libc::fork() }; assert!(child >= 0);
            if child == 0 {
                unsafe {
                    libc::close(gate[1]);
                    let bytes = [b'x'; 2049]; let size = if case == 2 { bytes.len() } else { 1 };
                    let ok = libc::send(writer.as_raw_fd(), bytes.as_ptr().cast(), size, libc::MSG_NOSIGNAL) == size as isize;
                    let mut byte = 0u8; let _ = libc::read(gate[0], (&mut byte as *mut u8).cast(), 1);
                    libc::_exit(if ok { 0 } else { 1 });
                }
            }
            unsafe { libc::close(gate[0]); } drop(writer);
            let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) } as i32; assert!(pidfd >= 0);
            let pidfd = unsafe { File::from_raw_fd(pidfd) };
            let mut poll = libc::pollfd { fd: channel.reader.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            assert_eq!(unsafe { libc::poll(&mut poll, 1, 2000) }, 1);
            let received = channel.receive(&pidfd, if case == 1 { child as u32 + 1 } else { child as u32 },
                unsafe { libc::getuid() }, unsafe { libc::getgid() });
            assert_eq!(received.is_ok(), case == 0);
            if case == 0 { assert!(matches!(received.unwrap(), Packet::Data(bytes) if bytes == b"x")); }
            unsafe { libc::close(gate[1]); }
            let mut status = 0; assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child); assert_eq!(status, 0);
        }
    }
    #[test]
    fn queued_events_drain_after_exit_only_while_child_is_unreaped() {
        let _isolation = crate::FORK_AND_LOCK_TEST.lock().unwrap();
        let (channel, writer) = Channel::pair().unwrap();
        let child = unsafe { libc::fork() }; assert!(child >= 0);
        if child == 0 {
            unsafe {
                let sent = libc::send(writer.as_raw_fd(), b"event".as_ptr().cast(), 5, libc::MSG_NOSIGNAL);
                libc::_exit(if sent == 5 { 0 } else { 1 });
            }
        }
        drop(writer);
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) } as i32; assert!(fd >= 0);
        let pidfd = unsafe { File::from_raw_fd(fd) };
        let mut poll = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 2000) }, 1);
        let uid = unsafe { libc::getuid() }; let gid = unsafe { libc::getgid() };
        assert!(matches!(channel.receive(&pidfd, child as u32, uid, gid).unwrap(), Packet::Data(bytes) if bytes == b"event"));
        assert!(matches!(channel.receive(&pidfd, child as u32, uid, gid).unwrap(), Packet::Closed));
        let mut status = 0; assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child); assert_eq!(status, 0);
        assert!(channel.receive(&pidfd, child as u32, uid, gid).is_err());
    }
}
