//! Private one-way observation of an LLVM runtime's non-sensitive crash record.
use crate::manifest::Result;
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd};

pub struct Observation { pub pid: u32, pub native_record: String }
pub(crate) struct Observer { reader: File, seen: bool, helper: Helper }

// SO_PEERCRED retains the socket creator's identity. Its sole job is to
// create the pair as the workload UID, then hand both endpoints to root.
struct Helper { pid: libc::pid_t, pidfd: Option<File>, control: Option<File> }
impl Helper {
    fn live(&self) -> bool {
        self.pidfd.as_ref().is_some_and(|pidfd| {
            let mut p = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            unsafe { libc::poll(&mut p, 1, 0) == 0 }
        })
    }
}
impl Drop for Helper {
    fn drop(&mut self) {
        drop(self.control.take());
        if self.pid <= 0 { return; }
        let mut status = 0;
        let result = unsafe { libc::waitpid(self.pid, &mut status, libc::WNOHANG) };
        if result == 0 {
            // An unreaped child still owns its PID; never signal a reused PID.
            unsafe { libc::kill(self.pid, libc::SIGKILL); }
            loop {
                let done = unsafe { libc::waitpid(self.pid, &mut status, 0) };
                if done >= 0 || std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted { break; }
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000003e;
#[cfg(target_arch = "x86")]
const AUDIT_ARCH: u32 = 0x40000003;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc00000b7;
#[cfg(target_arch = "arm")]
const AUDIT_ARCH: u32 = 0x40000028;

// Only read/write on the control FD and exit remain available after handoff.
unsafe fn seal_helper(control: i32) -> bool {
    const LOAD: u16 = 0x20; const EQ: u16 = 0x15; const BITS: u16 = 0x45; const RET: u16 = 0x06;
    const ALLOW: u32 = 0x7fff0000; const KILL: u32 = 0x80000000;
    const fn s(code: u16, k: u32) -> libc::sock_filter { libc::sock_filter { code, jt: 0, jf: 0, k } }
    const fn j(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter { libc::sock_filter { code, jt, jf, k } }
    let mut code = [s(LOAD, 4), j(EQ, AUDIT_ARCH, 1, 0), s(RET, KILL), s(LOAD, 0),
        j(BITS, 0x40000000, 11, 0), j(EQ, libc::SYS_exit as u32, 0, 1), s(RET, ALLOW),
        j(EQ, libc::SYS_exit_group as u32, 0, 1), s(RET, ALLOW),
        j(EQ, libc::SYS_rt_sigreturn as u32, 0, 1), s(RET, ALLOW),
        j(EQ, libc::SYS_read as u32, 1, 0), j(EQ, libc::SYS_write as u32, 0, 3),
        s(LOAD, 16), j(EQ, control as u32, 0, 1), s(RET, ALLOW), s(RET, KILL)];
    let program = libc::sock_fprog { len: code.len() as u16, filter: code.as_mut_ptr() };
    libc::syscall(libc::SYS_seccomp, 1, 0, &program) == 0
}

// Only async-signal-safe, allocation-free operations are used after fork.
unsafe fn helper_child(control: i32, parent: libc::pid_t, uid: u32, gid: u32) -> ! {
    if (control > 3 && libc::syscall(libc::SYS_close_range, 3u32, control as u32 - 1, 0u32) != 0) ||
       libc::syscall(libc::SYS_close_range, control as u32 + 1, u32::MAX, 0u32) != 0 { libc::_exit(1); }
    libc::close(0); libc::close(1); libc::close(2);
    let core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if libc::setrlimit(libc::RLIMIT_CORE, &core) != 0 || libc::setgroups(0, std::ptr::null()) != 0 ||
       libc::setresgid(gid, gid, gid) != 0 || libc::setresuid(uid, uid, uid) != 0 ||
       libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 || libc::getppid() != parent ||
       libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 ||
       libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 { libc::_exit(1); }
    let mut pair = [-1i32; 2];
    if libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK, 0, pair.as_mut_ptr()) != 0 { libc::_exit(1); }
    let mut payload = b'F';
    let mut vector = libc::iovec { iov_base: (&mut payload as *mut u8).cast(), iov_len: 1 };
    let mut ancillary = [0usize; 8]; let mut msg: libc::msghdr = std::mem::zeroed();
    msg.msg_iov = &mut vector; msg.msg_iovlen = 1; msg.msg_control = ancillary.as_mut_ptr().cast();
    msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of_val(&pair) as u32) as _;
    let hdr = libc::CMSG_FIRSTHDR(&msg);
    if hdr.is_null() { libc::_exit(1); }
    (*hdr).cmsg_level = libc::SOL_SOCKET; (*hdr).cmsg_type = libc::SCM_RIGHTS;
    (*hdr).cmsg_len = libc::CMSG_LEN(std::mem::size_of_val(&pair) as u32) as _;
    std::ptr::copy_nonoverlapping(pair.as_ptr().cast::<u8>(), libc::CMSG_DATA(hdr), std::mem::size_of_val(&pair));
    if libc::sendmsg(control, &msg, libc::MSG_NOSIGNAL) != 1 { libc::_exit(1); }
    libc::close(pair[0]); libc::close(pair[1]);
    if !seal_helper(control) || libc::write(control, b"R".as_ptr().cast(), 1) != 1 { libc::_exit(1); }
    let mut value = 0u8;
    loop {
        let n = libc::read(control, (&mut value as *mut u8).cast(), 1);
        if n == 0 { libc::_exit(0); }
        if n < 0 && *libc::__errno_location() == libc::EINTR { continue; }
        libc::_exit(1);
    }
}

fn receive_helper(control: &File, expected: u8, pid: libc::pid_t, uid: u32, gid: u32) -> Result<Vec<File>> {
    let mut ready = libc::pollfd { fd: control.as_raw_fd(), events: libc::POLLIN, revents: 0 };
    if unsafe { libc::poll(&mut ready, 1, 5000) } != 1 { return Err("simulation diagnostic helper timed out".into()); }
    let mut byte = 0u8; let mut vector = libc::iovec { iov_base: (&mut byte as *mut u8).cast(), iov_len: 1 };
    let mut ancillary = [0usize; 32]; let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut vector; msg.msg_iovlen = 1; msg.msg_control = ancillary.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&ancillary) as _;
    let count = unsafe { libc::recvmsg(control.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC | libc::MSG_TRUNC | libc::MSG_DONTWAIT) };
    let mut invalid = count != 1 || byte != expected || msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0;
    let mut credentials = 0; let mut files = Vec::new();
    unsafe {
        let mut hdr = libc::CMSG_FIRSTHDR(&msg);
        while !hdr.is_null() {
            let length = (*hdr).cmsg_len as usize;
            if length < libc::CMSG_LEN(0) as usize { invalid = true; break; }
            if (*hdr).cmsg_level == libc::SOL_SOCKET && (*hdr).cmsg_type == libc::SCM_RIGHTS {
                let bytes = length - libc::CMSG_LEN(0) as usize;
                if bytes % std::mem::size_of::<i32>() != 0 { invalid = true; }
                for i in 0..bytes / std::mem::size_of::<i32>() {
                    let fd = std::ptr::read_unaligned(libc::CMSG_DATA(hdr).cast::<i32>().add(i));
                    files.push(File::from_raw_fd(fd));
                }
            } else if (*hdr).cmsg_level == libc::SOL_SOCKET && (*hdr).cmsg_type == libc::SCM_CREDENTIALS &&
                length == libc::CMSG_LEN(std::mem::size_of::<libc::ucred>() as u32) as usize {
                let peer = std::ptr::read_unaligned(libc::CMSG_DATA(hdr).cast::<libc::ucred>());
                credentials += 1; invalid |= peer.pid != pid || peer.uid != uid || peer.gid != gid;
            } else { invalid = true; }
            hdr = libc::CMSG_NXTHDR(&msg, hdr);
        }
    }
    if invalid || credentials != 1 { return Err("simulation diagnostic helper credentials rejected".into()); }
    Ok(files)
}

fn verify_endpoint(file: &File, pid: libc::pid_t, uid: u32, gid: u32) -> Result<()> {
    let fd = file.as_raw_fd(); let mut kind = 0i32; let mut domain = 0i32;
    let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_TYPE, (&mut kind as *mut i32).cast(), &mut length) } != 0 ||
       length as usize != std::mem::size_of::<i32>() || kind != libc::SOCK_SEQPACKET { return Err("invalid diagnostic endpoint".into()); }
    length = std::mem::size_of::<i32>() as _;
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_DOMAIN, (&mut domain as *mut i32).cast(), &mut length) } != 0 ||
       length as usize != std::mem::size_of::<i32>() || domain != libc::AF_UNIX { return Err("invalid diagnostic endpoint".into()); }
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() }; length = std::mem::size_of::<libc::ucred>() as _;
    if unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut peer as *mut libc::ucred).cast(), &mut length) } != 0 ||
       length as usize != std::mem::size_of::<libc::ucred>() || peer.pid != pid || peer.uid != uid || peer.gid != gid {
        return Err("simulation diagnostic peer identity rejected".into());
    }
    Ok(())
}

fn optional_number(value: &str) -> bool {
    value == "null" || (!value.is_empty() && (value == "0" || !value.starts_with('0')) &&
        value.bytes().all(|byte| byte.is_ascii_digit()) && value.parse::<u64>().is_ok_and(|n| n <= 9_007_199_254_740_991))
}

/// Accept only the exact runtime-owned, non-sensitive LLVM unreachable record.
pub fn unreachable(raw: &str, pid: u32) -> bool {
    let Some(rest) = raw.strip_prefix("{\"schema\":\"uwvm.crash.v2\",\"category\":\"unreachable\",\"reason\":\"") else { return false; };
    let Some((reason, rest)) = rest.split_once("\",\"exit_status\":120,\"backend\":2,\"pid\":") else { return false; };
    if reason.is_empty() || reason.len() > 127 || !reason.bytes().all(|c| (0x20..=0x7e).contains(&c) && c != b'"' && c != b'\\') { return false; }
    let Some((actual_pid, rest)) = rest.split_once(",\"module\":") else { return false; };
    if actual_pid != pid.to_string() { return false; }
    let Some((module, rest)) = rest.split_once(",\"function\":") else { return false; };
    let Some((function, rest)) = rest.split_once(",\"wasm_offset\":") else { return false; };
    let Some((offset, tail)) = rest.split_once(",\"asynchronous\":") else { return false; };
    optional_number(module) && optional_number(function) && optional_number(offset) &&
        tail == "false,\"fault_address_available\":false,\"memory\":null,\"pause_requested\":false}\n"
}

impl Observer {
    pub(crate) fn pair(uid: u32, gid: u32) -> Result<(Self, File)> {
        if unsafe { libc::geteuid() } != 0 || uid == 0 || gid == 0 {
            return Err("simulation diagnostic requires root and a non-root VM identity".into());
        }
        let mut descriptors = [-1; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, descriptors.as_mut_ptr()) } != 0 {
            return Err("simulation diagnostic helper unavailable".into());
        }
        let [parent, child] = descriptors.map(|fd| unsafe { File::from_raw_fd(fd) });
        let parent = crate::supervisor::retained(parent)?; let child = crate::supervisor::retained(child)?;
        let yes: i32 = 1;
        if unsafe { libc::setsockopt(parent.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, (&yes as *const i32).cast(), std::mem::size_of_val(&yes) as _) } != 0 {
            return Err("simulation diagnostic helper credentials unavailable".into());
        }
        let supervisor = unsafe { libc::getpid() }; let pid = unsafe { libc::fork() };
        if pid < 0 { return Err("simulation diagnostic helper unavailable".into()); }
        if pid == 0 { unsafe { helper_child(child.as_raw_fd(), supervisor, uid, gid) } }
        let mut helper = Helper { pid, pidfd: None, control: Some(parent) };
        drop(child);
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        if pidfd < 0 { return Err("simulation diagnostic helper identity unavailable".into()); }
        helper.pidfd = Some(unsafe { File::from_raw_fd(pidfd) });
        let control = helper.control.as_ref().unwrap();
        let mut files = receive_helper(control, b'F', pid, uid, gid)?;
        if files.len() != 2 || !receive_helper(control, b'R', pid, uid, gid)?.is_empty() || !helper.live() {
            return Err("simulation diagnostic helper handoff failed".into());
        }
        let writer = files.pop().unwrap(); let reader = files.pop().unwrap();
        verify_endpoint(&reader, pid, uid, gid)?; verify_endpoint(&writer, pid, uid, gid)?;
        if unsafe { libc::setsockopt(reader.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, (&yes as *const i32).cast(), std::mem::size_of_val(&yes) as _) } != 0 || !helper.live() {
            return Err("simulation diagnostic credentials unavailable".into());
        }
        Ok((Self { reader: crate::supervisor::retained(reader)?, seen: false, helper }, crate::supervisor::retained(writer)?))
    }

    /// Called while the original child remains unreaped and its pidfd is held.
    pub(crate) fn poll(&mut self, pid: u32, uid: u32, gid: u32) -> Result<Option<Observation>> {
        if !self.helper.live() { return Err("simulation diagnostic helper exited".into()); }
        let mut bytes = [0u8; 4096]; let mut control = [0usize; 1152 / std::mem::size_of::<usize>()];
        let mut vector = libc::iovec { iov_base: bytes.as_mut_ptr().cast(), iov_len: bytes.len() };
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &mut vector; message.msg_iovlen = 1; message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        let count = unsafe { libc::recvmsg(self.reader.as_raw_fd(), &mut message, libc::MSG_DONTWAIT | libc::MSG_CMSG_CLOEXEC | libc::MSG_TRUNC) };
        if count < 0 {
            let error = std::io::Error::last_os_error();
            return if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) { Ok(None) }
                else { Err("simulation diagnostic receive failed".into()) };
        }
        if count == 0 { return Ok(None); }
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
        if bad || credentials != 1 || !self.helper.live() { return Err("simulation diagnostic sender or packet rejected".into()); }
        let raw = std::str::from_utf8(&bytes[..count as usize]).map_err(|_| "invalid simulation diagnostic encoding")?;
        if !raw.starts_with("{\"schema\":\"uwvm.crash.v2\"") { return Ok(None); }
        if self.seen || !unreachable(raw, pid) { return Err("simulation crash record is invalid or duplicated".into()); }
        self.seen = true;
        Ok(Some(Observation { pid, native_record: raw.trim_end_matches('\n').into() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_bounded_nonsensitive_llvm_unreachable_record_is_accepted() {
        let good = "{\"schema\":\"uwvm.crash.v2\",\"category\":\"unreachable\",\"reason\":\"unreachable\",\"exit_status\":120,\"backend\":2,\"pid\":42,\"module\":0,\"function\":1,\"wasm_offset\":null,\"asynchronous\":false,\"fault_address_available\":false,\"memory\":null,\"pause_requested\":false}\n";
        assert!(unreachable(good, 42));
        for bad in [good.replace("\"backend\":2", "\"backend\":1"), good.replace("\"pid\":42", "\"pid\":43"),
            good.replace("\"category\":\"unreachable\"", "\"category\":\"execution\""), good.replace("\"memory\":null", "\"memory\":{}"),
            good.replace("\"pause_requested\":false", "\"pause_requested\":true"), format!("{good} ")] {
            assert!(!unreachable(&bad, 42));
        }
    }
    #[test]
    fn diagnostic_record_requires_the_exact_kernel_sender() {
        let _isolation = crate::FORK_AND_LOCK_TEST.lock().unwrap();
        if unsafe { libc::geteuid() } != 0 { eprintln!("requires root for the disposable UID helper"); return; }
        let (uid, gid) = (10001, 10001);
        for correct in [true, false] {
            let (mut observer, writer) = Observer::pair(uid, gid).unwrap();
            let child = unsafe { libc::fork() }; assert!(child >= 0);
            if child == 0 {
                if unsafe { libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 } {
                    unsafe { libc::_exit(1) }
                }
                let pid = unsafe { libc::getpid() };
                let raw = format!("{{\"schema\":\"uwvm.crash.v2\",\"category\":\"unreachable\",\"reason\":\"unreachable\",\"exit_status\":120,\"backend\":2,\"pid\":{},\"module\":0,\"function\":1,\"wasm_offset\":null,\"asynchronous\":false,\"fault_address_available\":false,\"memory\":null,\"pause_requested\":false}}\n", pid);
                let sent = unsafe { libc::send(writer.as_raw_fd(), raw.as_ptr().cast(), raw.len(), libc::MSG_NOSIGNAL) };
                unsafe { libc::_exit(if sent == raw.len() as isize { 0 } else { 1 }); }
            }
            drop(writer);
            let mut poll = libc::pollfd { fd: observer.reader.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            assert_eq!(unsafe { libc::poll(&mut poll, 1, 2000) }, 1);
            let result = observer.poll(if correct { child as u32 } else { child as u32 + 1 }, uid, gid);
            assert_eq!(result.is_ok(), correct);
            if correct { assert_eq!(result.unwrap().unwrap().pid, child as u32); }
            let mut status = 0; assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child); assert_eq!(status, 0);
        }
    }

    #[test]
    fn helper_has_exact_identity_and_is_reaped() {
        let _isolation = crate::FORK_AND_LOCK_TEST.lock().unwrap();
        if unsafe { libc::geteuid() } != 0 { eprintln!("requires root for the disposable UID helper"); return; }
        assert!(Observer::pair(0, 10001).is_err());
        assert!(Observer::pair(10001, 0).is_err());
        let (mut observer, writer) = Observer::pair(10001, 10001).unwrap();
        let pid = observer.helper.pid; assert!(observer.helper.live());
        let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
        assert!(status.lines().any(|line| line.starts_with("Uid:") && line.split_whitespace().skip(1).all(|x| x == "10001")));
        assert!(status.lines().any(|line| line.starts_with("Gid:") && line.split_whitespace().skip(1).all(|x| x == "10001")));
        assert!(status.lines().any(|line| line.starts_with("Groups:") && line.split_whitespace().count() == 1));
        assert!(status.lines().any(|line| line == "NoNewPrivs:\t1"));
        assert!(status.lines().any(|line| line == "Seccomp:\t2"));
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        let mut poll = libc::pollfd { fd: observer.helper.pidfd.as_ref().unwrap().as_raw_fd(), events: libc::POLLIN, revents: 0 };
        assert_eq!(unsafe { libc::poll(&mut poll, 1, 5000) }, 1);
        assert!(observer.poll(std::process::id(), 10001, 10001).is_err());
        drop(writer); drop(observer);
        assert_eq!(unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) }, -1);
        assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ECHILD));
    }

    #[test]
    #[ignore = "requires root and WROS_TEST_CRASH_RUNTIME with a real LLVM-full runtime"]
    fn real_llvm_unreachable_arrives_from_the_restricted_workload() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        let _isolation = crate::FORK_AND_LOCK_TEST.lock().unwrap();
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let runtime = std::env::var("WROS_TEST_CRASH_RUNTIME").unwrap();
        let supplied = std::env::var_os("WROS_TEST_CRASH_SIGNED_MODULE");
        let module = if let Some(path) = &supplied { std::path::PathBuf::from(path) } else {
            let directory = std::env::var("WROS_TEST_TMP").unwrap();
            let path = std::path::PathBuf::from(directory).join(format!("scenario-unreachable-{}.wasm", std::process::id()));
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
            // An ordinary Core Wasm _start containing the standard unreachable instruction.
            file.write_all(&[0,97,115,109,1,0,0,0,1,4,1,96,0,0,3,2,1,0,7,10,1,6,95,115,116,97,114,116,0,0,10,5,1,3,0,0,11]).unwrap();
            drop(file); std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap(); path
        };
        let (mut observer, writer) = Observer::pair(10001, 10001).unwrap();
        let fd = writer.as_raw_fd();
        let mut command = Command::new(runtime);
        command.args(["--runtime-aot", "--runtime-compile-threads", "0", "--runtime-llvm-jit-cache-path", "disable",
            "--debug-permissions", "limited", "--debug-dump-force", "none", "--debug-fault-action", "exit",
            "--diagnostic-control-fd", &fd.to_string(), "--wasip1-single-create", "main", "--wasip1-single-enable", "main",
            "--wasm-set-main-module-name", "main", "-Wstart", "0"]);
        if supplied.is_some() {
            command.args(["--secure", "named-module"]).arg(&module).arg(std::env::var("WROS_TEST_CRASH_POLICY").unwrap()).arg("scenario.main");
        }
        command.arg("--run").arg(&module).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        unsafe { command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) != 0 || libc::setgroups(0, std::ptr::null()) != 0 ||
                libc::setgid(10001) != 0 || libc::setuid(10001) != 0 { return Err(std::io::Error::last_os_error()); }
            Ok(())
        }); }
        let mut child = command.spawn().unwrap(); let pid = child.id(); drop(writer);
        let deadline = Instant::now() + Duration::from_secs(10);
        let received = loop {
            match observer.poll(pid, 10001, 10001) {
                Ok(Some(frame)) => break Some(frame),
                Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
                _ => break None,
            }
        };
        if received.is_none() { let _ = child.kill(); }
        let exit = child.wait().unwrap();
        if supplied.is_none() { std::fs::remove_file(module).unwrap(); }
        let received = received.expect("real LLVM unreachable diagnostic was not received");
        assert_eq!(received.pid, pid); assert!(unreachable(&(received.native_record + "\n"), pid));
        assert_eq!(exit.code(), Some(120));
    }
}
