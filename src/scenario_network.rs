//! A private loopback-only network namespace for one authorized simulation.
use crate::manifest::Result;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::time::{Duration, Instant};

pub(crate) struct Namespace { file: File, pub device: u64, pub inode: u64 }
impl Namespace {
    pub(crate) fn fd(&self) -> i32 { self.file.as_raw_fd() }

    /// Root creates the namespace before either unprivileged process starts.
    pub(crate) fn create() -> Result<Self> {
        let mut ready = [-1; 2]; let mut gate = [-1; 2];
        if unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) } != 0 { return Err("simulation network setup pipe unavailable".into()); }
        let [read, write] = ready.map(|fd| unsafe { File::from_raw_fd(fd) });
        let ready_read = crate::supervisor::retained(read)?; let ready_write = crate::supervisor::retained(write)?;
        if unsafe { libc::pipe2(gate.as_mut_ptr(), libc::O_CLOEXEC) } != 0 { return Err("simulation network setup pipe unavailable".into()); }
        let [read, write] = gate.map(|fd| unsafe { File::from_raw_fd(fd) });
        let gate_read = crate::supervisor::retained(read)?; let gate_write = crate::supervisor::retained(write)?;
        let parent = unsafe { libc::getpid() }; let child = unsafe { libc::fork() };
        if child < 0 { return Err("simulation network setup process unavailable".into()); }
        if child == 0 {
            unsafe {
                let ready_fd = ready_write.as_raw_fd(); let gate_fd = gate_read.as_raw_fd();
                let mut keep = [ready_fd, gate_fd]; keep.sort_unstable(); let mut begin = 3u32;
                for fd in keep {
                    if fd as u32 > begin && libc::syscall(libc::SYS_close_range, begin, fd as u32 - 1, 0u32) != 0 { libc::_exit(1); }
                    begin = fd as u32 + 1;
                }
                if libc::syscall(libc::SYS_close_range, begin, u32::MAX, 0u32) != 0 { libc::_exit(1); }
                libc::close(0); libc::close(1); libc::close(2);
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 || libc::getppid() != parent ||
                    libc::unshare(libc::CLONE_NEWNET) != 0 { libc::_exit(1); }
                let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
                if socket < 0 { libc::_exit(1); }
                let mut request: libc::ifreq = std::mem::zeroed();
                request.ifr_name[0] = b'l' as _; request.ifr_name[1] = b'o' as _;
                if libc::ioctl(socket, libc::SIOCGIFFLAGS as _, &mut request) != 0 { libc::_exit(1); }
                request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
                if libc::ioctl(socket, libc::SIOCSIFFLAGS as _, &request) != 0 { libc::_exit(1); }
                libc::close(socket);
                if libc::write(ready_fd, b"R".as_ptr().cast(), 1) != 1 { libc::_exit(1); }
                let mut byte = [0u8; 1]; let n = libc::read(gate_fd, byte.as_mut_ptr().cast(), 1);
                libc::_exit(if n == 1 && byte == *b"R" { 0 } else { 1 });
            }
        }
        Self::capture(child, ready_read, ready_write, gate_read, gate_write)
    }

    fn capture(child: libc::pid_t, mut ready_read: File, ready_write: File, gate_read: File, gate_write: File) -> Result<Self> {
        struct Reap(libc::pid_t);
        impl Drop for Reap { fn drop(&mut self) { if self.0 > 0 { unsafe { libc::kill(self.0, libc::SIGKILL); libc::waitpid(self.0, std::ptr::null_mut(), 0); } } } }
        let mut reap = Reap(child); drop(ready_write); drop(gate_read);
        let mut poll = libc::pollfd { fd: ready_read.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let mut byte = [0u8; 1];
        if unsafe { libc::poll(&mut poll, 1, 5000) } != 1 || ready_read.read_exact(&mut byte).is_err() || byte != *b"R" {
            return Err("simulation private network setup failed".into());
        }
        let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) } as i32;
        if pidfd < 0 { return Err("simulation network setup identity unavailable".into()); }
        let pidfd = unsafe { File::from_raw_fd(pidfd) };
        let live = || { let mut item = libc::pollfd { fd: pidfd.as_raw_fd(), events: libc::POLLIN, revents: 0 }; unsafe { libc::poll(&mut item, 1, 0) == 0 } };
        if !live() { return Err("simulation network setup exited".into()); }
        let file = crate::supervisor::retained(File::open(format!("/proc/{child}/ns/net")).map_err(|_| "simulation network namespace unavailable")?)?;
        if unsafe { libc::ioctl(file.as_raw_fd(), 0xb703) } != libc::CLONE_NEWNET { return Err("invalid simulation network namespace".into()); }
        let metadata = file.metadata().map_err(|_| "simulation network identity unavailable")?;
        let parent_ns = File::open("/proc/self/ns/net").and_then(|f| f.metadata()).map_err(|_| "host network identity unavailable")?;
        if metadata.ino() == 0 || (metadata.dev(), metadata.ino()) == (parent_ns.dev(), parent_ns.ino()) || !network_only_loopback(child as u32)? || !live() {
            return Err("simulation network is not isolated to loopback".into());
        }
        if unsafe { libc::write(gate_write.as_raw_fd(), b"R".as_ptr().cast(), 1) } != 1 { return Err("simulation network setup acknowledgement failed".into()); }
        drop(gate_write);
        let deadline = Instant::now() + Duration::from_secs(2); let mut status = 0;
        loop {
            let done = unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) };
            if done == child { break; }
            if done < 0 || Instant::now() >= deadline { return Err("simulation network setup did not finish".into()); }
            std::thread::sleep(Duration::from_millis(5));
        }
        reap.0 = 0;
        if status != 0 { return Err("simulation network setup failed".into()); }
        Ok(Self { file, device: metadata.dev(), inode: metadata.ino() })
    }

    pub(crate) fn matches(&self, pid: u32) -> Result<()> {
        let current = File::open(format!("/proc/{pid}/ns/net")).and_then(|file| file.metadata()).map_err(|_| "simulation process network unavailable")?;
        if (current.dev(), current.ino()) != (self.device, self.inode) || !network_only_loopback(pid)? {
            return Err("simulation process joined an unexpected network namespace".into());
        }
        Ok(())
    }
}

fn network_only_loopback(pid: u32) -> Result<bool> {
    let devices = read_bounded(&format!("/proc/{pid}/net/dev"))?;
    let routes = read_bounded(&format!("/proc/{pid}/net/route"))?;
    Ok(loopback_only(&devices, &routes))
}
fn read_bounded(path: &str) -> Result<String> {
    let mut value = String::new(); File::open(path).map_err(|_| "simulation network status unavailable")?.take(65537)
        .read_to_string(&mut value).map_err(|_| "simulation network status unavailable")?;
    if value.len() > 65536 { return Err("simulation network status exceeds limit".into()); }
    Ok(value)
}
fn loopback_only(devices: &str, routes: &str) -> bool {
    let mut lines = devices.lines();
    if !lines.next().is_some_and(|line| line.contains("Receive") && line.contains("Transmit")) ||
        !lines.next().is_some_and(|line| line.contains("face") && line.contains("bytes")) { return false; }
    let mut count = 0;
    for line in lines {
        let Some((name, counters)) = line.split_once(':') else { return false; };
        if name.trim() != "lo" || counters.split_whitespace().count() < 16 { return false; }
        count += 1;
    }
    if count != 1 { return false; }
    let mut routes = routes.lines();
    if !routes.next().is_some_and(|line| line.split_whitespace().next() == Some("Iface")) { return false; }
    routes.all(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.len() >= 8 && fields[0] == "lo" && fields[2] == "00000000" && !(fields[1] == "00000000" && fields[7] == "00000000")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn namespace_inventory_requires_loopback_and_no_default_route() {
        let header = "Inter-| Receive | Transmit\n face |bytes packets\n";
        let lo = "lo: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n";
        let routes = "Iface Destination Gateway Flags RefCnt Use Metric Mask\n";
        assert!(loopback_only(&format!("{header}{lo}"), routes));
        assert!(!loopback_only(&format!("{header}{lo}eth0: 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n"), routes));
        assert!(!loopback_only(&format!("{header}{lo}"), &format!("{routes}lo 00000000 00000000 0001 0 0 0 00000000\n")));
        assert!(!loopback_only("", routes));
    }
    #[test]
    #[ignore = "requires CAP_SYS_ADMIN and CAP_NET_ADMIN on a disposable test host"]
    fn kernel_namespace_is_distinct_and_rejects_unexpected_interfaces() {
        let _isolation = crate::FORK_AND_LOCK_TEST.lock().unwrap();
        match Namespace::create() {
            Ok(namespace) => {
                assert_ne!(namespace.inode, File::open("/proc/self/ns/net").unwrap().metadata().unwrap().ino());
                let mut ready = [-1; 2]; let mut gate = [-1; 2];
                assert_eq!(unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
                assert_eq!(unsafe { libc::pipe2(gate.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
                let child = unsafe { libc::fork() }; assert!(child >= 0);
                if child == 0 {
                    unsafe {
                        libc::close(ready[0]); libc::close(gate[1]);
                        let ok = libc::setns(namespace.fd(), libc::CLONE_NEWNET) == 0 && libc::write(ready[1], b"R".as_ptr().cast(), 1) == 1;
                        let mut byte = 0u8; let _ = libc::read(gate[0], (&mut byte as *mut u8).cast(), 1);
                        libc::_exit(if ok { 0 } else { 1 });
                    }
                }
                unsafe { libc::close(ready[1]); libc::close(gate[0]); }
                let mut byte = 0u8;
                assert_eq!(unsafe { libc::read(ready[0], (&mut byte as *mut u8).cast(), 1) }, 1);
                assert_eq!(byte, b'R'); assert!(namespace.matches(child as u32).is_ok());
                assert!(namespace.matches(std::process::id()).is_err());
                unsafe { libc::close(ready[0]); libc::close(gate[1]); }
                let mut status = 0; assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child); assert_eq!(status, 0);
            }
            // Some kernels automatically add a tunnel to every new namespace.
            // Such a namespace is correctly rejected rather than treated as a successful setup.
            Err(error) => {
                assert_ne!(std::env::var("WROS_REQUIRE_LOOPBACK_NAMESPACE").as_deref(), Ok("1"), "{error}");
                assert_eq!(error, "simulation network is not isolated to loopback");
            }
        }
    }
}
