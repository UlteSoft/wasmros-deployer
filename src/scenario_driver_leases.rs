//! Simulation-only virtual-device leases. No physical-device access is granted.
use crate::manifest::Result;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt};
use std::path::Path;

const ROOT: &str = "/run/wros/driver-leases";
fn allowed(hardware: &str) -> bool { matches!(hardware, "virtio-blk" | "virtio-serial" | "virtio-gpu") }
fn private(file: &File, directory: bool) -> Result<()> {
    let m = file.metadata().map_err(|_| "simulation driver lease unavailable")?;
    if m.uid() != 0 || m.mode() & 0o7777 != if directory { 0o700 } else { 0o600 } ||
        if directory { !m.is_dir() } else { !m.is_file() || m.nlink() != 1 } {
        return Err("simulation driver lease has unsafe ownership or mode".into());
    }
    Ok(())
}
fn directory(path: &Path, create: bool) -> Result<File> {
    if unsafe { libc::geteuid() } != 0 { return Err("simulation driver leases require the root guest supervisor".into()); }
    if create {
        let parent = path.parent().ok_or("invalid simulation lease root")?;
        if !parent.exists() {
            fs::DirBuilder::new().mode(0o700).create(parent).map_err(|_| "simulation lease parent unavailable")?;
        }
        crate::verification::protected_path(parent, true)?;
        if !path.exists() { fs::DirBuilder::new().mode(0o700).create(path).map_err(|_| "simulation lease directory unavailable")?; }
    }
    crate::verification::protected_path(path, true)?;
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path).map_err(|_| "simulation lease directory unavailable")?;
    private(&dir, true)?; Ok(dir)
}
fn lease_file(dir: &File, hardware: &str, create: bool) -> Result<File> {
    if !allowed(hardware) { return Err("simulation driver hardware is outside the virtual profile".into()); }
    let name = CString::new(hardware).unwrap();
    let flags = libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC | if create { libc::O_CREAT } else { 0 };
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, 0o600) };
    if fd < 0 { return Err("simulation driver lease file unavailable".into()); }
    let file = unsafe { File::from_raw_fd(fd) }; private(&file, false)?; Ok(file)
}

pub(crate) struct Lease { lock: File, control: Option<File>, guardian: libc::pid_t }
impl Lease {
    pub(crate) fn acquire(hardware: &str, events: File) -> Result<Self> { Self::acquire_in(Path::new(ROOT), hardware, events) }
    fn acquire_in(root: &Path, hardware: &str, events: File) -> Result<Self> {
        let dir = directory(root, true)?; let lock = lease_file(&dir, hardware, true)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("simulation driver hardware already leased".into());
        }
        lock.set_len(0).map_err(|_| "cannot clear simulation driver lease")?;
        let mut control = [-1; 2]; let mut ready = [-1; 2];
        if unsafe { libc::pipe2(control.as_mut_ptr(), libc::O_CLOEXEC) } != 0 { return Err("simulation lease guardian unavailable".into()); }
        let [control_read, control_write] = control.map(|fd| unsafe { File::from_raw_fd(fd) });
        if unsafe { libc::pipe2(ready.as_mut_ptr(), libc::O_CLOEXEC) } != 0 { return Err("simulation lease guardian unavailable".into()); }
        let [ready_read, ready_write] = ready.map(|fd| unsafe { File::from_raw_fd(fd) });
        let child = unsafe { libc::fork() };
        if child < 0 { return Err("simulation lease guardian unavailable".into()); }
        if child == 0 {
            // The guardian retains only a locked open-file description, the
            // supervisor liveness pipe and this provider's cgroup.events FD.
            unsafe {
                let mut keep = [lock.as_raw_fd(), events.as_raw_fd(), control_read.as_raw_fd(), ready_write.as_raw_fd()];
                keep.sort_unstable();
                let mut begin = 3u32;
                for fd in keep {
                    if fd as u32 > begin && libc::syscall(libc::SYS_close_range, begin, fd as u32 - 1, 0u32) != 0 { libc::_exit(1); }
                    begin = fd as u32 + 1;
                }
                if libc::syscall(libc::SYS_close_range, begin, u32::MAX, 0u32) != 0 { libc::_exit(1); }
                libc::close(0); libc::close(1); libc::close(2);
                if libc::write(ready_write.as_raw_fd(), b"1".as_ptr().cast(), 1) != 1 { libc::_exit(1); }
                libc::close(ready_write.as_raw_fd());
                let mut poll = libc::pollfd { fd: control_read.as_raw_fd(), events: libc::POLLIN | libc::POLLHUP, revents: 0 };
                loop {
                    let n = libc::poll(&mut poll, 1, -1);
                    if n > 0 && poll.revents & libc::POLLIN != 0 {
                        let mut command = [0u8; 1];
                        if libc::read(control_read.as_raw_fd(), command.as_mut_ptr().cast(), 1) == 1 && command == *b"D" { libc::_exit(0); }
                    }
                    if n > 0 && poll.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 { break; }
                    if n < 0 && *libc::__errno_location() != libc::EINTR { break; }
                }
                // If the supervisor dies, PDEATHSIG terminates the provider.
                // Retain the kernel lock until its dedicated cgroup is empty;
                // a read failure keeps the lock rather than permitting takeover.
                loop {
                    let mut bytes = [0u8; 256];
                    if libc::lseek(events.as_raw_fd(), 0, libc::SEEK_SET) >= 0 {
                        let n = libc::read(events.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len());
                        if n > 0 && bytes[..n as usize].split(|b| *b == b'\n').any(|line| line == b"populated 0") { libc::_exit(0); }
                    }
                    let pause = libc::timespec { tv_sec: 0, tv_nsec: 50_000_000 };
                    libc::nanosleep(&pause, std::ptr::null_mut());
                }
            }
        }
        drop(control_read); drop(ready_write); drop(events);
        let mut poll = libc::pollfd { fd: ready_read.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let mut byte = [0u8; 1];
        if unsafe { libc::poll(&mut poll, 1, 2000) } != 1 || (&ready_read).read_exact(&mut byte).is_err() || byte != *b"1" {
            drop(control_write); let _ = unsafe { libc::waitpid(child, std::ptr::null_mut(), libc::WNOHANG) };
            return Err("simulation lease guardian did not start".into());
        }
        Ok(Self { lock, control: Some(control_write), guardian: child })
    }
    pub(crate) fn check_guardian(&self) -> Result<()> {
        if unsafe { libc::waitpid(self.guardian, std::ptr::null_mut(), libc::WNOHANG) } != 0 {
            return Err("simulation lease guardian exited".into());
        }
        Ok(())
    }
    pub(crate) fn clone_for_observation(&self) -> Result<File> {
        self.check_guardian()?;
        self.lock.try_clone().map_err(|_| "simulation lease unavailable".into())
    }
    /// Only call after the supervisor has independently observed a drained cgroup.
    pub(crate) fn drained(&mut self) -> Result<()> {
        let pipe = self.control.take().ok_or("simulation lease already released")?;
        if unsafe { libc::write(pipe.as_raw_fd(), b"D".as_ptr().cast(), 1) } != 1 { return Err("simulation lease release failed".into()); }
        Ok(())
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        drop(self.control.take());
        // When normal cleanup has drained the cgroup, the guardian exits and
        // can be reaped; otherwise it keeps the lock after this process exits.
        for _ in 0..40 {
            if unsafe { libc::waitpid(self.guardian, std::ptr::null_mut(), libc::WNOHANG) } != 0 { return; }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}
pub(crate) fn publish(file: &File, record: &str) -> Result<()> {
    if record.len() > 8192 || !record.ends_with('\n') || !record.starts_with("{\"schema\":\"wros.scenario-deployer-driver.v1\"") {
        return Err("invalid simulation driver lease observation".into());
    }
    file.set_len(0).map_err(|_| "simulation driver lease write failed")?;
    file.write_all_at(record.as_bytes(), 0).map_err(|_| "simulation driver lease write failed")?;
    Ok(())
}
pub fn probe(hardware: &str) -> Result<String> { probe_in(Path::new(ROOT), hardware) }
fn probe_in(root: &Path, hardware: &str) -> Result<String> {
    if !allowed(hardware) { return Err("simulation driver hardware is outside the virtual profile".into()); }
    let dir = directory(root, false)?; let mut file = lease_file(&dir, hardware, false)?;
    let available = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    if available {
        return Ok(format!("{{\"schema\":\"wros.scenario-driver-lease-probe.v1\",\"hardwareId\":\"{hardware}\",\"state\":\"available\",\"owner\":null}}\n"));
    }
    if std::io::Error::last_os_error().raw_os_error() != Some(libc::EWOULDBLOCK) { return Err("simulation driver lease probe failed".into()); }
    let mut record = String::new(); (&mut file).take(8193).read_to_string(&mut record).map_err(|_| "simulation driver lease observation unavailable")?;
    if record.len() > 8192 || !record.ends_with('\n') || !record.starts_with("{\"schema\":\"wros.scenario-deployer-driver.v1\"") {
        return Err("simulation driver lease owner not yet observable".into());
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(format!("{{\"schema\":\"wros.scenario-driver-lease-probe.v1\",\"hardwareId\":\"{hardware}\",\"state\":\"available\",\"owner\":null}}\n"));
    }
    if std::io::Error::last_os_error().raw_os_error() != Some(libc::EWOULDBLOCK) { return Err("simulation driver lease probe failed".into()); }
    Ok(format!("{{\"schema\":\"wros.scenario-driver-lease-probe.v1\",\"hardwareId\":\"{hardware}\",\"state\":\"busy\",\"owner\":{}}}\n", record.trim_end_matches('\n')))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn competing_lease_waits_for_provider_cgroup_even_after_supervisor_exit() {
        let _isolation = crate::FORK_AND_LOCK_TEST.lock().unwrap();
        let fixture = std::env::temp_dir().join(format!("wros-simulation-lease-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&fixture).unwrap();
        let root = fixture.join("leases"); let events_path = fixture.join("events");
        fs::write(&events_path, b"populated 1\nfrozen 0\n").unwrap();
        let mut notify = [-1; 2]; assert_eq!(unsafe { libc::pipe2(notify.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let [mut read, write] = notify.map(|fd| unsafe { File::from_raw_fd(fd) });
        let child = unsafe { libc::fork() }; assert!(child >= 0);
        if child == 0 {
            drop(read);
            let result = (|| -> Result<()> {
                let lease = Lease::acquire_in(&root, "virtio-gpu", File::open(&events_path).unwrap())?;
                publish(&lease.clone_for_observation()?, "{\"schema\":\"wros.scenario-deployer-driver.v1\",\"test\":true}\n")?;
                if unsafe { libc::write(write.as_raw_fd(), b"1".as_ptr().cast(), 1) } != 1 { return Err("notify failed".into()); }
                // Simulate a killed supervisor: its destructors never run.
                unsafe { libc::_exit(0) }
            })();
            let _ = result; unsafe { libc::_exit(1) }
        }
        drop(write); let mut byte = [0u8; 1]; read.read_exact(&mut byte).unwrap(); assert_eq!(byte, *b"1");
        let mut status = 0; assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child); assert_eq!(status, 0);
        assert!(probe_in(&root, "virtio-gpu").unwrap().contains("\"state\":\"busy\""));
        assert!(Lease::acquire_in(&root, "virtio-gpu", File::open(&events_path).unwrap()).is_err());
        assert!(probe_in(&root, "pci-host").is_err());
        fs::write(&events_path, b"populated 0\nfrozen 0\n").unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if probe_in(&root, "virtio-gpu").unwrap().contains("\"state\":\"available\"") { break; }
            assert!(Instant::now() < until, "guardian did not release a drained cgroup");
            std::thread::sleep(Duration::from_millis(10));
        }
        let again = Lease::acquire_in(&root, "virtio-gpu", File::open(&events_path).unwrap()).unwrap();
        drop(again);
        fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    #[ignore = "requires a disposable writable cgroup v2 supplied by WROS_TEST_CGROUP"]
    fn guardian_observes_real_kernel_cgroup_after_supervisor_exit() {
        let _isolation = crate::FORK_AND_LOCK_TEST.lock().unwrap();
        let group = std::path::PathBuf::from(std::env::var("WROS_TEST_CGROUP").unwrap());
        assert!(group.to_str().unwrap().starts_with("/sys/fs/cgroup/wros-scenario-lease-"));
        assert_eq!(group.canonicalize().unwrap(), group);
        assert!(fs::read_to_string(group.join("cgroup.events")).unwrap().lines().any(|line| line == "populated 0"));
        let fixture = std::env::temp_dir().join(format!("wros-real-lease-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&fixture).unwrap(); let root = fixture.join("leases");
        let mut gate = [-1; 2]; assert_eq!(unsafe { libc::pipe2(gate.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let [gate_read, gate_write] = gate.map(|fd| unsafe { File::from_raw_fd(fd) });
        let workload = unsafe { libc::fork() }; assert!(workload >= 0);
        if workload == 0 {
            drop(gate_write); let mut byte = [0u8; 1];
            unsafe { libc::read(gate_read.as_raw_fd(), byte.as_mut_ptr().cast(), 1); libc::_exit(0); }
        }
        drop(gate_read);
        struct Child(libc::pid_t);
        impl Drop for Child { fn drop(&mut self) { if self.0 > 0 { unsafe { libc::kill(self.0, libc::SIGKILL); libc::waitpid(self.0, std::ptr::null_mut(), 0); } } } }
        let mut workload_guard = Child(workload);
        fs::write(group.join("cgroup.procs"), workload.to_string()).unwrap();
        assert!(fs::read_to_string(group.join("cgroup.events")).unwrap().lines().any(|line| line == "populated 1"));
        let mut notify = [-1; 2]; assert_eq!(unsafe { libc::pipe2(notify.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let [mut read, write] = notify.map(|fd| unsafe { File::from_raw_fd(fd) });
        let supervisor = unsafe { libc::fork() }; assert!(supervisor >= 0);
        if supervisor == 0 {
            drop(read);
            let result = (|| -> Result<()> {
                let lease = Lease::acquire_in(&root, "virtio-blk", File::open(group.join("cgroup.events")).unwrap())?;
                publish(&lease.clone_for_observation()?, "{\"schema\":\"wros.scenario-deployer-driver.v1\",\"test\":true}\n")?;
                if unsafe { libc::write(write.as_raw_fd(), b"1".as_ptr().cast(), 1) } != 1 { return Err("notify failed".into()); }
                unsafe { libc::_exit(0) }
            })();
            let _ = result; unsafe { libc::_exit(1) }
        }
        drop(write); let mut byte = [0u8; 1]; read.read_exact(&mut byte).unwrap(); assert_eq!(byte, *b"1");
        let mut status = 0; assert_eq!(unsafe { libc::waitpid(supervisor, &mut status, 0) }, supervisor); assert_eq!(status, 0);
        assert!(probe_in(&root, "virtio-blk").unwrap().contains("\"state\":\"busy\""));
        drop(gate_write); assert_eq!(unsafe { libc::waitpid(workload, &mut status, 0) }, workload); workload_guard.0 = 0;
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if probe_in(&root, "virtio-blk").unwrap().contains("\"state\":\"available\"") { break; }
            assert!(Instant::now() < until, "guardian did not observe the real cgroup drain");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(fs::read_to_string(group.join("cgroup.events")).unwrap().lines().any(|line| line == "populated 0"));
        fs::remove_dir_all(fixture).unwrap();
    }
}
