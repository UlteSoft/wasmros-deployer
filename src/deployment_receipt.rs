//! A receipt represents one invocation. Replace the previous terminal result
//! before parsing inputs, and retain an advisory lock through the last fsync.
use super::json_escape;
use crate::manifest::Result;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

fn unix_ms() -> Result<u128> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis())
        .map_err(|_| "invalid system time for deployment audit".into())
}

pub(super) struct Receipt {
    started: u128,
    stage_since: std::time::Instant,
    _lock: File,
    directory: File,
    file: PathBuf,
    pub id: String,
    pub stage: &'static str,
    pub approval: Option<String>,
}

impl Receipt {
    pub fn start(path: &Path) -> Result<Self> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path.file_name().ok_or("invalid audit filename")?;
        let absolute = if parent.is_absolute() {
            parent.to_owned()
        } else {
            std::env::current_dir()
                .map_err(|e| e.to_string())?
                .join(parent)
        };
        let parent = crate::verification::protected_path(&absolute, true)?;
        let directory = File::open(&parent).map_err(|e| format!("open audit directory: {e}"))?;
        let file = parent.join(name);
        let mut lock_name = name.to_owned();
        lock_name.push(".lock");
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600)
            .open(parent.join(lock_name))
            .map_err(|e| format!("audit lock: {e}"))?;
        let info = lock.metadata().map_err(|e| e.to_string())?;
        if !info.is_file()
            || info.nlink() != 1
            || info.uid() != unsafe { libc::geteuid() }
            || info.mode() & 0o077 != 0
            || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        {
            return Err("audit destination is busy or has an unsafe lock".into());
        }
        match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&file)
        {
            Ok(old) => {
                let meta = old.metadata().map_err(|e| e.to_string())?;
                if !meta.is_file() || meta.nlink() != 1 || meta.uid() != unsafe { libc::geteuid() }
                {
                    return Err("unsafe audit destination".into());
                }
                let mut head = Vec::new();
                old.take(256)
                    .read_to_end(&mut head)
                    .map_err(|e| e.to_string())?;
                if !head.is_empty()
                    && !head.starts_with(b"{\n  \"schema\": \"wros-deploy/2\",")
                    && !head.starts_with(b"{\n  \"status\": \"PASS\",\n  \"deployment_id\": ")
                {
                    return Err("refusing to overwrite unrelated audit destination".into());
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("open audit destination: {e}")),
        }
        let mut nonce = [0u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut nonce))
            .map_err(|e| e.to_string())?;
        let receipt = Self {
            started: unix_ms()?,
            stage_since: std::time::Instant::now(),
            _lock: lock,
            directory,
            file,
            id: format!("{:032x}", u128::from_ne_bytes(nonce)),
            stage: "arguments",
            approval: None,
        };
        receipt.publish("STARTED", "")?;
        eprintln!("INFO deployment attempt {}", receipt.id);
        Ok(receipt)
    }

    // Wall clock is retained for the audit contract. Use a separate
    // monotonic clock for latency attribution, including slow commit I/O.
    pub fn enter(&mut self, next: &'static str) {
        let now = std::time::Instant::now();
        let _ = writeln!(std::io::stderr(),
            "INFO deployment phase {} {} elapsed_us={}",
            self.id, self.stage, now.duration_since(self.stage_since).as_micros());
        self.stage = next;
        self.stage_since = now;
    }

    pub fn publish(&self, status: &str, extra: &str) -> Result<()> {
        let start = std::time::Instant::now();
        let tmp = self.file.with_file_name(format!(".wros-{}.new", self.id));
        let started = self.started;
        let updated = unix_ms()?;
        let text = format!("{{\n  \"schema\": \"wros-deploy/2\",\n  \"started_unix_ms\": {started},\n  \"updated_unix_ms\": {updated},\n  \"attempt_id\": \"{}\",\n  \"stage\": \"{}\",\n  \"status\": \"{}\"{}\n}}\n",
                           self.id, self.stage, status, extra);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| format!("create audit receipt: {e}"))?;
        let result = f
            .write_all(text.as_bytes())
            .and_then(|_| f.sync_all())
            .and_then(|_| fs::rename(&tmp, &self.file))
            .and_then(|_| self.directory.sync_all());
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        let _ = writeln!(std::io::stderr(),
            "INFO deployment commit {} {} {} elapsed_us={} persisted={}",
            self.id, self.stage, status, start.elapsed().as_micros(), result.is_ok());
        result.map_err(|e| format!("commit audit receipt: {e}"))
    }

    pub fn failure(&self, error: &str) -> Result<()> {
        let approval = self
            .approval
            .as_deref()
            .map(json_escape)
            .unwrap_or_else(|| "null".into());
        self.publish(
            "FAIL",
            &format!(
                ",\n  \"approval_sha256\": {approval},\n  \"error\": {}",
                json_escape(error)
            ),
        )
    }
}
