//! Bounded runtime audit queue. Keep supervising children even if the log
//! consumer stalls. After shutdown, delivery ends on completion, failure
//! or explicit cancellation, never on elapsed wall time.
use crate::manifest::Result;
use std::fs::File;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender},
    Arc,
};
use std::thread::JoinHandle;
use std::time::Duration;

pub struct Events {
    sender: Option<SyncSender<String>>,
    failed: Arc<AtomicBool>,
    worker: JoinHandle<()>,
    drained: Receiver<()>,
}
impl Events {
    pub fn new() -> Result<Self> {
        let fd = unsafe { libc::fcntl(1, libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Self::with_output(unsafe { File::from_raw_fd(fd) })
    }

    fn with_output(mut output: impl Write + Send + 'static) -> Result<Self> {
        let (done, drained) = sync_channel(1);
        let (sender, receiver) = sync_channel::<String>(32);
        let failed = Arc::new(AtomicBool::new(false));
        let failure = Arc::clone(&failed);
        let worker = std::thread::Builder::new()
            .name("wros-audit".into())
            .spawn(move || {
                for message in receiver {
                    if output.write_all(message.as_bytes()).is_err() {
                        failure.store(true, Ordering::Release);
                        break;
                    }
                }
                let _ = done.send(());
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            sender: Some(sender),
            failed,
            worker,
            drained,
        })
    }
    pub fn send(&self, mut message: String) {
        if message.len() > 32767 {
            self.failed.store(true, Ordering::Release);
            return;
        }
        message.push('\n');
        if self
            .sender
            .as_ref()
            .is_none_or(|sender| sender.try_send(message).is_err())
        {
            self.failed.store(true, Ordering::Release);
        }
    }
    pub fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }
    pub fn finish(self) -> Result<()> {
        self.finish_when(crate::supervisor::stopping)
    }

    fn finish_when(mut self, cancelled: impl Fn() -> bool) -> Result<()> {
        self.sender.take();
        loop {
            // The wake interval only observes cancellation and a saturated queue.
            // A busy scheduler or slow durable medium cannot invalidate a receipt.
            match self.drained.recv_timeout(Duration::from_millis(20)) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) if self.failed() || cancelled() => {
                    return Err("runtime audit delivery interrupted; VM shutdown has completed".into());
                }
                Err(RecvTimeoutError::Timeout) => continue,
            }
        }
        if self.worker.join().is_err() || self.failed.load(Ordering::Acquire) {
            return Err("runtime audit delivery failed; VM shutdown has completed".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Held(Receiver<()>, SyncSender<Vec<u8>>);

    impl Write for Held {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.recv().map_err(|_| std::io::ErrorKind::BrokenPipe)?;
            self.1.send(bytes.to_vec()).map_err(|_| std::io::ErrorKind::BrokenPipe)?;
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn delayed_delivery_has_no_wall_limit() {
        let (release, waiting) = sync_channel(1);
        let (writer, read) = sync_channel(1);
        let events = Events::with_output(Held(waiting, writer)).unwrap();
        events.send("complete".into());
        let (result, observed) = sync_channel(1);
        let handle = std::thread::spawn(move || result.send(events.finish_when(|| false)).unwrap());
        assert_eq!(observed.recv_timeout(Duration::from_millis(750)), Err(RecvTimeoutError::Timeout));
        release.send(()).unwrap();
        observed.recv_timeout(Duration::from_secs(10)).unwrap().unwrap();
        assert_eq!(read.recv().unwrap(), b"complete\n");
        handle.join().unwrap();
    }

    #[test]
    fn explicit_stop_cancels_a_blocked_sink() {
        let (_hold, waiting) = sync_channel(1);
        let (writer, _read) = sync_channel(1);
        let events = Events::with_output(Held(waiting, writer)).unwrap();
        events.send("blocked".into());
        assert!(events.finish_when(|| true).unwrap_err().contains("interrupted"));
    }

    #[test]
    fn sink_errors_and_queue_saturation_cannot_pass() {
        for flood in [false, true] {
            let (release, waiting) = sync_channel(1);
            let (writer, _read) = sync_channel(1);
            let events = Events::with_output(Held(waiting, writer)).unwrap();
            for _ in 0..if flood { 64 } else { 1 } {
                events.send("message".into());
            }
            if !flood {
                drop(release);
            }
            assert!(events.finish_when(|| false).is_err());
        }
    }
}
