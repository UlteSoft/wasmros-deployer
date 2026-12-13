//! Optional proof from the pinned VM's private main-guest observation channel.
//! A VM-owned schema and template generator define the wire; this module only
//! compares the entire frame with the template for the sealed main digest.
use crate::manifest::Result;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const LIMIT: usize = 512;

// Pin the VM-owned schema, not a second copy of its fields or parser.
const SCHEMA_SHA256: &str = "b7337f450452fc6ef742cd7beda4dae590266b1958fe303787181d240fba1058";

fn probe(runtime: &File, args: &[&str]) -> Option<Vec<u8>> {
    let mut child = Command::new(format!("/proc/self/fd/{}", runtime.as_raw_fd()))
        .args(args).env_clear()
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        match child.try_wait() {
            Ok(Some(value)) => break value,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => { let _ = child.kill(); let _ = child.wait(); return None; }
        }
    };
    if !status.success() { return None; }
    let mut output = Vec::new();
    let stream = child.stdout.take()?;
    let flags = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 { return None; }
    match stream.take((LIMIT + 1) as u64).read_to_end(&mut output) {
        Ok(_) => {},
        Err(error) if error.kind() == ErrorKind::WouldBlock => {},
        Err(_) => return None,
    }
    if output.len() > LIMIT || output.last() != Some(&b'\n') || output.iter().filter(|b| **b == b'\n').count() != 1 { return None; }
    Some(output)
}

/// Old runtimes and unavailable contracts simply have no running proof.
pub fn template(runtime: &File, main_sha256: &str) -> Option<Vec<u8>> {
    if main_sha256.len()!=64 || !main_sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) { return None; }
    let schema = probe(runtime, &["--guest-execution-schema"])?;
    if format!("{:x}", Sha256::digest(&schema)) != SCHEMA_SHA256 { return None; }
    let output = probe(runtime, &["--guest-execution-template", main_sha256])?;
    if !output.windows(main_sha256.len()).any(|value| value == main_sha256.as_bytes()) { return None; }
    Some(output)
}

pub enum Poll { Pending, Verified, Closed }
pub struct Observer { reader: UnixStream, expected: Vec<u8>, received: Vec<u8> }
impl Observer {
    pub fn pair(expected: Vec<u8>) -> Result<(Self, UnixStream)> {
        let (reader, writer) = UnixStream::pair().map_err(|error| error.to_string())?;
        reader.set_nonblocking(true).map_err(|error| error.to_string())?;
        Ok((Self { reader, expected, received: Vec::new() }, writer))
    }
    pub fn poll(&mut self) -> Poll {
        let mut chunk = [0u8; 256];
        loop {
            match self.reader.read(&mut chunk) {
                Ok(0) => return if self.received == self.expected { Poll::Verified } else { Poll::Closed },
                Ok(n) => {
                    if n > LIMIT - self.received.len() { return Poll::Closed; }
                    self.received.extend_from_slice(&chunk[..n]);
                    if !self.expected.starts_with(&self.received) { return Poll::Closed; }
                },
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Poll::Pending,
                Err(_) => return Poll::Closed,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    #[test]
    fn frame_requires_exact_bytes_and_closed_writer() {
        let (mut reader, mut writer) = Observer::pair(b"trusted\n".to_vec()).unwrap();
        writer.write_all(b"tru").unwrap();
        assert!(matches!(reader.poll(), Poll::Pending));
        writer.write_all(b"sted\n").unwrap();
        assert!(matches!(reader.poll(), Poll::Pending));
        drop(writer);
        assert!(matches!(reader.poll(), Poll::Verified));
        let (mut reader, mut writer) = Observer::pair(b"trusted\n".to_vec()).unwrap();
        writer.write_all(b"trusted\nextra").unwrap();
        drop(writer);
        assert!(matches!(reader.poll(), Poll::Closed));
    }
}
