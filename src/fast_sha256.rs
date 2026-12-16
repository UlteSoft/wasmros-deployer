//! Accelerated offline SHA-256 engine for deployment ELF/module verification.
//!
//! Uses Intel SHA-NI (`sha`, `sse4.1`, `ssse3`) with runtime feature detection
//! when running on supported `x86` / `x86_64` CPUs, and falls back to `sha2`
//! everywhere else. Also provides single-pass `mmap` + `fstat` invariance hashing.

use crate::manifest::Result;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, MetadataExt};

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[rustfmt::skip]
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[inline]
pub fn sha_ni_active() -> bool {
    std::arch::is_x86_feature_detected!("sha")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("ssse3")
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
#[inline]
pub fn sha_ni_active() -> bool {
    false
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "sha,sse4.1,ssse3")]
unsafe fn compress_blocks_sha_ni(state: &mut [u32; 8], blocks: &[u8]) {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    #[inline(always)]
    unsafe fn rounds4(abef: &mut __m128i, cdgh: &mut __m128i, msg: __m128i, k_off: usize) {
        let k = _mm_loadu_si128(K.as_ptr().add(k_off).cast());
        let wk = _mm_add_epi32(msg, k);
        *cdgh = _mm_sha256rnds2_epu32(*cdgh, *abef, wk);
        let wk2 = _mm_shuffle_epi32(wk, 0x0e);
        *abef = _mm_sha256rnds2_epu32(*abef, *cdgh, wk2);
    }

    #[inline(always)]
    unsafe fn next_words(m_msg1_ready: __m128i, m_prev: __m128i, m_cur: __m128i) -> __m128i {
        let tmp = _mm_add_epi32(m_msg1_ready, _mm_alignr_epi8(m_cur, m_prev, 4));
        _mm_sha256msg2_epu32(tmp, m_cur)
    }

    let bswap = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    let mut abef = _mm_set_epi32(
        state[0] as i32,
        state[1] as i32,
        state[4] as i32,
        state[5] as i32,
    );
    let mut cdgh = _mm_set_epi32(
        state[2] as i32,
        state[3] as i32,
        state[6] as i32,
        state[7] as i32,
    );

    for chunk in blocks.chunks_exact(64) {
        let abef_save = abef;
        let cdgh_save = cdgh;
        let base = chunk.as_ptr();

        let mut m0 = _mm_shuffle_epi8(_mm_loadu_si128(base.cast()), bswap);
        rounds4(&mut abef, &mut cdgh, m0, 0);

        let mut m1 = _mm_shuffle_epi8(_mm_loadu_si128(base.add(16).cast()), bswap);
        rounds4(&mut abef, &mut cdgh, m1, 4);
        m0 = _mm_sha256msg1_epu32(m0, m1);

        let mut m2 = _mm_shuffle_epi8(_mm_loadu_si128(base.add(32).cast()), bswap);
        rounds4(&mut abef, &mut cdgh, m2, 8);
        m1 = _mm_sha256msg1_epu32(m1, m2);

        let mut m3 = _mm_shuffle_epi8(_mm_loadu_si128(base.add(48).cast()), bswap);
        m0 = next_words(m0, m2, m3);
        rounds4(&mut abef, &mut cdgh, m3, 12);
        m2 = _mm_sha256msg1_epu32(m2, m3);

        // Rounds 16..63: rolling (W_k, W_{k+4}, W_{k+8}, W_{k+12}) across m0..m3.
        m1 = next_words(m1, m3, m0);
        rounds4(&mut abef, &mut cdgh, m0, 16);
        m3 = _mm_sha256msg1_epu32(m3, m0);

        m2 = next_words(m2, m0, m1);
        rounds4(&mut abef, &mut cdgh, m1, 20);
        m0 = _mm_sha256msg1_epu32(m0, m1);

        m3 = next_words(m3, m1, m2);
        rounds4(&mut abef, &mut cdgh, m2, 24);
        m1 = _mm_sha256msg1_epu32(m1, m2);

        m0 = next_words(m0, m2, m3);
        rounds4(&mut abef, &mut cdgh, m3, 28);
        m2 = _mm_sha256msg1_epu32(m2, m3);

        m1 = next_words(m1, m3, m0);
        rounds4(&mut abef, &mut cdgh, m0, 32);
        m3 = _mm_sha256msg1_epu32(m3, m0);

        m2 = next_words(m2, m0, m1);
        rounds4(&mut abef, &mut cdgh, m1, 36);
        m0 = _mm_sha256msg1_epu32(m0, m1);

        m3 = next_words(m3, m1, m2);
        rounds4(&mut abef, &mut cdgh, m2, 40);
        m1 = _mm_sha256msg1_epu32(m1, m2);

        m0 = next_words(m0, m2, m3);
        rounds4(&mut abef, &mut cdgh, m3, 44);
        m2 = _mm_sha256msg1_epu32(m2, m3);

        m1 = next_words(m1, m3, m0);
        rounds4(&mut abef, &mut cdgh, m0, 48);
        m3 = _mm_sha256msg1_epu32(m3, m0);

        m2 = next_words(m2, m0, m1);
        rounds4(&mut abef, &mut cdgh, m1, 52);

        m3 = next_words(m3, m1, m2);
        rounds4(&mut abef, &mut cdgh, m2, 56);

        rounds4(&mut abef, &mut cdgh, m3, 60);

        abef = _mm_add_epi32(abef, abef_save);
        cdgh = _mm_add_epi32(cdgh, cdgh_save);
    }

    state[0] = _mm_extract_epi32(abef, 3) as u32;
    state[1] = _mm_extract_epi32(abef, 2) as u32;
    state[2] = _mm_extract_epi32(cdgh, 3) as u32;
    state[3] = _mm_extract_epi32(cdgh, 2) as u32;
    state[4] = _mm_extract_epi32(abef, 1) as u32;
    state[5] = _mm_extract_epi32(abef, 0) as u32;
    state[6] = _mm_extract_epi32(cdgh, 1) as u32;
    state[7] = _mm_extract_epi32(cdgh, 0) as u32;
}

#[derive(Clone)]
enum Inner {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    ShaNi {
        state: [u32; 8],
        buf: [u8; 64],
        buf_len: usize,
        total_len: u64,
    },
    Software(Sha256),
}

#[derive(Clone)]
pub struct FastSha256(Inner);

impl Default for FastSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl FastSha256 {
    pub fn new() -> Self {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        if sha_ni_active() {
            return Self(Inner::ShaNi {
                state: IV,
                buf: [0u8; 64],
                buf_len: 0,
                total_len: 0,
            });
        }
        let _ = IV;
        Self(Inner::Software(Sha256::new()))
    }

    pub fn update(&mut self, data: &[u8]) {
        match &mut self.0 {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Inner::ShaNi {
                state,
                buf,
                buf_len,
                total_len,
            } => {
                let mut data = data;
                *total_len = total_len.wrapping_add(data.len() as u64);
                if *buf_len > 0 {
                    let take = (64 - *buf_len).min(data.len());
                    buf[*buf_len..*buf_len + take].copy_from_slice(&data[..take]);
                    *buf_len += take;
                    data = &data[take..];
                    if *buf_len == 64 {
                        unsafe { compress_blocks_sha_ni(state, buf) };
                        *buf_len = 0;
                    }
                }
                let full_len = (data.len() / 64) * 64;
                if full_len > 0 {
                    unsafe { compress_blocks_sha_ni(state, &data[..full_len]) };
                    data = &data[full_len..];
                }
                if !data.is_empty() {
                    buf[..data.len()].copy_from_slice(data);
                    *buf_len = data.len();
                }
            }
            Inner::Software(hasher) => hasher.update(data),
        }
    }

    pub fn finalize_bytes(self) -> [u8; 32] {
        match self.0 {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            Inner::ShaNi {
                mut state,
                mut buf,
                buf_len,
                total_len,
            } => {
                let bit_len = total_len.wrapping_mul(8);
                buf[buf_len] = 0x80;
                for slot in &mut buf[buf_len + 1..] {
                    *slot = 0;
                }
                if buf_len + 1 > 56 {
                    unsafe { compress_blocks_sha_ni(&mut state, &buf) };
                    buf = [0u8; 64];
                }
                buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
                unsafe { compress_blocks_sha_ni(&mut state, &buf) };
                let mut out = [0u8; 32];
                for (word, slot) in state.iter().zip(out.chunks_exact_mut(4)) {
                    slot.copy_from_slice(&word.to_be_bytes());
                }
                out
            }
            Inner::Software(hasher) => hasher.finalize().into(),
        }
    }

    pub fn finalize_hex(self) -> String {
        encode_hex(&self.finalize_bytes())
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = FastSha256::new();
    h.update(data);
    h.finalize_bytes()
}

pub fn sha256_hex(data: &[u8]) -> String {
    encode_hex(&sha256_bytes(data))
}

struct MmapGuard {
    ptr: *mut libc::c_void,
    len: usize,
}

impl Drop for MmapGuard {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.ptr != libc::MAP_FAILED && self.len > 0 {
            unsafe {
                libc::munmap(self.ptr, self.len);
            }
        }
    }
}

/// Compute SHA-256 hex digest, size, and first 4 bytes of an open regular file descriptor.
/// Uses zero-copy `mmap` (`MADV_SEQUENTIAL`) + `fstat` invariance when mappable,
/// falling back to a 256 KiB positional `read_at` loop without mutating the file offset.
pub fn sha256_file_fd(file: &File, max_bytes: Option<u64>) -> Result<(String, u64, [u8; 4])> {
    let before = file.metadata().map_err(|e| e.to_string())?;
    if !before.is_file() {
        return Err("expected a regular file for SHA-256 verification".into());
    }
    let size = before.len();
    if let Some(cap) = max_bytes {
        if size > cap {
            return Err(format!("file size {size} exceeds cap {cap}"));
        }
    }
    let mut magic = [0u8; 4];
    if size > 0 {
        let fd = file.as_raw_fd();
        if size <= isize::MAX as u64 {
            let map_len = size as usize;
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    map_len,
                    libc::PROT_READ,
                    libc::MAP_PRIVATE,
                    fd,
                    0,
                )
            };
            if ptr != libc::MAP_FAILED && !ptr.is_null() {
                let _guard = MmapGuard { ptr, len: map_len };
                if map_len >= (1 << 20) {
                    unsafe {
                        libc::madvise(ptr, map_len, libc::MADV_SEQUENTIAL);
                    }
                }
                let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), map_len) };
                let n_magic = slice.len().min(4);
                magic[..n_magic].copy_from_slice(&slice[..n_magic]);
                let hex = sha256_hex(slice);
                verify_snapshot(file, &before)?;
                return Ok((hex, size, magic));
            }
            // A mapping at address zero cannot back a Rust slice.
            if ptr.is_null() {
                unsafe { libc::munmap(ptr, map_len); }
            }
        }
    }
    hash_positional(file, &before)
}

fn verify_snapshot(file: &File, before: &std::fs::Metadata) -> Result<()> {
    let after = file.metadata().map_err(|e| e.to_string())?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.size() != after.size()
        || before.mtime() != after.mtime()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime() != after.ctime()
        || before.ctime_nsec() != after.ctime_nsec()
    {
        return Err("file changed during SHA-256 read".into());
    }
    Ok(())
}

// Bound the fallback by the approved initial length, even when the file
// grows during the read. Do not consume or alter the descriptor's offset.
fn hash_positional(file: &File, before: &std::fs::Metadata) -> Result<(String, u64, [u8; 4])> {
    let mut magic = [0u8; 4];
    let mut hasher = FastSha256::new();
    let size = before.len();
    let mut buf = vec![0u8; size.min(256 * 1024) as usize];
    let mut offset = 0u64;
    while offset < size {
        let remaining = (size - offset).min(buf.len() as u64) as usize;
        let n = match file.read_at(&mut buf[..remaining], offset) {
            Ok(0) => return Err("file truncated during SHA-256 read".into()),
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        };
        if offset < 4 {
            let start = offset as usize;
            let take = (4 - start).min(n);
            magic[start..start + take].copy_from_slice(&buf[..take]);
        }
        hasher.update(&buf[..n]);
        offset += n as u64;
    }
    verify_snapshot(file, before)?;
    Ok((hasher.finalize_hex(), size, magic))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn positional_matches_mapping_and_rejects_size_changes() {
        use std::io::{Seek, SeekFrom};
        let path = std::env::temp_dir().join(format!("wros-sha256-{}", std::process::id()));
        let mut file = File::options().read(true).write(true).create_new(true).open(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        file.seek(SeekFrom::Start(13)).unwrap();
        let data = (0..(1 << 20) + 9).map(|i| (i ^ (i >> 8)) as u8).collect::<Vec<_>>();
        for size in [0, 1, 3, 4, 64, 262143, 262144, 262145, data.len()] {
            file.set_len(0).unwrap();
            file.write_all_at(&data[..size], 0).unwrap();
            let length = size as u64;
            let meta = file.metadata().unwrap();
            let mapped = sha256_file_fd(&file, Some(length)).unwrap();
            assert_eq!(hash_positional(&file, &meta).unwrap(), mapped);
            assert_eq!(mapped.0, format!("{:x}", Sha256::digest(&data[..size])));
            assert_eq!(mapped.1, length);
            let mut magic = [0; 4];
            magic[..size.min(4)].copy_from_slice(&data[..size.min(4)]);
            assert_eq!(mapped.2, magic);
            assert_eq!(file.stream_position().unwrap(), 13);
            file.set_len(length + 1).unwrap();
            assert!(hash_positional(&file, &meta).is_err());
            assert!(sha256_file_fd(&file, Some(length)).is_err());
            if size != 0 {
                file.set_len(length - 1).unwrap();
                assert!(hash_positional(&file, &meta).is_err());
            }
        }
    }

    #[test]
    fn fast_sha256_matches_sha2_across_boundaries() {
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let lengths = [0usize, 1, 2, 3, 55, 56, 57, 63, 64, 65, 119, 120, 128, 129, 1024, 4099];
        for len in lengths {
            let mut input = vec![0u8; len];
            for b in &mut input {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                *b = seed as u8;
            }
            let expected: [u8; 32] = Sha256::digest(&input).into();
            assert_eq!(sha256_bytes(&input), expected, "single-shot len={len}");

            let mut chunked = FastSha256::new();
            let mut at = 0;
            let mut step = 1;
            while at < input.len() {
                let end = (at + step).min(input.len());
                chunked.update(&input[at..end]);
                at = end;
                step = (step * 3) % 73 + 1;
            }
            assert_eq!(chunked.finalize_bytes(), expected, "chunked len={len}");
        }
    }
}
