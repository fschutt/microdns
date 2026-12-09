//! Random bytes for query ids, from the operating system, with the standard library only.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};

/// Fills the buffer with random bytes.
///
/// On Unix the bytes come from `/dev/urandom`. If that fails, or on other platforms, they come
/// from the random keys that the standard library draws from the operating system for every
/// `RandomState`, mixed with the clock.
pub(crate) fn fill(buffer: &mut [u8]) {
    if os_random(buffer).is_err() {
        fallback_random(buffer);
    }
}

/// A random 16-bit query id.
pub(crate) fn random_id() -> u16 {
    let mut bytes = [0u8; 2];
    fill(&mut bytes);
    u16::from_be_bytes(bytes)
}

#[cfg(unix)]
fn os_random(buffer: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(buffer)
}

#[cfg(not(unix))]
fn os_random(_buffer: &mut [u8]) -> std::io::Result<()> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}

fn fallback_random(buffer: &mut [u8]) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for (index, chunk) in buffer.chunks_mut(8).enumerate() {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_usize(index);
        hasher.write_u128(nanos);
        let bytes = hasher.finish().to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}
