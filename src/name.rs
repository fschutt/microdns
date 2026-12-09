//! Reading and writing DNS names.
//!
//! Names are `String`s in presentation form: labels joined by dots, no trailing dot, the root is
//! the empty string. A dot or a backslash inside a label is written `\.` or `\\`. A byte that is
//! not printable ASCII is written `\DDD` with three decimal digits. So a name is always plain
//! ASCII and always maps back to the same bytes.

use crate::error::Error;
use std::fmt::Write;

/// The longest name on the wire in bytes, with the length bytes and the final zero.
const MAX_NAME_LEN: usize = 255;
/// The longest label in bytes.
const MAX_LABEL_LEN: usize = 63;
/// How many compression pointers one name may follow before it counts as a loop.
const MAX_POINTER_JUMPS: usize = 32;

/// Parse DNS name from buffer
///
/// Reads the name that starts at `pos` and follows compression pointers. The name is in the form
/// that the records use: labels joined by dots, no trailing dot, `\.` and `\\` for a dot and a
/// backslash inside a label, `\DDD` for a byte that is not printable ASCII. The root is the empty
/// string.
pub fn parse_dns_name(buffer: &[u8], pos: usize) -> Result<String, Error> {
    Ok(read_name(buffer, pos)?.0)
}

/// Reads the name that starts at `start`, follows compression pointers, and returns the name and
/// the position behind it in the original byte stream.
///
/// Every access is bounds-checked. A pointer chain is cut after `MAX_POINTER_JUMPS` jumps and a
/// name is cut at 255 bytes, so a loop of pointers ends in an error and never in a hang.
pub(crate) fn read_name(buffer: &[u8], start: usize) -> Result<(String, usize), Error> {
    let mut pos = start;
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    // The final zero byte counts, so an empty name is one byte long.
    let mut wire_len = 1;
    let mut name = String::new();

    loop {
        let len = *buffer.get(pos).ok_or(Error::MalformedPacket)? as usize;
        match len & 0xC0 {
            0x00 => {
                pos += 1;
                if len == 0 {
                    break;
                }
                let label = buffer.get(pos..pos + len).ok_or(Error::MalformedPacket)?;
                wire_len += len + 1;
                if wire_len > MAX_NAME_LEN {
                    return Err(Error::MalformedPacket);
                }
                if !name.is_empty() {
                    name.push('.');
                }
                for &byte in label {
                    push_byte(&mut name, byte);
                }
                pos += len;
            }
            0xC0 => {
                let low = *buffer.get(pos + 1).ok_or(Error::MalformedPacket)? as usize;
                if end.is_none() {
                    end = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(Error::MalformedPacket);
                }
                pos = ((len & 0x3F) << 8) | low;
            }
            // 0x40 and 0x80 are reserved label types.
            _ => return Err(Error::MalformedPacket),
        }
    }

    // Without a pointer the name ends behind its zero byte, where `pos` stands now.
    Ok((name, end.unwrap_or(pos)))
}

/// Appends one byte of a label in presentation form.
fn push_byte(name: &mut String, byte: u8) {
    match byte {
        b'.' | b'\\' => {
            name.push('\\');
            name.push(byte as char);
        }
        0x21..=0x7e => name.push(byte as char),
        _ => {
            // Writing to a String cannot fail.
            let _ = write!(name, "\\{:03}", byte);
        }
    }
}

/// Writes a name in presentation form as labels, with the final zero byte and without
/// compression.
pub(crate) fn encode_name(name: &str, out: &mut Vec<u8>) -> Result<(), Error> {
    let start = out.len();
    let bytes = name.as_bytes();

    // The root.
    if bytes.is_empty() || bytes == b"." {
        out.push(0);
        return Ok(());
    }

    let mut label: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                if label.is_empty() {
                    return Err(Error::InvalidName);
                }
                flush_label(&mut label, out, start)?;
                i += 1;
            }
            b'\\' => {
                let next = *bytes.get(i + 1).ok_or(Error::InvalidName)?;
                if next.is_ascii_digit() {
                    let digits = bytes.get(i + 1..i + 4).ok_or(Error::InvalidName)?;
                    if !digits.iter().all(u8::is_ascii_digit) {
                        return Err(Error::InvalidName);
                    }
                    let value = digits
                        .iter()
                        .fold(0u32, |acc, d| acc * 10 + u32::from(d - b'0'));
                    label.push(u8::try_from(value).map_err(|_| Error::InvalidName)?);
                    i += 4;
                } else {
                    label.push(next);
                    i += 2;
                }
            }
            byte => {
                label.push(byte);
                i += 1;
            }
        }
        if label.len() > MAX_LABEL_LEN {
            return Err(Error::InvalidName);
        }
    }
    if !label.is_empty() {
        flush_label(&mut label, out, start)?;
    }
    out.push(0);
    if out.len() - start > MAX_NAME_LEN {
        return Err(Error::InvalidName);
    }
    Ok(())
}

fn flush_label(label: &mut Vec<u8>, out: &mut Vec<u8>, start: usize) -> Result<(), Error> {
    out.push(label.len() as u8);
    out.extend_from_slice(label);
    label.clear();
    if out.len() - start >= MAX_NAME_LEN {
        return Err(Error::InvalidName);
    }
    Ok(())
}

/// The name in the form that `read_name` gives back: checked, with the escapes made the same way.
pub(crate) fn canonical_name(name: &str) -> Result<String, Error> {
    let mut wire = Vec::new();
    encode_name(name, &mut wire)?;
    // A name that was just encoded always decodes.
    Ok(read_name(&wire, 0)?.0)
}

/// Compares two names in presentation form. DNS names ignore the case of ASCII letters.
pub(crate) fn names_equal(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The name without its first label, or `None` for a name of one label or the root.
pub(crate) fn parent_name(name: &str) -> Option<&str> {
    let bytes = name.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                // `\DDD` is four bytes, `\x` is two.
                i += if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    4
                } else {
                    2
                };
            }
            b'.' => return name.get(i + 1..).filter(|rest| !rest.is_empty()),
            _ => i += 1,
        }
    }
    None
}
