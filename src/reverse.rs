//! Reverse names for PTR lookups.

use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The name that holds the PTR record of an address
///
/// For IPv4 the octets come in reverse order under `in-addr.arpa`: `192.0.2.1` becomes
/// `1.2.0.192.in-addr.arpa`. For IPv6 the 32 hex digits come in reverse order, one per label,
/// under `ip6.arpa`.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa", d, c, b, a)
        }
        IpAddr::V6(v6) => {
            let mut name = String::with_capacity(73);
            for byte in v6.octets().iter().rev() {
                // Writing to a String cannot fail.
                let _ = write!(name, "{:x}.{:x}.", byte & 0x0f, byte >> 4);
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

/// The address that a reverse name stands for, the opposite of [`reverse_name`]
///
/// Returns `None` when the name is not a complete reverse name. A trailing dot and the case of the
/// letters do not matter.
pub fn parse_reverse_name(name: &str) -> Option<IpAddr> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    if let Some(rest) = name.strip_suffix(".in-addr.arpa") {
        let labels: Vec<&str> = rest.split('.').collect();
        if labels.len() != 4 {
            return None;
        }
        let mut octets = [0u8; 4];
        for (octet, label) in octets.iter_mut().zip(labels.iter().rev()) {
            // `u8::from_str` also accepts a leading plus sign, which no label has.
            if label.is_empty() || !label.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            *octet = label.parse().ok()?;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    if let Some(rest) = name.strip_suffix(".ip6.arpa") {
        let labels: Vec<&str> = rest.split('.').collect();
        if labels.len() != 32 {
            return None;
        }
        let mut octets = [0u8; 16];
        // The last label is the first nibble of the address.
        for (index, label) in labels.iter().rev().enumerate() {
            let mut chars = label.chars();
            let nibble = chars.next()?.to_digit(16)?;
            if chars.next().is_some() {
                return None;
            }
            octets[index / 2] |= (nibble as u8) << if index % 2 == 0 { 4 } else { 0 };
        }
        return Some(IpAddr::V6(Ipv6Addr::from(octets)));
    }
    None
}
