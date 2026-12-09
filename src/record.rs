//! Record types and the parser for one resource record.

use crate::error::Error;
use crate::name::read_name;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A record (IPv4 address)
pub const DNS_TYPE_A: u16 = 1;
/// NS record (name server)
pub const DNS_TYPE_NS: u16 = 2;
/// CNAME record (canonical name, an alias)
pub const DNS_TYPE_CNAME: u16 = 5;
/// SOA record (start of authority)
pub const DNS_TYPE_SOA: u16 = 6;
/// PTR record (reverse name)
pub const DNS_TYPE_PTR: u16 = 12;
/// MX record (mail exchange)
pub const DNS_TYPE_MX: u16 = 15;
/// TXT record (text, used for SPF, DKIM, DMARC and more)
pub const DNS_TYPE_TXT: u16 = 16;
/// AAAA record (IPv6 address)
pub const DNS_TYPE_AAAA: u16 = 28;
/// SRV record (where a service runs, RFC 2782)
pub const DNS_TYPE_SRV: u16 = 33;
/// OPT pseudo record (EDNS0)
pub const DNS_TYPE_OPT: u16 = 41;
/// CAA record (which CAs may issue certificates)
pub const DNS_TYPE_CAA: u16 = 257;
/// The Internet class, the only class this crate asks for
pub const DNS_CLASS_IN: u16 = 1;

/// The type of a record, as asked in a query
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(clippy::upper_case_acronyms)]
pub enum RecordType {
    /// IPv4 address
    A,
    /// Name server
    NS,
    /// Canonical name
    CNAME,
    /// Start of authority
    SOA,
    /// Reverse name
    PTR,
    /// Mail exchange
    MX,
    /// Text
    TXT,
    /// IPv6 address
    AAAA,
    /// Certification authority authorization
    CAA,
    /// Any other type, by its number. Use [`RecordType::from`] to build it: that turns the number
    /// of a known type into the known variant. SRV has no variant, see [`RecordType::SRV`].
    Other(u16),
}

impl RecordType {
    /// Service location (RFC 2782). This is the number 33 as `Other(33)`. It is a constant and
    /// not a variant, so the variants of the enum stay as they were. `RecordType::from(33)` gives
    /// the same value, and it can be used in a `match` like a variant.
    pub const SRV: RecordType = RecordType::Other(DNS_TYPE_SRV);

    /// The number of the type on the wire
    pub fn code(self) -> u16 {
        match self {
            RecordType::A => DNS_TYPE_A,
            RecordType::NS => DNS_TYPE_NS,
            RecordType::CNAME => DNS_TYPE_CNAME,
            RecordType::SOA => DNS_TYPE_SOA,
            RecordType::PTR => DNS_TYPE_PTR,
            RecordType::MX => DNS_TYPE_MX,
            RecordType::TXT => DNS_TYPE_TXT,
            RecordType::AAAA => DNS_TYPE_AAAA,
            RecordType::CAA => DNS_TYPE_CAA,
            RecordType::Other(code) => code,
        }
    }
}

impl From<u16> for RecordType {
    fn from(code: u16) -> Self {
        match code {
            DNS_TYPE_A => RecordType::A,
            DNS_TYPE_NS => RecordType::NS,
            DNS_TYPE_CNAME => RecordType::CNAME,
            DNS_TYPE_SOA => RecordType::SOA,
            DNS_TYPE_PTR => RecordType::PTR,
            DNS_TYPE_MX => RecordType::MX,
            DNS_TYPE_TXT => RecordType::TXT,
            DNS_TYPE_AAAA => RecordType::AAAA,
            DNS_TYPE_CAA => RecordType::CAA,
            other => RecordType::Other(other),
        }
    }
}

impl From<RecordType> for u16 {
    fn from(record_type: RecordType) -> Self {
        record_type.code()
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordType::A => write!(f, "A"),
            RecordType::NS => write!(f, "NS"),
            RecordType::CNAME => write!(f, "CNAME"),
            RecordType::SOA => write!(f, "SOA"),
            RecordType::PTR => write!(f, "PTR"),
            RecordType::MX => write!(f, "MX"),
            RecordType::TXT => write!(f, "TXT"),
            RecordType::AAAA => write!(f, "AAAA"),
            RecordType::CAA => write!(f, "CAA"),
            RecordType::Other(DNS_TYPE_SRV) => write!(f, "SRV"),
            RecordType::Other(code) => write!(f, "TYPE{}", code),
        }
    }
}

/// The data of a TXT record: one or more character-strings of up to 255 bytes each
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtRecord {
    /// The character-strings in the order of the record
    pub strings: Vec<Vec<u8>>,
}

impl TxtRecord {
    /// The strings joined without a separator. This is the value of the record for SPF (RFC 7208)
    /// and DKIM (RFC 6376): a key longer than 255 bytes is stored as several strings.
    pub fn joined(&self) -> Vec<u8> {
        self.strings.concat()
    }

    /// The strings joined without a separator, as text. Bytes that are not UTF-8 become U+FFFD.
    pub fn to_string_lossy(&self) -> String {
        String::from_utf8_lossy(&self.joined()).into_owned()
    }
}

impl fmt::Display for TxtRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string_lossy())
    }
}

/// The data of an SOA record
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoaRecord {
    /// Primary name server of the zone
    pub primary: String,
    /// Mailbox of the person in charge, with the first dot in place of the `@`
    pub mailbox: String,
    /// Version number of the zone
    pub serial: u32,
    /// Seconds before a secondary server asks again
    pub refresh: u32,
    /// Seconds before a failed refresh is tried again
    pub retry: u32,
    /// Seconds after which a secondary server stops answering for the zone
    pub expire: u32,
    /// Seconds that a negative answer may be kept (RFC 2308)
    pub minimum: u32,
}

/// The data of an SRV record (RFC 2782): where a service runs
///
/// The owner name of the record says which service it is, for example `_imaps._tcp.example.org`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrvRecord {
    /// Priority of the host. The lowest number is tried first.
    pub priority: u16,
    /// Weight among hosts of the same priority. A higher weight gets more of the load.
    pub weight: u16,
    /// The port of the service on the host
    pub port: u16,
    /// The name of the host. The root (the empty string) means that the service is not available
    /// at this domain, see [`SrvRecord::is_unavailable`].
    pub target: String,
}

impl SrvRecord {
    /// True when the target is the root name. The domain says that it does not offer the service
    /// (RFC 2782, "a Target of `.` means that the service is decidedly not available").
    pub fn is_unavailable(&self) -> bool {
        self.target.is_empty()
    }
}

/// DNS record data variants
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[allow(clippy::upper_case_acronyms)]
pub enum RecordData {
    /// MX record with priority and server hostname
    MX {
        /// Priority value (lower is preferred)
        priority: u16,
        /// Server hostname
        server: String,
    },
    /// A record with IPv4 address
    A(Ipv4Addr),
    /// AAAA record with IPv6 address
    AAAA(Ipv6Addr),
    /// CNAME record: the name is an alias of this name
    CNAME(String),
    /// NS record: a name server of the zone
    NS(String),
    /// PTR record: the name that belongs to a reverse name
    PTR(String),
    /// TXT record
    TXT(TxtRecord),
    /// SOA record
    SOA(SoaRecord),
    /// CAA record
    CAA {
        /// Flags, bit 7 is the critical flag
        flags: u8,
        /// The property, for example `issue`, `issuewild` or `iodef`
        tag: String,
        /// The value of the property. Bytes that are not UTF-8 become U+FFFD.
        value: String,
    },
    /// SRV record
    SRV(SrvRecord),
    /// Unknown record type
    Unknown,
}

impl fmt::Display for RecordData {
    /// The data as a DNS tool writes it: an address, `10 mail.example.org` for MX, the joined text
    /// of a TXT record, a name for CNAME, NS and PTR, the seven fields of an SOA record, and
    /// `0 issue "pki.goog"` for CAA, and `5 0 993 imap.example.org` (priority, weight, port and
    /// host) for SRV. The root name is written `.`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn name(name: &str) -> &str {
            if name.is_empty() {
                "."
            } else {
                name
            }
        }
        match self {
            RecordData::MX { priority, server } => write!(f, "{} {}", priority, name(server)),
            RecordData::A(ip) => write!(f, "{}", ip),
            RecordData::AAAA(ip) => write!(f, "{}", ip),
            RecordData::CNAME(target) | RecordData::NS(target) | RecordData::PTR(target) => {
                f.write_str(name(target))
            }
            RecordData::TXT(txt) => write!(f, "{}", txt),
            RecordData::SOA(soa) => write!(
                f,
                "{} {} {} {} {} {} {}",
                name(&soa.primary),
                name(&soa.mailbox),
                soa.serial,
                soa.refresh,
                soa.retry,
                soa.expire,
                soa.minimum
            ),
            RecordData::CAA { flags, tag, value } => write!(f, "{} {} \"{}\"", flags, tag, value),
            RecordData::SRV(srv) => write!(
                f,
                "{} {} {} {}",
                srv.priority,
                srv.weight,
                srv.port,
                name(&srv.target)
            ),
            RecordData::Unknown => f.write_str("(unknown record type)"),
        }
    }
}

/// DNS record structure
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// The name that owns the record
    pub name: String,
    /// DNS record type
    pub record_type: u16,
    /// The class, 1 for the Internet
    pub class: u16,
    /// Seconds that the record may be kept
    pub ttl: u32,
    /// Record data based on type
    pub data: RecordData,
}

impl DnsRecord {
    /// The type of the record
    pub fn rtype(&self) -> RecordType {
        RecordType::from(self.record_type)
    }

    /// The IP address, for an A or AAAA record
    pub fn ip_addr(&self) -> Option<IpAddr> {
        match &self.data {
            RecordData::A(ip) => Some(IpAddr::V4(*ip)),
            RecordData::AAAA(ip) => Some(IpAddr::V6(*ip)),
            _ => None,
        }
    }
}

fn be_u16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

fn be_u32(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Parse DNS answer record
///
/// Reads the record at `pos` and returns it with the position behind it. Every length and every
/// compression pointer is checked against the buffer.
pub fn parse_answer(buffer: &[u8], pos: usize) -> Result<(DnsRecord, usize), Error> {
    let (name, pos) = read_name(buffer, pos)?;

    // type (2), class (2), TTL (4), data length (2)
    let fixed = buffer.get(pos..pos + 10).ok_or(Error::MalformedPacket)?;
    let record_type = be_u16(&fixed[0..2]);
    let class = be_u16(&fixed[2..4]);
    let ttl = be_u32(&fixed[4..8]);
    let data_len = be_u16(&fixed[8..10]) as usize;

    let start = pos + 10;
    let end = start + data_len;
    if end > buffer.len() {
        return Err(Error::MalformedPacket);
    }

    let data = parse_data(buffer, start, end, record_type)?;
    Ok((
        DnsRecord {
            name,
            record_type,
            class,
            ttl,
            data,
        },
        end,
    ))
}

/// Reads a name inside record data. The name has to end inside the data.
fn name_in_data(buffer: &[u8], start: usize, end: usize) -> Result<(String, usize), Error> {
    let (name, after) = read_name(buffer, start)?;
    if after > end {
        return Err(Error::MalformedPacket);
    }
    Ok((name, after))
}

fn parse_data(
    buffer: &[u8],
    start: usize,
    end: usize,
    record_type: u16,
) -> Result<RecordData, Error> {
    let data = &buffer[start..end];
    let record = match record_type {
        DNS_TYPE_MX => {
            if data.len() < 3 {
                return Err(Error::MalformedPacket);
            }
            let priority = be_u16(data);
            let (server, _) = name_in_data(buffer, start + 2, end)?;
            RecordData::MX { priority, server }
        }
        DNS_TYPE_A => {
            let octets: [u8; 4] = data.try_into().map_err(|_| Error::MalformedPacket)?;
            RecordData::A(Ipv4Addr::from(octets))
        }
        DNS_TYPE_AAAA => {
            let octets: [u8; 16] = data.try_into().map_err(|_| Error::MalformedPacket)?;
            RecordData::AAAA(Ipv6Addr::from(octets))
        }
        DNS_TYPE_CNAME => RecordData::CNAME(name_in_data(buffer, start, end)?.0),
        DNS_TYPE_NS => RecordData::NS(name_in_data(buffer, start, end)?.0),
        DNS_TYPE_PTR => RecordData::PTR(name_in_data(buffer, start, end)?.0),
        DNS_TYPE_TXT => {
            let mut strings = Vec::new();
            let mut i = 0;
            while i < data.len() {
                let len = data[i] as usize;
                let text = data.get(i + 1..i + 1 + len).ok_or(Error::MalformedPacket)?;
                strings.push(text.to_vec());
                i += 1 + len;
            }
            RecordData::TXT(TxtRecord { strings })
        }
        DNS_TYPE_SOA => {
            let (primary, after_primary) = name_in_data(buffer, start, end)?;
            let (mailbox, after_mailbox) = name_in_data(buffer, after_primary, end)?;
            let numbers = buffer
                .get(after_mailbox..after_mailbox + 20)
                .filter(|_| after_mailbox + 20 <= end)
                .ok_or(Error::MalformedPacket)?;
            RecordData::SOA(SoaRecord {
                primary,
                mailbox,
                serial: be_u32(&numbers[0..4]),
                refresh: be_u32(&numbers[4..8]),
                retry: be_u32(&numbers[8..12]),
                expire: be_u32(&numbers[12..16]),
                minimum: be_u32(&numbers[16..20]),
            })
        }
        DNS_TYPE_CAA => {
            if data.len() < 2 {
                return Err(Error::MalformedPacket);
            }
            let tag_len = data[1] as usize;
            let tag = data.get(2..2 + tag_len).ok_or(Error::MalformedPacket)?;
            RecordData::CAA {
                flags: data[0],
                tag: String::from_utf8_lossy(tag).into_owned(),
                value: String::from_utf8_lossy(&data[2 + tag_len..]).into_owned(),
            }
        }
        DNS_TYPE_SRV => {
            // Priority, weight and port take 6 bytes. The name takes at least the final zero.
            if data.len() < 7 {
                return Err(Error::MalformedPacket);
            }
            let (target, _) = name_in_data(buffer, start + 6, end)?;
            RecordData::SRV(SrvRecord {
                priority: be_u16(&data[0..2]),
                weight: be_u16(&data[2..4]),
                port: be_u16(&data[4..6]),
                target,
            })
        }
        // Unknown types are skipped by their length.
        _ => RecordData::Unknown,
    };
    Ok(record)
}
