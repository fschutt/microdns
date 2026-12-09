//! DNS messages: the header, the question, a whole parsed message, and the query builder.

use crate::error::Error;
use crate::name::{encode_name, read_name};
use crate::random::random_id;
use crate::record::{parse_answer, DnsRecord, RecordType, DNS_CLASS_IN, DNS_TYPE_OPT};

/// The UDP payload size that queries announce in their EDNS0 record. 1232 bytes fit into an IPv6
/// packet of the smallest allowed size without fragmentation ("DNS flag day 2020").
pub const DEFAULT_EDNS_PAYLOAD_SIZE: u16 = 1232;

/// The size of the header in bytes
const HEADER_LEN: usize = 12;
/// The smallest possible question: the root name (1 byte), type and class
const MIN_QUESTION_LEN: usize = 5;
/// The smallest possible record: the root name (1 byte) and ten bytes of fixed fields
const MIN_RECORD_LEN: usize = 11;

/// DNS header structure
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsHeader {
    /// Transaction ID
    pub id: u16,
    /// Flags field
    pub flags: u16,
    /// Number of questions
    pub questions: u16,
    /// Number of answer records
    pub answers: u16,
    /// Number of authority records
    pub authorities: u16,
    /// Number of additional records
    pub additionals: u16,
}

impl DnsHeader {
    /// Reads the header. It does not look at the response code, see [`parse_dns_header`] for
    /// that.
    pub fn parse(buffer: &[u8]) -> Result<DnsHeader, Error> {
        let bytes = buffer.get(..HEADER_LEN).ok_or(Error::MalformedPacket)?;
        let word = |i: usize| u16::from_be_bytes([bytes[i], bytes[i + 1]]);
        Ok(DnsHeader {
            id: word(0),
            flags: word(2),
            questions: word(4),
            answers: word(6),
            authorities: word(8),
            additionals: word(10),
        })
    }

    /// True for a response, false for a query (the QR flag)
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    /// The operation code. 0 is a standard query.
    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0F) as u8
    }

    /// True when the answer comes from a server that is authoritative for the zone (the AA flag)
    pub fn is_authoritative(&self) -> bool {
        self.flags & 0x0400 != 0
    }

    /// True when the answer did not fit and was cut off (the TC flag)
    pub fn is_truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }

    /// True when the query asked the server to resolve the name for us (the RD flag)
    pub fn recursion_desired(&self) -> bool {
        self.flags & 0x0100 != 0
    }

    /// True when the server offers recursion (the RA flag)
    pub fn recursion_available(&self) -> bool {
        self.flags & 0x0080 != 0
    }

    /// The response code from the lower 4 bits of the flags. 0 is no error, 2 is SERVFAIL, 3 is
    /// NXDOMAIN, 5 is REFUSED.
    pub fn rcode(&self) -> u16 {
        self.flags & 0x0F
    }
}

/// Parse DNS header from buffer
///
/// Unlike [`DnsHeader::parse`] this fails when the response code is not 0: with
/// [`Error::NxDomain`] for 3, [`Error::ServFail`] for 2 and [`Error::ServerError`] for the rest.
pub fn parse_dns_header(buffer: &[u8]) -> Result<DnsHeader, Error> {
    let header = DnsHeader::parse(buffer)?;
    match header.rcode() {
        0 => Ok(header),
        2 => Err(Error::ServFail),
        3 => Err(Error::NxDomain),
        other => Err(Error::ServerError(other)),
    }
}

/// Skip DNS question section
///
/// Returns the position behind the question that starts at `pos`.
pub fn skip_question(buffer: &[u8], pos: usize) -> Result<usize, Error> {
    let (_, after_name) = read_name(buffer, pos)?;

    // Skip type and class (4 bytes)
    if after_name + 4 > buffer.len() {
        return Err(Error::MalformedPacket);
    }

    Ok(after_name + 4)
}

/// One question of a message
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// The name that is asked for
    pub name: String,
    /// The type that is asked for
    pub record_type: u16,
    /// The class, 1 for the Internet
    pub class: u16,
}

/// The EDNS0 data of a message (RFC 6891), from its OPT record
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns {
    /// The largest UDP packet that the sender can receive
    pub udp_payload_size: u16,
    /// The upper 8 bits of the 12-bit response code
    pub extended_rcode: u8,
    /// The EDNS version, 0 so far
    pub version: u8,
    /// The DO flag: the sender wants DNSSEC records
    pub dnssec_ok: bool,
}

/// A parsed DNS message
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The header
    pub header: DnsHeader,
    /// The questions. A response has the one that it answers.
    pub questions: Vec<Question>,
    /// The answer section
    pub answers: Vec<DnsRecord>,
    /// The authority section
    pub authorities: Vec<DnsRecord>,
    /// The additional section without the OPT record
    pub additionals: Vec<DnsRecord>,
    /// The OPT record, when the message has one
    pub edns: Option<Edns>,
}

impl Message {
    /// Parses a message from its bytes
    ///
    /// Never panics. Every count, length and compression pointer is checked against the buffer.
    /// A count that cannot fit into the bytes that are left is an error before any record is
    /// read.
    pub fn parse(buffer: &[u8]) -> Result<Message, Error> {
        let header = DnsHeader::parse(buffer)?;

        let needed = usize::from(header.questions) * MIN_QUESTION_LEN
            + (usize::from(header.answers)
                + usize::from(header.authorities)
                + usize::from(header.additionals))
                * MIN_RECORD_LEN;
        if needed > buffer.len() - HEADER_LEN {
            return Err(Error::MalformedPacket);
        }

        let mut pos = HEADER_LEN;

        let mut questions = Vec::new();
        for _ in 0..header.questions {
            let (name, after_name) = read_name(buffer, pos)?;
            let fixed = buffer
                .get(after_name..after_name + 4)
                .ok_or(Error::MalformedPacket)?;
            questions.push(Question {
                name,
                record_type: u16::from_be_bytes([fixed[0], fixed[1]]),
                class: u16::from_be_bytes([fixed[2], fixed[3]]),
            });
            pos = after_name + 4;
        }

        let mut sections = [Vec::new(), Vec::new(), Vec::new()];
        let counts = [header.answers, header.authorities, header.additionals];
        for (section, count) in sections.iter_mut().zip(counts) {
            for _ in 0..count {
                let (record, next) = parse_answer(buffer, pos)?;
                section.push(record);
                pos = next;
            }
        }
        let [answers, authorities, mut additionals] = sections;

        // The OPT record is not a record of the zone. Its class holds the payload size and its
        // TTL holds the flags.
        let mut edns = None;
        let mut index = 0;
        while index < additionals.len() {
            if additionals[index].record_type != DNS_TYPE_OPT {
                index += 1;
                continue;
            }
            let opt = additionals.remove(index);
            if edns.is_some() || !opt.name.is_empty() {
                return Err(Error::MalformedPacket);
            }
            edns = Some(Edns {
                udp_payload_size: opt.class,
                extended_rcode: (opt.ttl >> 24) as u8,
                version: (opt.ttl >> 16) as u8,
                dnssec_ok: opt.ttl & 0x8000 != 0,
            });
        }

        Ok(Message {
            header,
            questions,
            answers,
            authorities,
            additionals,
            edns,
        })
    }

    /// The whole response code. It is the 4 bits of the header, with the upper 8 bits from the OPT
    /// record in front.
    pub fn rcode(&self) -> u16 {
        let upper = self.edns.map_or(0, |edns| u16::from(edns.extended_rcode));
        (upper << 4) | self.header.rcode()
    }
}

/// A query that is ready to be written
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The transaction id. [`Query::new`] draws it at random.
    pub id: u16,
    /// The name to ask for
    pub name: String,
    /// The type to ask for
    pub record_type: RecordType,
    /// Set the RD flag: ask the server to resolve the name for us. Turn it off for questions to
    /// authoritative servers.
    pub recursion_desired: bool,
    /// Announce this UDP payload size in an EDNS0 record. `None` sends a plain query.
    pub edns_payload_size: Option<u16>,
}

impl Query {
    /// A recursive query for `name` and `record_type` with a random id and an EDNS0 record that
    /// announces [`DEFAULT_EDNS_PAYLOAD_SIZE`]
    ///
    /// The id comes from the operating system's random source, see [`Query::id`].
    pub fn new(name: &str, record_type: RecordType) -> Query {
        Query {
            id: random_id(),
            name: name.to_string(),
            record_type,
            recursion_desired: true,
            edns_payload_size: Some(DEFAULT_EDNS_PAYLOAD_SIZE),
        }
    }

    /// Writes the query as bytes
    ///
    /// Fails with [`Error::InvalidName`] when the name cannot be written as a DNS name.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut packet = Vec::with_capacity(64);

        // DNS header (12 bytes)
        packet.extend_from_slice(&self.id.to_be_bytes());
        let flags: u16 = if self.recursion_desired { 0x0100 } else { 0 };
        packet.extend_from_slice(&flags.to_be_bytes());
        packet.extend_from_slice(&[0x00, 0x01]); // Questions: 1
        packet.extend_from_slice(&[0x00, 0x00]); // Answer RRs: 0
        packet.extend_from_slice(&[0x00, 0x00]); // Authority RRs: 0
        let additionals: u16 = if self.edns_payload_size.is_some() {
            1
        } else {
            0
        };
        packet.extend_from_slice(&additionals.to_be_bytes());

        // Encode domain name in DNS format
        encode_name(&self.name, &mut packet)?;

        // Query type and class (IN = 1)
        packet.extend_from_slice(&self.record_type.code().to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

        // The OPT record: root name, type 41, the payload size in the class field, then the
        // extended response code, the version and the flags (all 0), and no options.
        if let Some(size) = self.edns_payload_size {
            packet.push(0);
            packet.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
            packet.extend_from_slice(&size.to_be_bytes());
            packet.extend_from_slice(&[0, 0, 0, 0]);
            packet.extend_from_slice(&[0, 0]);
        }

        Ok(packet)
    }
}

/// Build DNS query packet
///
/// The packet is a plain recursive query with a random id and without EDNS0. See [`Query`] for
/// more control.
pub fn build_dns_query(domain: &str, record_type: u16) -> Result<Vec<u8>, Error> {
    Query {
        id: random_id(),
        name: domain.to_string(),
        record_type: RecordType::from(record_type),
        recursion_desired: true,
        edns_payload_size: None,
    }
    .to_bytes()
}
