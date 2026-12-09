//! The functions of version 0.1: lookups of MX, A and AAAA records with one call.
//!
//! They are built on the [`Resolver`]. Use the resolver directly for the other record types and
//! for more control.

use crate::config::{DnsConfig, ResolverConfig, DEFAULT_MAX_CNAME_HOPS};
use crate::error::Error;
use crate::message::{parse_dns_header, Message};
use crate::record::{DnsRecord, RecordData, RecordType};
use crate::resolver::{follow_chain, Resolver};
use std::net::IpAddr;

/// MX record structure
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxRecord {
    /// Priority value (lower is preferred)
    pub priority: u16,
    /// Server hostname
    pub server: String,
}

/// Server with resolved IP addresses
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIpRecord {
    /// Server hostname
    pub server: String,
    /// List of IP addresses (v4 and v6)
    pub ip_addresses: Vec<IpAddr>,
}

/// The records of a type in the answer section, for the name of the question and along its CNAME
/// chain
fn records_of(message: &Message, record_type: RecordType) -> Result<Vec<DnsRecord>, Error> {
    match message.questions.first() {
        Some(question) => {
            let mut current = question.name.clone();
            let mut visited = vec![current.clone()];
            follow_chain(
                &message.answers,
                &mut current,
                record_type,
                &mut Vec::new(),
                &mut visited,
                DEFAULT_MAX_CNAME_HOPS,
            )
        }
        None => Ok(message
            .answers
            .iter()
            .filter(|record| record.record_type == record_type.code())
            .cloned()
            .collect()),
    }
}

/// Parse MX records from DNS response
pub fn parse_mx_records(buffer: &[u8]) -> Result<Vec<MxRecord>, Error> {
    parse_dns_header(buffer)?;
    let message = Message::parse(buffer)?;

    let mut records: Vec<MxRecord> = records_of(&message, RecordType::MX)?
        .into_iter()
        .filter_map(|record| match record.data {
            RecordData::MX { priority, server } => Some(MxRecord { priority, server }),
            _ => None,
        })
        .collect();

    if records.is_empty() {
        return Err(Error::NoRecordsFound);
    }

    // Sort by priority (lower is preferred)
    records.sort_by_key(|r| r.priority);
    Ok(records)
}

/// Parse IP records from DNS response
pub fn parse_ip_records(buffer: &[u8]) -> Result<Vec<IpAddr>, Error> {
    parse_dns_header(buffer)?;
    let message = Message::parse(buffer)?;

    let mut ips: Vec<IpAddr> = Vec::new();
    for record_type in [RecordType::A, RecordType::AAAA] {
        ips.extend(
            records_of(&message, record_type)?
                .iter()
                .filter_map(DnsRecord::ip_addr),
        );
    }

    if ips.is_empty() {
        return Err(Error::NoRecordsFound);
    }

    Ok(ips)
}

/// The resolver for a configuration of version 0.1
fn resolver_for(config: Option<DnsConfig>) -> Resolver {
    Resolver::new(ResolverConfig::from(&config.unwrap_or_default()))
}

/// Send DNS query and get response using the specified configuration
///
/// Returns the bytes of the answer. An answer for a name that does not exist (NXDOMAIN) is
/// returned like any other, the parse functions turn it into [`Error::NxDomain`].
pub fn lookup_dns_records(
    domain: &str,
    record_type: u16,
    config: Option<DnsConfig>,
) -> Result<Vec<u8>, Error> {
    let resolver = resolver_for(config);
    let response = resolver.query(domain, RecordType::from(record_type))?;
    Ok(response.bytes)
}

/// Lookup MX records for a domain
pub fn lookup_mx_records(domain: &str) -> Result<Vec<MxRecord>, Error> {
    lookup_mx_records_with_config(domain, None)
}

/// Lookup MX records for a domain with custom configuration
pub fn lookup_mx_records_with_config(
    domain: &str,
    config: Option<DnsConfig>,
) -> Result<Vec<MxRecord>, Error> {
    resolver_for(config).lookup_mx(domain)
}

/// Lookup IP addresses for a hostname
pub fn lookup_ip_addresses(hostname: &str) -> Result<Vec<IpAddr>, Error> {
    lookup_ip_addresses_with_config(hostname, None)
}

/// Lookup IP addresses for a hostname with custom configuration
pub fn lookup_ip_addresses_with_config(
    hostname: &str,
    config: Option<DnsConfig>,
) -> Result<Vec<IpAddr>, Error> {
    resolver_for(config).lookup_ip(hostname)
}

/// Resolve MX records to their IP addresses
pub fn resolve_mx_server_ips(domain: &str) -> Result<Vec<ServerIpRecord>, Error> {
    resolve_mx_server_ips_with_config(domain, None)
}

/// Resolve MX records to their IP addresses with custom configuration
///
/// A mail server without an address is left out, and so is the null MX of RFC 7505.
pub fn resolve_mx_server_ips_with_config(
    domain: &str,
    config: Option<DnsConfig>,
) -> Result<Vec<ServerIpRecord>, Error> {
    let resolver = resolver_for(config);
    let mx_records = resolver.lookup_mx(domain)?;

    let mut server_ips = Vec::new();
    for mx in mx_records {
        if mx.server.is_empty() {
            continue;
        }
        match resolver.lookup_ip(&mx.server) {
            Ok(ips) => {
                server_ips.push(ServerIpRecord {
                    server: mx.server,
                    ip_addresses: ips,
                });
            }
            Err(err) if err.is_missing() => {} // Skip servers with no IP records
            Err(e) => return Err(e),
        }
    }

    if server_ips.is_empty() {
        return Err(Error::NoRecordsFound);
    }

    Ok(server_ips)
}
