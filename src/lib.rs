//! # microdns
//!
//! A minimal DNS resolver library using only the Rust standard library.
//!
//! This crate looks up A, AAAA, CNAME, NS, MX, TXT, PTR, SOA, CAA and SRV records. It asks over
//! UDP with EDNS0 and asks again over TCP when an answer is cut off. It uses a random id for every
//! query and ignores every answer that does not repeat the id and the question. It follows CNAME
//! chains, and it can ask the authoritative servers of a zone directly, without a cache. It is
//! blocking, has no dependencies and has no unsafe code.
//!
//! ## Example
//!
//! ```rust,no_run
//! use microdns::{lookup_mx_records, lookup_ip_addresses, resolve_mx_server_ips};
//!
//! fn main() -> Result<(), microdns::Error> {
//!     let domain = "google.com";
//!
//!     // Get MX records
//!     let mx_records = lookup_mx_records(domain)?;
//!
//!     // Get IP addresses for a specific hostname
//!     let ips = lookup_ip_addresses("smtp.google.com")?;
//!
//!     // Or resolve all MX servers to their IPs
//!     let server_ips = resolve_mx_server_ips(domain)?;
//!
//!     Ok(())
//! }
//! ```
//!
//! ## TXT records and CNAMEs
//!
//! A [`Resolver`] asks the servers of the system. The long TXT record of a DKIM key comes back
//! as one string. A CNAME on the way is followed, and the records that led there are kept.
//!
//! ```rust,no_run
//! use microdns::{RecordType, Resolver};
//!
//! fn main() -> Result<(), microdns::Error> {
//!     let resolver = Resolver::system();
//!
//!     let found = resolver.lookup("_domainconnect.example.org", RecordType::TXT)?;
//!     for text in found.txt() {
//!         println!("TXT: {}", text);
//!     }
//!     for alias in &found.cnames {
//!         println!("alias: {} -> {:?}", alias.name, alias.data);
//!     }
//!     Ok(())
//! }
//! ```
//!
//! ## Service records
//!
//! An SRV record says where a service runs: the host, the port, and a priority and a weight to
//! choose between hosts. [`Resolver::lookup_srv`] returns them in the order to try them. A target
//! that is the root name says that the service is not offered.
//!
//! ```rust,no_run
//! use microdns::Resolver;
//!
//! fn main() -> Result<(), microdns::Error> {
//!     let resolver = Resolver::system();
//!     for srv in resolver.lookup_srv("_imaps._tcp.example.org")? {
//!         if srv.is_unavailable() {
//!             println!("no IMAP over TLS here");
//!         } else {
//!             println!(
//!                 "{}:{} (priority {}, weight {})",
//!                 srv.target, srv.port, srv.priority, srv.weight
//!             );
//!         }
//!     }
//!     Ok(())
//! }
//! ```
//!
//! ## Missing is not failing
//!
//! A name that does not exist and a name without records of the type are two different errors,
//! and both differ from a server that fails. [`Error::is_missing`] groups the first two.
//!
//! ```rust,no_run
//! use microdns::{Error, RecordType, Resolver};
//!
//! let resolver = Resolver::system();
//! match resolver.lookup("_dmarc.example.org", RecordType::TXT) {
//!     Ok(found) => println!("DMARC: {:?}", found.txt()),
//!     Err(Error::NxDomain) => println!("the name does not exist"),
//!     Err(Error::NoRecordsFound) => println!("the name exists, but has no TXT record"),
//!     Err(Error::ServFail) => println!("the server failed"),
//!     Err(other) => println!("no answer: {}", other),
//! }
//! ```
//!
//! ## Asking the authoritative servers
//!
//! After a change in a zone, a cache may still hold the old record. To see the change, ask the
//! name servers of the zone themselves. [`Resolver::query_each`] asks every server and keeps the
//! answers apart.
//!
//! ```rust,no_run
//! use microdns::{RecordType, Resolver};
//!
//! fn main() -> Result<(), microdns::Error> {
//!     let system = Resolver::system();
//!     let zone = system.authoritative("example.org")?;
//!     for answer in zone.query_each("_dmarc.example.org", RecordType::TXT) {
//!         match answer.result {
//!             Ok(found) => println!("{}: {:?}", answer.server, found.txt()),
//!             Err(err) if err.is_missing() => println!("{}: not there yet", answer.server),
//!             Err(err) => println!("{}: {}", answer.server, err),
//!         }
//!     }
//!     Ok(())
//! }
//! ```
//!
//! ## Reverse DNS
//!
//! ```rust,no_run
//! use microdns::Resolver;
//! use std::net::IpAddr;
//!
//! fn main() -> Result<(), microdns::Error> {
//!     let ip: IpAddr = "8.8.8.8".parse().unwrap();
//!     let names = Resolver::system().lookup_ptr(ip)?;
//!     println!("{} is {:?}", ip, names);
//!     Ok(())
//! }
//! ```
//!
//! ## Input from the network
//!
//! The parser never panics on bad input. Every length, count and compression pointer is checked
//! against the packet, a compression loop ends in [`Error::MalformedPacket`], and a count that
//! cannot fit into the packet is refused before any record is read.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod config;
mod error;
mod lookup;
mod message;
mod name;
mod random;
mod record;
mod resolver;
mod reverse;
mod transport;

pub use config::{parse_server_address, DnsConfig, ResolverConfig, DEFAULT_DNS_SERVERS};
pub use error::Error;
pub use lookup::{
    lookup_dns_records, lookup_ip_addresses, lookup_ip_addresses_with_config, lookup_mx_records,
    lookup_mx_records_with_config, parse_ip_records, parse_mx_records, resolve_mx_server_ips,
    resolve_mx_server_ips_with_config, MxRecord, ServerIpRecord,
};
pub use message::{
    build_dns_query, parse_dns_header, skip_question, DnsHeader, Edns, Message, Query, Question,
    DEFAULT_EDNS_PAYLOAD_SIZE,
};
pub use name::parse_dns_name;
pub use record::{
    parse_answer, DnsRecord, RecordData, RecordType, SoaRecord, SrvRecord, TxtRecord, DNS_CLASS_IN,
    DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CAA, DNS_TYPE_CNAME, DNS_TYPE_MX, DNS_TYPE_NS,
    DNS_TYPE_OPT, DNS_TYPE_PTR, DNS_TYPE_SOA, DNS_TYPE_SRV, DNS_TYPE_TXT,
};
pub use resolver::{Delegation, Lookup, NameServer, Resolver, Response, ServerAnswer, Transport};
pub use reverse::{parse_reverse_name, reverse_name};
