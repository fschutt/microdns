//! The resolver: asks servers, follows CNAME chains, and finds the servers of a zone.

use crate::config::ResolverConfig;
use crate::error::Error;
use crate::lookup::MxRecord;
use crate::message::{DnsHeader, Message, Query};
use crate::name::{canonical_name, names_equal, parent_name};
use crate::random::random_id;
use crate::record::{DnsRecord, RecordData, RecordType, SrvRecord, DNS_CLASS_IN, DNS_TYPE_CNAME};
use crate::reverse::reverse_name;
use crate::transport::{tcp_exchange, udp_exchange, Expected};
use std::cmp::Reverse;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::thread;
use std::time::Duration;

/// How many name servers of a zone are asked for their addresses
const MAX_NAME_SERVERS: usize = 16;

/// The transport that carried an answer
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// One UDP packet
    Udp,
    /// A TCP stream. The UDP answer was truncated.
    Tcp,
}

/// One answer of one server, checked against the query
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    /// The parsed message
    pub message: Message,
    /// The server that answered
    pub server: SocketAddr,
    /// How the answer came
    pub transport: Transport,
    /// The bytes of the answer
    pub bytes: Vec<u8>,
}

/// The result of a lookup that has found records
///
/// A lookup that finds nothing is an [`Error`]: [`Error::NxDomain`] when the name does not exist,
/// [`Error::NoRecordsFound`] when it has no record of the type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    /// The name that was asked for
    pub name: String,
    /// The type that was asked for
    pub record_type: RecordType,
    /// The name that owns the records: the end of the CNAME chain, or `name` when there is no
    /// chain
    pub canonical_name: String,
    /// The CNAME records that were followed, in order. Empty when `name` is not an alias.
    pub cnames: Vec<DnsRecord>,
    /// The records of the asked type at the end of the chain. It is empty only when the chain
    /// was not followed to its end, see [`Lookup::ends_in_cname`].
    pub records: Vec<DnsRecord>,
    /// The server that gave the last answer
    pub server: SocketAddr,
    /// True when the last answer came from a server that is authoritative for the zone (the AA
    /// flag)
    pub authoritative: bool,
    /// How the last answer came
    pub transport: Transport,
}

impl Lookup {
    /// True when the CNAME chain was not followed to records, because `follow_cnames` is off and
    /// the answer does not hold the target. Look at [`Lookup::canonical_name`] for the target.
    pub fn ends_in_cname(&self) -> bool {
        self.records.is_empty() && !self.cnames.is_empty()
    }

    /// The smallest TTL of the records, in seconds
    pub fn ttl(&self) -> Option<u32> {
        self.records.iter().map(|record| record.ttl).min()
    }

    /// The data of every record as text, see the `Display` of [`RecordData`]
    pub fn values(&self) -> Vec<String> {
        self.records
            .iter()
            .map(|record| record.data.to_string())
            .collect()
    }

    /// The text of the TXT records, one string per record. The character-strings of a record are
    /// joined without a separator.
    pub fn txt(&self) -> Vec<String> {
        self.records
            .iter()
            .filter_map(|record| match &record.data {
                RecordData::TXT(txt) => Some(txt.to_string_lossy()),
                _ => None,
            })
            .collect()
    }

    /// The addresses of the A and AAAA records
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.records.iter().filter_map(DnsRecord::ip_addr).collect()
    }

    /// The MX records, the lowest priority number first
    pub fn mx(&self) -> Vec<MxRecord> {
        let mut records: Vec<MxRecord> = self
            .records
            .iter()
            .filter_map(|record| match &record.data {
                RecordData::MX { priority, server } => Some(MxRecord {
                    priority: *priority,
                    server: server.clone(),
                }),
                _ => None,
            })
            .collect();
        records.sort_by_key(|record| record.priority);
        records
    }

    /// The SRV records, in the order to try them: the lowest priority number first and, within one
    /// priority, the highest weight first. Records that are equal in both keep the order of the
    /// answer. A caller that wants the weighted random choice of RFC 2782 can take the records
    /// of the first priority and draw among them by weight.
    pub fn srv(&self) -> Vec<SrvRecord> {
        let mut records: Vec<SrvRecord> = self
            .records
            .iter()
            .filter_map(|record| match &record.data {
                RecordData::SRV(srv) => Some(srv.clone()),
                _ => None,
            })
            .collect();
        records.sort_by_key(|record| (record.priority, Reverse(record.weight)));
        records
    }

    /// The names of the NS, PTR and CNAME records
    pub fn names(&self) -> Vec<String> {
        self.records
            .iter()
            .filter_map(|record| match &record.data {
                RecordData::NS(name) | RecordData::PTR(name) | RecordData::CNAME(name) => {
                    Some(name.clone())
                }
                _ => None,
            })
            .collect()
    }
}

/// The answer of one server in [`Resolver::query_each`]
#[derive(Debug)]
pub struct ServerAnswer {
    /// The server that was asked
    pub server: SocketAddr,
    /// What it said. [`Error::is_missing`] tells a clean "not there" from a failure.
    pub result: Result<Lookup, Error>,
}

/// A name server of a zone, with its addresses
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameServer {
    /// The name of the server, from the NS record
    pub host: String,
    /// Its A and AAAA records, IPv4 first. Empty when the server has none that we could find.
    pub addresses: Vec<IpAddr>,
}

/// The name servers of a zone
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    /// The name of the zone: the name that was asked for, or its closest parent that has NS
    /// records
    pub zone: String,
    /// The name servers of the zone
    pub servers: Vec<NameServer>,
}

impl Delegation {
    /// All addresses of all servers, in the order of the NS records
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.servers
            .iter()
            .flat_map(|server| server.addresses.iter().copied())
            .collect()
    }

    /// A resolver that asks these servers directly, on port 53. See [`ResolverConfig::direct`].
    pub fn resolver(&self) -> Resolver {
        self.resolver_on_port(53)
    }

    /// The same on another port. For servers that do not listen on port 53, and for tests.
    pub fn resolver_on_port(&self, port: u16) -> Resolver {
        Resolver::new(ResolverConfig::direct(
            self.addresses()
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        ))
    }
}

/// A DNS client
///
/// It has no state besides its configuration. It can be shared between threads and used for many
/// queries at once. Every query uses a new socket with a new random id.
#[derive(Debug, Clone)]
pub struct Resolver {
    config: ResolverConfig,
}

impl Default for Resolver {
    /// The same as [`Resolver::public`]
    fn default() -> Self {
        Resolver::public()
    }
}

impl Resolver {
    /// A resolver with this configuration
    pub fn new(config: ResolverConfig) -> Resolver {
        Resolver { config }
    }

    /// A resolver for the servers of the system, see [`ResolverConfig::system`]
    pub fn system() -> Resolver {
        Resolver::new(ResolverConfig::system())
    }

    /// A resolver for the public servers, see [`ResolverConfig::public`]
    pub fn public() -> Resolver {
        Resolver::new(ResolverConfig::public())
    }

    /// A resolver that asks these servers directly and does not ask them to recurse, see
    /// [`ResolverConfig::direct`]
    pub fn direct(servers: Vec<SocketAddr>) -> Resolver {
        Resolver::new(ResolverConfig::direct(servers))
    }

    /// The configuration
    pub fn config(&self) -> &ResolverConfig {
        &self.config
    }

    /// A copy of this resolver that asks only the one server
    fn only(&self, server: SocketAddr) -> Resolver {
        let mut config = self.config.clone();
        config.servers = vec![server];
        Resolver::new(config)
    }

    /// Asks the servers in order until one answers, and returns the answer as it came
    ///
    /// A server that does not answer, or answers with SERVFAIL, REFUSED or another error, is
    /// skipped. When no server is left, the error of the last one is returned. A server that says
    /// NXDOMAIN has answered: the response is returned and its response code is 3. No CNAME is
    /// followed, see [`Resolver::lookup`] for that.
    pub fn query(&self, name: &str, record_type: RecordType) -> Result<Response, Error> {
        let mut last = Error::NoServers;
        for &server in &self.config.servers {
            match self.query_server(server, name, record_type) {
                Ok(response) => return Ok(response),
                // A name that cannot be written is the same for every server.
                Err(Error::InvalidName) => return Err(Error::InvalidName),
                Err(err) => last = err,
            }
        }
        Err(last)
    }

    /// Asks this one server, whether it is in the list or not
    ///
    /// The query goes over UDP, is repeated after a timeout up to `attempts` times, and goes over
    /// TCP when the answer is truncated. A server that does not know EDNS0 is asked again without
    /// it. The answer has to repeat the id, the name, the type and the class of the query, or it
    /// is ignored.
    ///
    /// An answer with a response code other than 0 and 3 is an error: [`Error::ServFail`] for 2
    /// and [`Error::ServerError`] for the rest.
    pub fn query_server(
        &self,
        server: SocketAddr,
        name: &str,
        record_type: RecordType,
    ) -> Result<Response, Error> {
        let mut edns = self.config.edns_payload_size;
        loop {
            let response = self.exchange(server, name, record_type, edns)?;
            let rcode = response.message.header.rcode();
            // A server that does not know EDNS0 may say FORMERR or NOTIMP. Ask again without it.
            if edns.is_some() && matches!(rcode, 1 | 4) {
                edns = None;
                continue;
            }
            return match rcode {
                0 | 3 => Ok(response),
                2 => Err(Error::ServFail),
                other => Err(Error::ServerError(other)),
            };
        }
    }

    /// The attempts at one server with one setting for EDNS0
    fn exchange(
        &self,
        server: SocketAddr,
        name: &str,
        record_type: RecordType,
        edns: Option<u16>,
    ) -> Result<Response, Error> {
        let mut last = Error::Timeout;
        for _ in 0..self.config.attempts.max(1) {
            match self.attempt(server, name, record_type, edns) {
                // Only a timeout is worth another try at the same server.
                Err(Error::Timeout) => last = Error::Timeout,
                other => return other,
            }
        }
        Err(last)
    }

    /// One attempt: a new id, a new socket, UDP, and TCP when the answer is cut
    fn attempt(
        &self,
        server: SocketAddr,
        name: &str,
        record_type: RecordType,
        edns: Option<u16>,
    ) -> Result<Response, Error> {
        let query = Query {
            id: random_id(),
            name: name.to_string(),
            record_type,
            recursion_desired: self.config.recursion_desired,
            edns_payload_size: edns,
        };
        let wire = query.to_bytes()?;
        let expected = Expected {
            id: query.id,
            name: canonical_name(name)?,
            record_type: record_type.code(),
        };
        let timeout = self.config.timeout.max(Duration::from_millis(1));

        let mut bytes = udp_exchange(server, &wire, &expected, timeout)?;
        let mut transport = Transport::Udp;
        if DnsHeader::parse(&bytes)?.is_truncated() {
            if !self.config.tcp_fallback {
                return Err(Error::Truncated);
            }
            bytes = tcp_exchange(server, &wire, &expected, timeout)?;
            transport = Transport::Tcp;
        }

        let message = Message::parse(&bytes)?;
        Ok(Response {
            message,
            server,
            transport,
            bytes,
        })
    }

    /// Looks up the records of a type, and follows CNAMEs
    ///
    /// When the name is an alias, the records of its target are returned, with the CNAME records
    /// that led to them in [`Lookup::cnames`]. A chain that is inside the answer is always
    /// followed. A chain that goes on beyond the answer is followed with new queries when
    /// `follow_cnames` is on. The chain may have `max_cname_hops` CNAME records.
    ///
    /// The results that are not records are errors: [`Error::NxDomain`] for a name that does not
    /// exist, [`Error::NoRecordsFound`] for a name without records of the type, [`Error::ServFail`]
    /// for a server that failed, [`Error::Timeout`] for no answer, [`Error::CnameLoop`] and
    /// [`Error::CnameChainTooLong`] for a bad chain. [`Error::is_missing`] groups the first two.
    ///
    /// Records in the answer that do not belong to the name or its chain are ignored.
    pub fn lookup(&self, name: &str, record_type: RecordType) -> Result<Lookup, Error> {
        let start = canonical_name(name)?;
        let mut current = start.clone();
        let mut visited = vec![start.clone()];
        let mut cnames: Vec<DnsRecord> = Vec::new();

        loop {
            let response = self.query(&current, record_type)?;
            if response.message.header.rcode() == 3 {
                return Err(Error::NxDomain);
            }

            let before = current.clone();
            let records = follow_chain(
                &response.message.answers,
                &mut current,
                record_type,
                &mut cnames,
                &mut visited,
                self.config.max_cname_hops,
            )?;

            let moved = !names_equal(&before, &current);
            if records.is_empty() && !moved {
                return Err(Error::NoRecordsFound);
            }
            if records.is_empty() && self.config.follow_cnames {
                // The chain goes on beyond this answer. Ask for its target.
                continue;
            }
            return Ok(Lookup {
                name: start,
                record_type,
                canonical_name: current,
                cnames,
                records,
                server: response.server,
                authoritative: response.message.header.is_authoritative(),
                transport: response.transport,
            });
        }
    }

    /// Asks every server of the configuration for the same thing, and keeps the answers apart
    ///
    /// This is how to see which server has a record and which does not, for example after a
    /// change in a zone. The servers are asked at the same time, each in a thread of its own,
    /// and the answers come back in the order of the servers. Each answer is a [`Resolver::lookup`]
    /// at that one server.
    pub fn query_each(&self, name: &str, record_type: RecordType) -> Vec<ServerAnswer> {
        let resolvers: Vec<(SocketAddr, Resolver)> = self
            .config
            .servers
            .iter()
            .map(|&server| (server, self.only(server)))
            .collect();

        thread::scope(|scope| {
            let handles: Vec<_> = resolvers
                .iter()
                .map(|(_, resolver)| {
                    thread::Builder::new()
                        .spawn_scoped(scope, move || resolver.lookup(name, record_type))
                        .ok()
                })
                .collect();

            handles
                .into_iter()
                .zip(&resolvers)
                .map(|(handle, (server, resolver))| ServerAnswer {
                    server: *server,
                    result: match handle {
                        Some(handle) => handle.join().unwrap_or_else(|_| {
                            Err(Error::Io(io::Error::other("the lookup thread failed")))
                        }),
                        // No thread could be made. Ask in this one.
                        None => resolver.lookup(name, record_type),
                    },
                })
                .collect()
        })
    }

    /// The TXT records of a name, one string per record, following CNAMEs
    ///
    /// The character-strings of a record are joined without a separator.
    pub fn lookup_txt(&self, name: &str) -> Result<Vec<String>, Error> {
        Ok(self.lookup(name, RecordType::TXT)?.txt())
    }

    /// The MX records of a name, the lowest priority number first
    pub fn lookup_mx(&self, name: &str) -> Result<Vec<MxRecord>, Error> {
        Ok(self.lookup(name, RecordType::MX)?.mx())
    }

    /// The SRV records of a name, in the order to try them, see [`Lookup::srv`]
    ///
    /// The name is the whole service name, for example `_imaps._tcp.example.org`. A record whose
    /// target is the root says that the service is not offered, see
    /// [`SrvRecord::is_unavailable`].
    pub fn lookup_srv(&self, name: &str) -> Result<Vec<SrvRecord>, Error> {
        Ok(self.lookup(name, RecordType::SRV)?.srv())
    }

    /// The names of the name servers of a name, from its NS records
    pub fn lookup_ns(&self, name: &str) -> Result<Vec<String>, Error> {
        Ok(self.lookup(name, RecordType::NS)?.names())
    }

    /// The IPv4 and IPv6 addresses of a name, IPv4 first
    ///
    /// The result is an error only when there is no address. When one of the two queries fails
    /// and the other finds addresses, the addresses are returned.
    pub fn lookup_ip(&self, name: &str) -> Result<Vec<IpAddr>, Error> {
        let mut ips = Vec::new();
        let mut missing: Option<Error> = None;
        let mut failure: Option<Error> = None;
        for record_type in [RecordType::A, RecordType::AAAA] {
            match self.lookup(name, record_type) {
                Ok(lookup) => ips.extend(lookup.addresses()),
                Err(err) if err.is_missing() => {
                    // NXDOMAIN is the more telling of the two.
                    if missing.is_none() || matches!(err, Error::NxDomain) {
                        missing = Some(err);
                    }
                }
                Err(err) => failure = failure.or(Some(err)),
            }
        }
        if !ips.is_empty() {
            return Ok(ips);
        }
        Err(failure.or(missing).unwrap_or(Error::NoRecordsFound))
    }

    /// The names that an address points to, from its PTR records
    ///
    /// This is the reverse DNS of the address. See [`reverse_name`] for the name that is asked.
    pub fn lookup_ptr(&self, ip: IpAddr) -> Result<Vec<String>, Error> {
        Ok(self.lookup(&reverse_name(ip), RecordType::PTR)?.names())
    }

    /// Finds the authoritative name servers of the zone that holds a name
    ///
    /// The name is looked up for NS records. When it has none, the first label is cut off and the
    /// parent is tried, until a zone answers. An alias (a CNAME) has no NS records of its own, so
    /// it is not followed: its zone is the zone of its parent. Then the addresses of at most 16
    /// of the servers are looked up. This works with any resolver. Use [`Delegation::resolver`]
    /// to ask the servers.
    pub fn find_delegation(&self, name: &str) -> Result<Delegation, Error> {
        let mut config = self.config.clone();
        config.follow_cnames = false;
        let walker = Resolver::new(config);

        let mut candidate = canonical_name(name)?;
        let mut missing = Error::NoRecordsFound;
        let lookup = loop {
            match walker.lookup(&candidate, RecordType::NS) {
                // NS records behind a CNAME belong to the target, not to this name.
                Ok(lookup) if lookup.cnames.is_empty() && !lookup.records.is_empty() => {
                    break lookup;
                }
                Ok(_) => {}
                Err(err) if err.is_missing() => missing = err,
                Err(err) => return Err(err),
            }
            match parent_name(&candidate) {
                Some(parent) => candidate = parent.to_string(),
                None => return Err(missing),
            }
        };

        let mut servers = Vec::new();
        for host in lookup.names().into_iter().take(MAX_NAME_SERVERS) {
            let addresses = self.lookup_ip(&host).unwrap_or_default();
            servers.push(NameServer { host, addresses });
        }
        let delegation = Delegation {
            zone: candidate,
            servers,
        };
        if delegation.addresses().is_empty() {
            return Err(Error::NoServers);
        }
        Ok(delegation)
    }

    /// A resolver that asks the authoritative servers of the zone of a name directly
    ///
    /// It is [`Resolver::find_delegation`] and [`Delegation::resolver`] in one call. The answers
    /// come from the zone and not from a cache, so they show a change at once.
    pub fn authoritative(&self, name: &str) -> Result<Resolver, Error> {
        Ok(self.find_delegation(name)?.resolver())
    }
}

/// Walks the answer section from `current`, along its CNAME records, to the records of the asked
/// type
///
/// `current` ends at the owner of the records that were found, or at the last CNAME target when
/// the answer does not go further. Only records that belong to the chain are looked at.
pub(crate) fn follow_chain(
    answers: &[DnsRecord],
    current: &mut String,
    record_type: RecordType,
    cnames: &mut Vec<DnsRecord>,
    visited: &mut Vec<String>,
    max_hops: usize,
) -> Result<Vec<DnsRecord>, Error> {
    loop {
        let owned_by_current = |record: &&DnsRecord| {
            record.class == DNS_CLASS_IN && names_equal(&record.name, current)
        };

        let found: Vec<DnsRecord> = answers
            .iter()
            .filter(owned_by_current)
            .filter(|record| record.record_type == record_type.code())
            .cloned()
            .collect();
        if !found.is_empty() || record_type == RecordType::CNAME {
            return Ok(found);
        }

        let alias = answers
            .iter()
            .filter(owned_by_current)
            .find(|record| record.record_type == DNS_TYPE_CNAME);
        let Some((alias, target)) = alias.and_then(|record| match &record.data {
            RecordData::CNAME(target) => Some((record, target)),
            _ => None,
        }) else {
            return Ok(Vec::new());
        };

        if cnames.len() >= max_hops {
            return Err(Error::CnameChainTooLong);
        }
        if visited.iter().any(|seen| names_equal(seen, target)) {
            return Err(Error::CnameLoop);
        }
        cnames.push(alias.clone());
        visited.push(target.clone());
        *current = target.clone();
    }
}
