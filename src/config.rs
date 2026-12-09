//! Which servers to ask, and how.

use crate::message::DEFAULT_EDNS_PAYLOAD_SIZE;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6, ToSocketAddrs};
use std::time::Duration;

/// Default DNS servers to try (in order)
pub const DEFAULT_DNS_SERVERS: &[&str] = &[
    "1.1.1.1", // Cloudflare primary (fastest)
    "1.0.0.1", // Cloudflare secondary
    "8.8.8.8", // Google primary
    "8.8.4.4", // Google secondary
];

/// The port of DNS servers
const DNS_PORT: u16 = 53;

/// The most CNAME records that a lookup follows, unless the configuration says otherwise
pub(crate) const DEFAULT_MAX_CNAME_HOPS: usize = 8;

/// DNS query configuration
///
/// This is the configuration of the functions of version 0.1, like [`lookup_mx_records`]. The
/// [`Resolver`] takes a [`ResolverConfig`], which can do more.
///
/// [`lookup_mx_records`]: crate::lookup_mx_records
/// [`Resolver`]: crate::Resolver
#[derive(Debug, Clone)]
pub struct DnsConfig {
    /// List of DNS servers to try. An entry is an IP address with or without a port (`1.1.1.1`,
    /// `1.1.1.1:53`, `::1`, `[::1]:53`). Anything else is taken as a host name and looked up by
    /// the operating system.
    pub servers: Vec<String>,
    /// Query timeout in seconds
    pub timeout: u64,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            servers: DEFAULT_DNS_SERVERS.iter().map(|s| s.to_string()).collect(),
            timeout: 5,
        }
    }
}

/// Reads a server address: an IP address with or without a port. Without a port it is 53.
///
/// Returns `None` for anything else.
pub fn parse_server_address(text: &str) -> Option<SocketAddr> {
    let text = text.trim();
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Some(addr);
    }
    text.parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, DNS_PORT))
}

/// How a [`Resolver`](crate::Resolver) asks
///
/// Build one with [`ResolverConfig::system`], [`ResolverConfig::public`],
/// [`ResolverConfig::new`] or [`ResolverConfig::direct`], then change the fields that you need.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResolverConfig {
    /// The servers to ask, in order. The next server is asked when one does not answer.
    pub servers: Vec<SocketAddr>,
    /// How long to wait for the answer of one attempt
    pub timeout: Duration,
    /// How often to ask one server before the next one is tried, at least 1. Only a timeout
    /// counts as a reason to ask again.
    pub attempts: u32,
    /// Ask the server to resolve the name for us (the RD flag). Turn it off when the servers are
    /// the authoritative servers of the zone.
    pub recursion_desired: bool,
    /// Announce this UDP payload size in an EDNS0 record. `None` sends plain queries, then the
    /// answers are limited to 512 bytes over UDP and larger ones come over TCP.
    pub edns_payload_size: Option<u16>,
    /// Ask again over TCP when the answer is truncated. When off, a truncated answer is
    /// [`Error::Truncated`](crate::Error::Truncated).
    pub tcp_fallback: bool,
    /// Ask again for the target of a CNAME that the answer does not resolve. A CNAME chain that
    /// is inside one answer is always followed.
    pub follow_cnames: bool,
    /// The most CNAME records that one lookup follows
    pub max_cname_hops: usize,
}

impl Default for ResolverConfig {
    /// The same as [`ResolverConfig::public`]
    fn default() -> Self {
        ResolverConfig::public()
    }
}

impl ResolverConfig {
    /// A configuration for recursive servers: the given servers, 3 seconds per attempt, 2
    /// attempts, recursion on, EDNS0 with 1232 bytes, TCP fallback, CNAMEs followed up to 8 hops
    pub fn new(servers: Vec<SocketAddr>) -> ResolverConfig {
        ResolverConfig {
            servers,
            timeout: Duration::from_secs(3),
            attempts: 2,
            recursion_desired: true,
            edns_payload_size: Some(DEFAULT_EDNS_PAYLOAD_SIZE),
            tcp_fallback: true,
            follow_cnames: true,
            max_cname_hops: DEFAULT_MAX_CNAME_HOPS,
        }
    }

    /// A configuration for asking the given servers directly, without a cache
    ///
    /// Use it with the authoritative servers of a zone. It is [`ResolverConfig::new`] with
    /// recursion off and without asking again for CNAME targets, because the servers know
    /// nothing outside of their zone.
    pub fn direct(servers: Vec<SocketAddr>) -> ResolverConfig {
        ResolverConfig {
            recursion_desired: false,
            follow_cnames: false,
            ..ResolverConfig::new(servers)
        }
    }

    /// The public servers of [`DEFAULT_DNS_SERVERS`]
    pub fn public() -> ResolverConfig {
        ResolverConfig::new(
            DEFAULT_DNS_SERVERS
                .iter()
                .filter_map(|server| parse_server_address(server))
                .collect(),
        )
    }

    /// The servers of the system
    ///
    /// They are read from `/etc/resolv.conf`. When that file does not exist (Windows, Android) or
    /// holds no usable server, this is [`ResolverConfig::public`].
    pub fn system() -> ResolverConfig {
        let config = match std::fs::read_to_string("/etc/resolv.conf") {
            Ok(text) => ResolverConfig::from_resolv_conf(&text),
            Err(_) => ResolverConfig::new(Vec::new()),
        };
        if config.servers.is_empty() {
            ResolverConfig::public()
        } else {
            config
        }
    }

    /// The servers of the `nameserver` lines of a `resolv.conf` text, at most 8
    ///
    /// Everything else in the file is ignored. An IPv6 link-local address needs a zone, as in
    /// `fe80::1%2` with the number of the interface. A name of an interface like `%en0` cannot
    /// be turned into a number with the standard library, so such a server is left out.
    pub fn from_resolv_conf(text: &str) -> ResolverConfig {
        let mut servers = Vec::new();
        for line in text.lines() {
            let mut words = line.split_whitespace();
            if words.next() != Some("nameserver") {
                continue;
            }
            let Some(word) = words.next() else { continue };
            if let Some(server) = parse_resolv_conf_server(word) {
                if !servers.contains(&server) {
                    servers.push(server);
                }
            }
            if servers.len() == 8 {
                break;
            }
        }
        ResolverConfig::new(servers)
    }

    /// The same configuration with the servers of `other` added behind its own, without doubles
    ///
    /// For example `ResolverConfig::system().with_fallback(&ResolverConfig::public())`.
    pub fn with_fallback(mut self, other: &ResolverConfig) -> ResolverConfig {
        for server in &other.servers {
            if !self.servers.contains(server) {
                self.servers.push(*server);
            }
        }
        self
    }
}

impl From<&DnsConfig> for ResolverConfig {
    /// Maps the configuration of version 0.1: one attempt per server, the timeout in seconds. An
    /// entry that is not an IP address is looked up by the operating system. An entry that
    /// cannot be resolved is left out.
    fn from(config: &DnsConfig) -> ResolverConfig {
        let servers = config
            .servers
            .iter()
            .filter_map(|server| {
                parse_server_address(server).or_else(|| {
                    (server.as_str(), DNS_PORT)
                        .to_socket_addrs()
                        .ok()
                        .and_then(|mut addrs| addrs.next())
                })
            })
            .collect();
        ResolverConfig {
            timeout: Duration::from_secs(config.timeout),
            attempts: 1,
            ..ResolverConfig::new(servers)
        }
    }
}

/// One address of a `nameserver` line, with an optional `%zone`
fn parse_resolv_conf_server(word: &str) -> Option<SocketAddr> {
    let (address, zone) = match word.split_once('%') {
        Some((address, zone)) => (address, Some(zone)),
        None => (word, None),
    };
    let ip = address.parse::<IpAddr>().ok()?;
    match (ip, zone) {
        (IpAddr::V6(v6), Some(zone)) => {
            let scope = zone.parse::<u32>().ok().or_else(|| {
                // Without a number the zone is only needed for link-local addresses.
                if is_link_local(&v6) {
                    None
                } else {
                    Some(0)
                }
            })?;
            Some(SocketAddr::V6(SocketAddrV6::new(v6, DNS_PORT, 0, scope)))
        }
        (IpAddr::V6(v6), None) if is_link_local(&v6) => None,
        (ip, _) => Some(SocketAddr::new(ip, DNS_PORT)),
    }
}

/// True for fe80::/10
fn is_link_local(ip: &Ipv6Addr) -> bool {
    ip.segments()[0] & 0xffc0 == 0xfe80
}
