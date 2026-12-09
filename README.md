# microdns

[![Crates.io](https://img.shields.io/crates/v/microdns.svg)](https://crates.io/crates/microdns)
[![Documentation](https://docs.rs/microdns/badge.svg)](https://docs.rs/microdns)
[![License: MIT](https://img.shields.io/crates/l/microdns.svg)](https://github.com/fschutt/microdns?tab=readme-ov-file#license)

A minimal DNS resolver library with zero dependencies, using only the Rust standard library.

## Features

- **Zero dependencies**: Uses only Rust standard library
- **Simple API**: Easy to use with sensible defaults
- **Configurable**: Customize DNS servers, timeouts, retries and more
- **Many record types**: A, AAAA, CNAME, NS, MX, TXT, PTR, SOA, CAA and SRV
- **Follows CNAME chains**: With a hop limit and a loop check
- **Big answers**: EDNS0 with 1232 bytes, and TCP when an answer is truncated
- **Safe against bad answers**: Random ids, a new socket per query, and every answer is checked against the question
- **Missing is not failing**: NXDOMAIN, NODATA and SERVFAIL are different errors
- **Authoritative mode**: Ask the name servers of a zone directly, without a cache
- **Reverse DNS**: PTR lookups for IPv4 and IPv6
- **Error handling**: Comprehensive error types with descriptive messages
- **No unsafe code**: 100% safe Rust

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
microdns = "0.2.1"
```

## Usage

### Basic MX Record Lookup

```rust
use microdns::{lookup_mx_records, Error};

fn main() -> Result<(), Error> {
    let mx_records = lookup_mx_records("example.com")?;
    
    for mx in mx_records {
        println!("Priority: {}, Server: {}", mx.priority, mx.server);
    }
    
    Ok(())
}
```

### Resolving IP Addresses

```rust
use microdns::{lookup_ip_addresses, Error};

fn main() -> Result<(), Error> {
    let ips = lookup_ip_addresses("example.com")?;
    
    for ip in ips {
        println!("IP: {}", ip);
    }
    
    Ok(())
}
```

### Complete Mail Server Resolution

```rust
use microdns::{resolve_mx_server_ips, Error};

fn main() -> Result<(), Error> {
    let server_ips = resolve_mx_server_ips("example.com")?;
    
    for server in server_ips {
        println!("Server: {}", server.server);
        for ip in server.ip_addresses {
            println!("  IP: {}", ip);
        }
    }
    
    Ok(())
}
```

### Custom DNS Configuration

```rust
use microdns::{lookup_ip_addresses_with_config, DnsConfig, Error};

fn main() -> Result<(), Error> {
    // Use custom DNS servers and timeout
    let config = DnsConfig {
        servers: vec!["1.1.1.1".to_string(), "8.8.8.8".to_string()],
        timeout: 3,
    };
    
    let ips = lookup_ip_addresses_with_config("example.com", Some(config))?;
    
    for ip in ips {
        println!("IP: {}", ip);
    }
    
    Ok(())
}
```

### TXT and CNAME Records

A `Resolver` is the way to everything else. `Resolver::system()` asks the servers of the system. A
lookup follows a CNAME on the way and keeps the CNAME records that led to the answer. The strings
of a TXT record are joined without a separator, so a long DKIM key comes back as one string.

```rust
use microdns::{RecordType, Resolver};

fn main() -> Result<(), microdns::Error> {
    let resolver = Resolver::system();

    // A TXT record, behind a CNAME or not.
    let found = resolver.lookup("_domainconnect.example.org", RecordType::TXT)?;
    for text in found.txt() {
        println!("TXT: {}", text);
    }
    for alias in &found.cnames {
        println!("{} is an alias, followed", alias.name);
    }

    // The CNAME record itself: ask for the type CNAME.
    let alias = resolver.lookup("www.example.org", RecordType::CNAME)?;
    println!("www.example.org -> {:?}", alias.names());

    // Shortcuts for the common types.
    let _spf_and_dkim = resolver.lookup_txt("example.org")?;
    let _name_servers = resolver.lookup_ns("example.org")?;
    let _addresses = resolver.lookup_ip("example.org")?;
    let _mail = resolver.lookup_mx("example.org")?;
    Ok(())
}
```

### Service records (SRV)

An SRV record says where a service runs: the host, the port, a priority and a weight.
`lookup_srv` returns the records in the order to try them: the lowest priority number first, and
the highest weight first within a priority. A target that is the root name says that the domain
does not offer the service.

```rust
use microdns::Resolver;

fn main() -> Result<(), microdns::Error> {
    let resolver = Resolver::system();
    for srv in resolver.lookup_srv("_imaps._tcp.example.org")? {
        if srv.is_unavailable() {
            println!("no IMAP over TLS here");
        } else {
            println!(
                "{}:{} (priority {}, weight {})",
                srv.target, srv.port, srv.priority, srv.weight
            );
        }
    }
    Ok(())
}
```

### Missing is not failing

A name that does not exist, a name without a record of the type, and a server that fails are three
different errors. `Error::is_missing()` is true for the first two.

```rust
use microdns::{Error, RecordType, Resolver};

let resolver = Resolver::system();
match resolver.lookup("_dmarc.example.org", RecordType::TXT) {
    Ok(found) => println!("DMARC: {:?}", found.txt()),
    Err(Error::NxDomain) => println!("the name does not exist"),
    Err(Error::NoRecordsFound) => println!("the name exists, but has no TXT record"),
    Err(Error::ServFail) => println!("the server failed"),
    Err(other) => println!("no answer: {}", other),
}
```

### Asking the authoritative servers

A cache may hold an old record for minutes or hours. After a change in a zone, ask the name servers
of the zone themselves. `find_delegation` walks up from a name to the zone and looks up the
addresses of its servers. `query_each` asks every server at the same time and keeps the answers
apart.

```rust
use microdns::{RecordType, Resolver};

fn main() -> Result<(), microdns::Error> {
    let system = Resolver::system();
    let delegation = system.find_delegation("_dmarc.example.org")?;
    println!("zone {}", delegation.zone);

    let zone = delegation.resolver();
    for answer in zone.query_each("_dmarc.example.org", RecordType::TXT) {
        match answer.result {
            Ok(found) => println!("{}: {:?}", answer.server, found.txt()),
            Err(err) if err.is_missing() => println!("{}: not there yet", answer.server),
            Err(err) => println!("{}: {}", answer.server, err),
        }
    }
    Ok(())
}
```

A resolver for authoritative servers does not set the RD flag and does not ask again for the target
of a CNAME, because the servers know nothing outside of their zone. `Resolver::authoritative(name)`
is `find_delegation` and `resolver` in one call.

### Reverse DNS

```rust
use microdns::{reverse_name, Resolver};
use std::net::IpAddr;

fn main() -> Result<(), microdns::Error> {
    let ip: IpAddr = "8.8.8.8".parse().unwrap();
    println!("{}", reverse_name(ip)); // 8.8.8.8.in-addr.arpa
    println!("{:?}", Resolver::system().lookup_ptr(ip)?); // ["dns.google"]
    Ok(())
}
```

`reverse_name` also writes the `ip6.arpa` name of an IPv6 address. `parse_reverse_name` is the
opposite.

### Configuration

`ResolverConfig` has these fields. Build one with `ResolverConfig::system()`,
`ResolverConfig::public()`, `ResolverConfig::new(servers)` or `ResolverConfig::direct(servers)`,
then change the fields.

| Field | Default | Meaning |
|---|---|---|
| `servers` | system or public | Servers in the order they are asked |
| `timeout` | 3 seconds | Wait for one attempt |
| `attempts` | 2 | Tries at one server after a timeout |
| `recursion_desired` | true | The RD flag. Off for `direct`. |
| `edns_payload_size` | `Some(1232)` | EDNS0 payload size. `None` sends plain queries. |
| `tcp_fallback` | true | Ask again over TCP when the answer is truncated |
| `follow_cnames` | true | Ask for the target of a CNAME that the answer does not hold. Off for `direct`. |
| `max_cname_hops` | 8 | Most CNAME records in one lookup |

```rust
use microdns::{Resolver, ResolverConfig};
use std::time::Duration;

let mut config = ResolverConfig::system().with_fallback(&ResolverConfig::public());
config.timeout = Duration::from_secs(2);
let resolver = Resolver::new(config);
```

### What is checked

- A query has a random 16-bit id, from `/dev/urandom` on Unix.
- Every query uses a new UDP socket on a port that the operating system chooses. The socket is
  connected to the server.
- An answer is ignored unless it repeats the id, the name, the type and the class of the query.
  The wait goes on until the time is up.
- Records in the answer that do not belong to the name or to its CNAME chain are ignored.
- The parser checks every length, count and compression pointer. A pointer chain is cut after 32
  jumps, a name at 255 bytes, and a count that cannot fit into the packet is refused before any
  record is read.
- A name is always plain ASCII. A dot or a backslash inside a label is written `\.` or `\\`, and a
  byte that is not printable is written `\DDD`.

### Platforms

`ResolverConfig::system()` reads the `nameserver` lines of `/etc/resolv.conf`. On Windows and on
Android the file does not exist, and the public servers are used. An IPv6 link-local server in that
file needs a numeric zone (`fe80::1%2`). A zone with a name of an interface (`%en0`) cannot be
turned into a number with the standard library, so that server is left out.

### Migrating from 0.1

The functions of 0.1 and `DnsConfig` still work. See [CHANGELOG.md](CHANGELOG.md) for the list of
changes that can break a program.

## Default DNS Servers

The library defaults to using these DNS servers in order:

1. 1.1.1.1 (Cloudflare primary)
2. 1.0.0.1 (Cloudflare secondary)
3. 8.8.8.8 (Google primary)
4. 8.8.4.4 (Google secondary)

## Tests

`cargo test` runs the tests that need no network. They use real packets and a stand-in server on
the loopback interface. The tests that talk to the real network are ignored. Run them with
`cargo test -- --ignored`.

## License

MIT license
