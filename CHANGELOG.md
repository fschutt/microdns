# Changelog

## 0.2.1 - 2026-12-09

### Added

- SRV records (RFC 2782). A record is decoded into its priority, weight, port and target. The target may use name compression.
- `SrvRecord` with the fields `priority`, `weight`, `port` and `target`. `SrvRecord::is_unavailable()` is true when the target is the root name: the domain says that it does not offer the service.
- `RecordData::SRV(SrvRecord)`. It prints as `5 0 993 imap.example.org`.
- `RecordType::SRV` and `DNS_TYPE_SRV` (33). `RecordType::SRV` is a constant and not a variant, so no `match` on `RecordType` breaks. It is the same value as `RecordType::Other(33)` and as `RecordType::from(33)`, and its text is `SRV`.
- `Resolver::lookup_srv()` and `Lookup::srv()` give the SRV records in the order to try them: the lowest priority number first, then the highest weight first. Equal records keep the order of the answer.
- Tests for SRV: real packets, a round trip, a compressed target, a record that is cut off, a port that is cut off, a target that is too long, and a target with a pointer loop.
- An ignored test asks the real network for an SRV record.
- `examples/lookup.rs` knows the type SRV.

### Changed

- The text of `RecordType::Other(33)` is `SRV`. It was `TYPE33`.

Nothing else changes. The API of 0.2.0 stays as it is.

## 0.2.0 - 2026-12-09

### Added

- Record types CNAME, NS, TXT, PTR, SOA and CAA.
- The strings of a TXT record are joined without a separator, as SPF and DKIM need it.
- `Resolver` with `lookup`, `lookup_txt`, `lookup_mx`, `lookup_ns`, `lookup_ip` and `lookup_ptr`.
- A lookup follows CNAME chains with a hop limit and a loop check. The CNAME records are kept in `Lookup::cnames`.
- A truncated UDP answer is asked again over TCP, with the 2-byte length in front.
- EDNS0 with a payload size of 1232. A server that does not know it is asked again without it.
- Random 16-bit query ids from the operating system. Every query uses a new socket, so the operating system picks a new source port.
- An answer is ignored unless it repeats the id, the name, the type and the class of the query.
- `ResolverConfig` with servers, timeout, attempts, RD flag, EDNS0 size, TCP fallback and CNAME limits.
- `ResolverConfig::system()` reads `/etc/resolv.conf`. Without it, the public servers are used.
- `ResolverConfig::direct()` and `Resolver::query_each()` ask each server of a list on its own, at the same time. This is for the authoritative servers of a zone.
- `Resolver::find_delegation()` and `Resolver::authoritative()` find the name servers of a zone.
- `reverse_name()` and `parse_reverse_name()` for IPv4 and IPv6.
- `Message`, `Query`, `Question` and `Edns` for the whole packet.
- `RecordData` implements `Display`, and `Lookup::values()` gives the data of every record as text.
- `Error::NxDomain`, `ServFail`, `InvalidName`, `Truncated`, `CnameLoop`, `CnameChainTooLong`, `NoServers` and `Mismatch`.
- `Error::is_missing()` is true for NXDOMAIN and NODATA.
- `examples/lookup.rs`, a small `dig`.
- Tests with real packets, a stand-in DNS server on the loopback interface, and hostile input.
- The tests that need the real network are ignored. Run them with `cargo test -- --ignored`.

### Changed, and can break a program

- `Error` is `#[non_exhaustive]` and has new variants. A `match` that lists all variants needs a `_` arm.
- NXDOMAIN is now `Error::NxDomain` and SERVFAIL is `Error::ServFail`. They were `Error::ServerError(3)` and `Error::ServerError(2)`. `ServerError` keeps the other codes.
- `Error::NoRecordsFound` means NODATA: the name exists, but has no record of the type.
- A name that cannot be written is `Error::InvalidName`. It was `Error::MalformedPacket`. An empty label inside a name is an error now, it was skipped.
- A timeout of the operating system is `Error::Timeout`. It was `Error::Io`.
- `RecordData` is `#[non_exhaustive]` and has the new variants `CNAME`, `NS`, `PTR`, `TXT`, `SOA` and `CAA`. `Unknown` stays.
- `DnsRecord` has the new fields `name`, `class` and `ttl`.
- Names are always plain ASCII. A dot or a backslash inside a label is `\.` or `\\`. A byte that is not printable is `\DDD`. Before, bytes were turned into UTF-8 text.
- `build_dns_query()` uses a random id. The id was always 1.
- `parse_dns_header()` returns `NxDomain` and `ServFail` for the codes 3 and 2.
- `parse_mx_records()` and `parse_ip_records()` count only records that belong to the name of the question or to its CNAME chain. Before, they took every record of the type.
- `lookup_ip_addresses()` returns the addresses of one type when the other type fails. Before, the failure was the result.
- `resolve_mx_server_ips()` leaves out a mail server whose name does not exist. Before, that was an error for the whole call.
- Queries carry an EDNS0 record. `lookup_dns_records()` can return an answer of up to 64 KiB.

### Fixed

- A loop of compression pointers overflowed the stack and aborted the program. It is an error now.
- A truncated answer (the TC flag) was parsed as it came, without its records. It is asked again over TCP now.
- A name inside a record could end behind the data of the record. It is an error now.
- The query id was always 1. A fixed id and a fixed question make a forged answer easy.

## 0.1.0 - 2025-04-30

First release. A, AAAA and MX over UDP.
