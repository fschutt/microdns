//! Looks up one name, like a small `dig`.
//!
//! ```text
//! cargo run --example lookup -- _dmarc.example.org TXT
//! cargo run --example lookup -- example.org A @1.1.1.1
//! cargo run --example lookup -- example.org A --authoritative
//! cargo run --example lookup -- 8.8.8.8 PTR
//! ```

use microdns::{
    parse_server_address, reverse_name, Error, Lookup, RecordData, RecordType, Resolver,
    ResolverConfig,
};

fn parse_type(text: &str) -> Option<RecordType> {
    let record_type = match text.to_ascii_uppercase().as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "CNAME" => RecordType::CNAME,
        "NS" => RecordType::NS,
        "MX" => RecordType::MX,
        "TXT" => RecordType::TXT,
        "PTR" => RecordType::PTR,
        "SOA" => RecordType::SOA,
        "CAA" => RecordType::CAA,
        "SRV" => RecordType::SRV,
        _ => return None,
    };
    Some(record_type)
}

/// One record data as text. The strings of a TXT record are joined.
fn show(data: &RecordData) -> String {
    match data {
        RecordData::TXT(txt) => format!("{:?}", txt.to_string_lossy()),
        RecordData::SRV(_) => data.to_string(),
        other => format!("{:?}", other),
    }
}

fn print(found: &Lookup) {
    for alias in &found.cnames {
        println!(
            "{}\t{}\tCNAME\t{}",
            alias.name,
            alias.ttl,
            show(&alias.data)
        );
    }
    for record in &found.records {
        println!(
            "{}\t{}\t{}\t{}",
            record.name,
            record.ttl,
            record.rtype(),
            show(&record.data)
        );
    }
    if found.ends_in_cname() {
        println!(
            "(the alias leads to {}, not followed)",
            found.canonical_name
        );
    }
}

fn main() -> Result<(), Error> {
    let mut name = String::from("example.com");
    let mut record_type = RecordType::A;
    let mut server = None;
    let mut authoritative = false;

    let mut positional = 0;
    for arg in std::env::args().skip(1) {
        if let Some(address) = arg.strip_prefix('@') {
            server = parse_server_address(address);
        } else if arg == "--authoritative" {
            authoritative = true;
        } else if positional == 0 {
            name = arg;
            positional += 1;
        } else if let Some(parsed) = parse_type(&arg) {
            record_type = parsed;
        }
    }

    // An address is looked up by its reverse name.
    if let Ok(ip) = name.parse() {
        name = reverse_name(ip);
        record_type = RecordType::PTR;
    }

    let resolver = match server {
        Some(server) => Resolver::new(ResolverConfig::new(vec![server])),
        None => Resolver::new(ResolverConfig::system().with_fallback(&ResolverConfig::public())),
    };

    if authoritative {
        let delegation = resolver.find_delegation(&name)?;
        println!("zone {}", delegation.zone);
        let zone = delegation.resolver();
        for answer in zone.query_each(&name, record_type) {
            println!("; {}", answer.server);
            match answer.result {
                Ok(found) => print(&found),
                Err(Error::NxDomain) => println!("NXDOMAIN"),
                Err(Error::NoRecordsFound) => println!("NODATA"),
                Err(err) => println!("error: {}", err),
            }
        }
        return Ok(());
    }

    match resolver.lookup(&name, record_type) {
        Ok(found) => print(&found),
        Err(Error::NxDomain) => println!("NXDOMAIN"),
        Err(Error::NoRecordsFound) => println!("NODATA"),
        Err(err) => return Err(err),
    }
    Ok(())
}
