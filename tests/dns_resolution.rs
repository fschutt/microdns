//! Tests that talk to the real network. They are ignored by default, because they need a network
//! and the answers change. Run them with `cargo test -- --ignored`.

use microdns::{
    lookup_ip_addresses, lookup_ip_addresses_with_config, lookup_mx_records, DnsConfig, Error,
    RecordType, Resolver, ResolverConfig, Transport,
};

#[test]
#[ignore = "needs the network"]
fn test_google_mx_records() -> Result<(), Error> {
    let mx_records = lookup_mx_records("google.com")?;

    // Verify we got some MX records
    assert!(!mx_records.is_empty(), "No MX records found for google.com");

    // Google mail servers usually contain "google.com" in their names
    let google_mx = mx_records
        .iter()
        .find(|mx| mx.server.contains("google.com"));
    assert!(
        google_mx.is_some(),
        "No Google mail servers found in MX records"
    );

    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_a_record_resolution() -> Result<(), Error> {
    let ips = lookup_ip_addresses("google.com")?;

    // Verify we got some IP addresses
    assert!(!ips.is_empty(), "No IP addresses found for google.com");

    // Check that we have at least one IPv4 address
    let has_ipv4 = ips.iter().any(|ip| ip.is_ipv4());
    assert!(has_ipv4, "No IPv4 addresses found for google.com");

    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_aaaa_record_resolution() -> Result<(), Error> {
    // Create config with slightly longer timeout for IPv6
    let config = DnsConfig {
        timeout: 10,
        ..Default::default()
    };

    let ips = lookup_ip_addresses_with_config("google.com", Some(config))?;

    // We might not get IPv6 addresses depending on the network configuration,
    // so this test is more permissive

    // If we got any IPs, check if at least one is IPv6
    if !ips.is_empty() {
        println!("Found {} IP addresses for google.com", ips.len());
        for ip in &ips {
            println!("  {}", ip);
        }

        // Note: not all networks support IPv6, so we don't fail the test if none are found
        let has_ipv6 = ips.iter().any(|ip| ip.is_ipv6());
        if !has_ipv6 {
            println!("Warning: No IPv6 addresses found for google.com - this may be normal depending on your network");
        }
    }

    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_mx_server_ip_resolution() -> Result<(), Error> {
    // First get MX records
    let mx_records = lookup_mx_records("google.com")?;
    assert!(!mx_records.is_empty(), "No MX records found for google.com");

    // Then try to resolve the first MX server
    let first_mx = &mx_records[0];
    println!("Resolving IP for MX server: {}", first_mx.server);

    let ips = lookup_ip_addresses(&first_mx.server)?;

    // Verify we got some IP addresses for the MX server
    assert!(
        !ips.is_empty(),
        "No IP addresses found for MX server {}",
        first_mx.server
    );

    // Print the IPs we found
    println!("Found {} IP addresses for {}", ips.len(), first_mx.server);
    for ip in ips {
        println!("  {}", ip);
    }

    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_system_resolver() -> Result<(), Error> {
    let found = Resolver::system().lookup("example.com", RecordType::A)?;
    assert!(!found.addresses().is_empty());
    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_txt_record() -> Result<(), Error> {
    // The discovery record of Domain Connect.
    let texts = Resolver::public().lookup_txt("_domainconnect.cloudflare.com")?;
    assert!(texts.iter().any(|text| text.contains("cloudflare.com")));
    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_long_txt_over_tcp() -> Result<(), Error> {
    // Without EDNS0 the answer is limited to 512 bytes over UDP. The long TXT set of github.com
    // is cut, and the resolver asks again over TCP.
    let mut config = ResolverConfig::public();
    config.edns_payload_size = None;
    let found = Resolver::new(config).lookup("github.com", RecordType::TXT)?;
    assert_eq!(found.transport, Transport::Tcp);
    assert!(found.records.len() > 5);
    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_cname_chain() -> Result<(), Error> {
    let found = Resolver::public().lookup("www.microsoft.com", RecordType::A)?;
    assert!(!found.cnames.is_empty());
    assert!(!found.addresses().is_empty());
    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_missing_names() {
    let resolver = Resolver::public();
    let result = resolver.lookup("nonexistent-xyz-98127.example.com", RecordType::TXT);
    assert!(result.unwrap_err().is_missing());
    let result = resolver.lookup("nonexistent-xyz-98127.google.com", RecordType::A);
    assert!(matches!(result, Err(Error::NxDomain)));
    // The name exists, it holds no CNAME.
    let result = resolver.lookup("github.com", RecordType::CNAME);
    assert!(matches!(result, Err(Error::NoRecordsFound)));
}

#[test]
#[ignore = "needs the network"]
fn test_reverse_dns() -> Result<(), Error> {
    let names = Resolver::public().lookup_ptr("8.8.8.8".parse().unwrap())?;
    assert_eq!(names, vec!["dns.google".to_string()]);
    let names = Resolver::public().lookup_ptr("2001:4860:4860::8888".parse().unwrap())?;
    assert_eq!(names, vec!["dns.google".to_string()]);
    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_srv_records() -> Result<(), Error> {
    let found = Resolver::public().lookup_srv("_imaps._tcp.gmail.com")?;
    assert!(!found.is_empty());
    assert_eq!(found[0].port, 993);
    assert_eq!(found[0].target, "imap.gmail.com");
    // A service that the domain does not offer is a record with the root as the target.
    let found = Resolver::public().lookup_srv("_imap._tcp.fastmail.com")?;
    assert!(found.iter().all(|record| record.is_unavailable()));
    Ok(())
}

#[test]
#[ignore = "needs the network"]
fn test_authoritative_servers() -> Result<(), Error> {
    let public = Resolver::public();
    let delegation = public.find_delegation("www.example.com")?;
    assert_eq!(delegation.zone, "example.com");
    assert!(!delegation.addresses().is_empty());

    let zone = delegation.resolver();
    let answers = zone.query_each("example.com", RecordType::A);
    assert!(!answers.is_empty());
    for answer in answers {
        let found = answer.result?;
        assert!(found.authoritative);
        assert!(!found.addresses().is_empty());
    }
    Ok(())
}
