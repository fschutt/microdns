//! Every record type, parsed from real packets (hex, see `common/fixtures.rs`), and the helpers
//! around them: names, queries, reverse names, the legacy parse functions and the configuration.

mod common;

use common::fixtures::*;
use common::{unhex, wire_name};
use microdns::{
    build_dns_query, parse_answer, parse_dns_header, parse_dns_name, parse_ip_records,
    parse_mx_records, parse_reverse_name, parse_server_address, reverse_name, skip_question,
    DnsConfig, DnsHeader, Error, Message, MxRecord, Query, RecordData, RecordType, ResolverConfig,
    SrvRecord, DEFAULT_EDNS_PAYLOAD_SIZE, DNS_TYPE_MX, DNS_TYPE_SRV,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

fn parse(hex: &str) -> Message {
    Message::parse(&unhex(hex)).expect("the packet parses")
}

fn txt_of(record: &microdns::DnsRecord) -> &microdns::TxtRecord {
    match &record.data {
        RecordData::TXT(txt) => txt,
        other => panic!("expected TXT, got {:?}", other),
    }
}

fn srv_of(record: &microdns::DnsRecord) -> &SrvRecord {
    match &record.data {
        RecordData::SRV(srv) => srv,
        other => panic!("expected SRV, got {:?}", other),
    }
}

fn srv(priority: u16, weight: u16, port: u16, target: &str) -> SrvRecord {
    SrvRecord {
        priority,
        weight,
        port,
        target: target.to_string(),
    }
}

/// A packet that asks `_imaps._tcp.example.com` for SRV records, with these answers. The name of
/// the question starts at byte 12, and `example.com` inside it at byte 24.
fn srv_packet(answers: &[Vec<u8>]) -> Vec<u8> {
    let mut packet = unhex("123481800001");
    packet.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 0]);
    packet.extend_from_slice(&wire_name("_imaps._tcp.example.com"));
    packet.extend_from_slice(&[0, 33, 0, 1]);
    for answer in answers {
        packet.extend_from_slice(answer);
    }
    packet
}

// ---------------------------------------------------------------------------------------------
// Record types

#[test]
fn a_records() {
    let message = parse(A_EXAMPLE_COM);
    assert_eq!(message.header.id, 0x1234);
    assert!(message.header.is_response());
    assert!(message.header.recursion_desired());
    assert!(message.header.recursion_available());
    assert!(!message.header.is_authoritative());
    assert!(!message.header.is_truncated());
    assert_eq!(message.header.rcode(), 0);
    assert_eq!(message.questions.len(), 1);
    assert_eq!(message.questions[0].name, "example.com");
    assert_eq!(message.questions[0].record_type, 1);
    assert_eq!(message.questions[0].class, 1);

    let addresses: Vec<_> = message.answers.iter().map(|r| r.ip_addr()).collect();
    assert_eq!(
        addresses,
        vec![
            Some(IpAddr::V4(Ipv4Addr::new(104, 20, 23, 154))),
            Some(IpAddr::V4(Ipv4Addr::new(172, 66, 147, 243))),
        ]
    );
    assert_eq!(message.answers[0].name, "example.com");
    assert_eq!(message.answers[0].ttl, 88);
    assert_eq!(message.answers[0].class, 1);
    assert_eq!(message.answers[0].rtype(), RecordType::A);
}

#[test]
fn the_opt_record_becomes_edns() {
    let message = parse(A_EXAMPLE_COM);
    let edns = message.edns.expect("an OPT record");
    assert_eq!(edns.udp_payload_size, 1232);
    assert_eq!(edns.extended_rcode, 0);
    assert_eq!(edns.version, 0);
    assert!(!edns.dnssec_ok);
    // The OPT record is not a record of the zone.
    assert!(message.additionals.is_empty());
    assert_eq!(message.rcode(), 0);
}

#[test]
fn aaaa_records() {
    let message = parse(AAAA_EXAMPLE_COM);
    let addresses: Vec<_> = message.answers.iter().map(|r| r.ip_addr()).collect();
    assert_eq!(
        addresses,
        vec![
            Some(IpAddr::V6(
                "2606:4700:10::ac42:93f3".parse::<Ipv6Addr>().unwrap()
            )),
            Some(IpAddr::V6(
                "2606:4700:10::6814:179a".parse::<Ipv6Addr>().unwrap()
            )),
        ]
    );
    assert_eq!(message.answers[0].rtype(), RecordType::AAAA);
}

#[test]
fn ns_records_with_compressed_names() {
    let message = parse(NS_EXAMPLE_COM);
    let names: Vec<_> = message.answers.iter().map(|r| r.data.clone()).collect();
    assert_eq!(
        names,
        vec![
            RecordData::NS("hera.ns.cloudflare.com".to_string()),
            RecordData::NS("elliott.ns.cloudflare.com".to_string()),
        ]
    );
    assert_eq!(message.answers[0].ttl, 83096);
}

#[test]
fn soa_record() {
    let message = parse(SOA_EXAMPLE_COM);
    match &message.answers[0].data {
        RecordData::SOA(soa) => {
            assert_eq!(soa.primary, "elliott.ns.cloudflare.com");
            assert_eq!(soa.mailbox, "dns.cloudflare.com");
            assert_eq!(soa.serial, 2422151317);
            assert_eq!(soa.refresh, 10000);
            assert_eq!(soa.retry, 2400);
            assert_eq!(soa.expire, 604800);
            assert_eq!(soa.minimum, 1800);
        }
        other => panic!("expected SOA, got {:?}", other),
    }
}

#[test]
fn mx_records() {
    let message = parse(MX_GMAIL_COM);
    let mx: Vec<(u16, String)> = message
        .answers
        .iter()
        .map(|r| match &r.data {
            RecordData::MX { priority, server } => (*priority, server.clone()),
            other => panic!("expected MX, got {:?}", other),
        })
        .collect();
    // In the order of the packet, which is not the order of the priorities.
    assert_eq!(mx.len(), 5);
    assert_eq!(mx[0], (10, "alt1.gmail-smtp-in.l.google.com".to_string()));
    assert_eq!(mx[2], (5, "gmail-smtp-in.l.google.com".to_string()));
}

#[test]
fn srv_records() {
    let message = parse(SRV_IMAPS_GMAIL_COM);
    assert_eq!(message.questions[0].name, "_imaps._tcp.gmail.com");
    assert_eq!(message.questions[0].record_type, 33);
    assert_eq!(message.answers.len(), 1);
    let answer = &message.answers[0];
    assert_eq!(answer.name, "_imaps._tcp.gmail.com");
    assert_eq!(answer.record_type, 33);
    assert_eq!(answer.rtype(), RecordType::SRV);
    assert_eq!(answer.class, 1);
    assert_eq!(answer.ttl, 86400);
    assert_eq!(srv_of(answer), &srv(5, 0, 993, "imap.gmail.com"));
    assert!(!srv_of(answer).is_unavailable());

    let message = parse(SRV_SIP_TLS_MICROSOFT_COM);
    assert_eq!(
        srv_of(&message.answers[0]),
        &srv(100, 1, 443, "sipdir.online.lync.com")
    );
}

#[test]
fn srv_with_the_root_as_target_is_not_offered() {
    // RFC 2782: a target of "." says that the service is decidedly not available.
    let message = parse(SRV_IMAP_FASTMAIL_COM);
    let found = srv_of(&message.answers[0]);
    assert_eq!(found, &srv(0, 0, 0, ""));
    assert!(found.is_unavailable());
}

#[test]
fn srv_round_trip() {
    for (numbers, target) in [
        ((0, 0, 0), ""),
        ((1, 2, 3), "a"),
        ((10, 60, 993), "imap.example.org"),
        ((0x8000, 0x00FF, 0xFF00), "host.sub.example.org"),
        ((65535, 65535, 65535), "x.example.com"),
    ] {
        let record = common::srv_record(&common::QUESTION_NAME, 300, numbers, target);
        let message = Message::parse(&srv_packet(&[record])).unwrap();
        assert_eq!(message.answers.len(), 1);
        assert_eq!(message.answers[0].ttl, 300);
        assert_eq!(
            srv_of(&message.answers[0]),
            &srv(numbers.0, numbers.1, numbers.2, target)
        );
    }
}

#[test]
fn srv_target_may_be_compressed() {
    // The target of the first record starts at byte 59: the name of the question and its type
    // and class end at 41, then come the owner (2 bytes), the 10 fixed bytes and 6 bytes of
    // numbers.
    let first_target = srv_packet(&[]).len() + 2 + 10 + 6;
    assert_eq!(first_target, 59);

    let data = |target: &[u8]| {
        let mut data = vec![0, 10, 0, 60, 0x03, 0xE1]; // priority 10, weight 60, port 993
        data.extend_from_slice(target);
        data
    };
    let record = |target: &[u8]| common::record(&common::QUESTION_NAME, 33, 60, &data(target));
    let packet = srv_packet(&[
        // A label, then a pointer to `example.com` inside the name of the question.
        record(&[4, b'i', b'm', b'a', b'p', 0xC0, 24]),
        // Only a pointer, to the whole name of the question.
        record(&[0xC0, 12]),
        // Only a pointer, to `example.com`.
        record(&[0xC0, 24]),
        // A label, then a pointer to the target of the first record.
        record(&[3, b'm', b'x', b'1', 0xC0, first_target as u8]),
    ]);
    let message = Message::parse(&packet).unwrap();
    let targets: Vec<&str> = message
        .answers
        .iter()
        .map(|answer| srv_of(answer).target.as_str())
        .collect();
    assert_eq!(
        targets,
        vec![
            "imap.example.com",
            "_imaps._tcp.example.com",
            "example.com",
            "mx1.imap.example.com"
        ]
    );
    for answer in &message.answers {
        let found = srv_of(answer);
        assert_eq!((found.priority, found.weight, found.port), (10, 60, 993));
    }
}

#[test]
fn srv_as_text() {
    assert_eq!(
        parse(SRV_IMAPS_GMAIL_COM).answers[0].data.to_string(),
        "5 0 993 imap.gmail.com"
    );
    assert_eq!(
        parse(SRV_SIP_TLS_MICROSOFT_COM).answers[0].data.to_string(),
        "100 1 443 sipdir.online.lync.com"
    );
    assert_eq!(
        parse(SRV_IMAP_FASTMAIL_COM).answers[0].data.to_string(),
        "0 0 0 ."
    );
}

#[test]
fn null_mx() {
    // RFC 7505: priority 0 and the root as the server says "this domain takes no mail".
    let message = parse(MX_EXAMPLE_COM);
    assert_eq!(
        message.answers[0].data,
        RecordData::MX {
            priority: 0,
            server: String::new()
        }
    );
}

#[test]
fn txt_record_with_one_string() {
    let message = parse(TXT_DOMAINCONNECT_CLOUDFLARE_COM);
    let txt = txt_of(&message.answers[0]);
    assert_eq!(txt.strings.len(), 1);
    assert_eq!(
        txt.to_string_lossy(),
        "api.cloudflare.com/client/v4/dns/domainconnect"
    );
    assert_eq!(
        txt.to_string(),
        "api.cloudflare.com/client/v4/dns/domainconnect"
    );
}

#[test]
fn txt_record_with_several_strings_is_joined_without_a_separator() {
    // A 2048-bit DKIM key does not fit into one character-string of 255 bytes.
    let message = parse(TXT_DKIM_GITHUB_COM);
    let txt = message
        .answers
        .iter()
        .find_map(|r| match &r.data {
            RecordData::TXT(txt) => Some(txt),
            _ => None,
        })
        .expect("a TXT record");
    assert_eq!(txt.strings.len(), 2);
    assert_eq!(txt.strings[0].len(), 255);
    assert!(txt.strings[1].len() < 255);

    let joined = txt.joined();
    assert_eq!(joined.len(), txt.strings[0].len() + txt.strings[1].len());
    let text = txt.to_string_lossy();
    assert!(text.starts_with("k=rsa; t=s; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"));
    // The join is plain: no space between the two strings, and the key ends with its own end.
    assert!(text.ends_with("IDAQAB"));
    assert_eq!(text.matches(' ').count(), 2);
}

#[test]
fn cname_record_and_its_target() {
    let message = parse(A_WWW_GITHUB_COM);
    assert_eq!(message.answers.len(), 2);
    assert_eq!(message.answers[0].name, "www.github.com");
    assert_eq!(
        message.answers[0].data,
        RecordData::CNAME("github.com".to_string())
    );
    // The owner of the address is the target of the CNAME.
    assert_eq!(message.answers[1].name, "github.com");
    assert_eq!(
        message.answers[1].ip_addr(),
        Some(IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4)))
    );
}

#[test]
fn chain_of_cnames() {
    let message = parse(A_WWW_MICROSOFT_COM);
    let targets: Vec<String> = message
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RecordData::CNAME(target) => Some(target.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        targets,
        vec![
            "www.microsoft.com-c-3.edgekey.net".to_string(),
            "e13678.dscb.akamaiedge.net".to_string()
        ]
    );
    assert_eq!(message.answers[2].name, "e13678.dscb.akamaiedge.net");
}

#[test]
fn ptr_records_of_an_ipv4_and_an_ipv6_address() {
    let v4 = parse(PTR_8_8_8_8);
    assert_eq!(
        v4.answers[0].data,
        RecordData::PTR("dns.google".to_string())
    );
    assert_eq!(
        v4.questions[0].name,
        reverse_name("8.8.8.8".parse().unwrap())
    );

    let v6 = parse(PTR_IPV6_GOOGLE_DNS);
    assert_eq!(
        v6.answers[0].data,
        RecordData::PTR("dns.google".to_string())
    );
    assert_eq!(
        v6.questions[0].name,
        reverse_name("2001:4860:4860::8888".parse().unwrap())
    );
}

#[test]
fn caa_record() {
    let message = parse(CAA_GOOGLE_COM);
    assert_eq!(
        message.answers[0].data,
        RecordData::CAA {
            flags: 0,
            tag: "issue".to_string(),
            value: "pki.goog".to_string()
        }
    );
    assert_eq!(message.answers[0].rtype(), RecordType::CAA);
}

#[test]
fn nodata_has_the_soa_in_the_authority_section() {
    let message = parse(NODATA_GITHUB_COM_CNAME);
    assert_eq!(message.header.rcode(), 0);
    assert!(message.answers.is_empty());
    assert_eq!(message.authorities.len(), 1);
    assert_eq!(message.authorities[0].rtype(), RecordType::SOA);
}

#[test]
fn nxdomain_has_response_code_3() {
    let message = parse(NXDOMAIN_GOOGLE_COM);
    assert_eq!(message.header.rcode(), 3);
    assert_eq!(message.rcode(), 3);
    assert!(message.answers.is_empty());
}

#[test]
fn nxdomain_can_come_with_a_cname() {
    let message = parse(NXDOMAIN_CNAME_DKIM_MICROSOFT_COM);
    assert_eq!(message.header.rcode(), 3);
    assert_eq!(message.answers.len(), 1);
    assert_eq!(message.answers[0].rtype(), RecordType::CNAME);
}

#[test]
fn truncated_answer_has_the_tc_flag() {
    let message = parse(TXT_GITHUB_COM_TRUNCATED);
    assert!(message.header.is_truncated());
    assert!(message.answers.is_empty());
    let full = parse(TXT_GITHUB_COM_TCP);
    assert!(!full.header.is_truncated());
    assert!(full.answers.len() > 5);
    assert!(full
        .answers
        .iter()
        .all(|r| r.rtype() == RecordType::TXT && txt_of(r).strings.iter().all(|s| s.len() <= 255)));
}

#[test]
fn authoritative_answer_has_the_aa_flag() {
    let message = parse(A_EXAMPLE_COM_AUTHORITATIVE);
    assert!(message.header.is_authoritative());
    assert!(!message.header.recursion_available());
}

#[test]
fn unknown_types_are_skipped_by_their_length() {
    // A record of type 65 (HTTPS) sits between two A records.
    let question = [wire_name("example.com"), vec![0, 1, 0, 1]].concat();
    let header = unhex("123481800001000300000000");
    let first = common::a_record(&common::QUESTION_NAME, 60, [1, 2, 3, 4]);
    let unknown = common::record(&common::QUESTION_NAME, 65, 60, &[9, 9, 9, 9, 9]);
    let last = common::a_record(&common::QUESTION_NAME, 60, [5, 6, 7, 8]);
    let packet = [header, question, first, unknown, last].concat();

    let message = Message::parse(&packet).unwrap();
    assert_eq!(message.answers.len(), 3);
    assert_eq!(message.answers[1].data, RecordData::Unknown);
    assert_eq!(message.answers[1].record_type, 65);
    assert_eq!(
        message.answers[2].ip_addr(),
        Some(IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)))
    );
}

#[test]
fn record_data_as_text() {
    let texts = |hex: &str| -> Vec<String> {
        parse(hex)
            .answers
            .iter()
            .map(|r| r.data.to_string())
            .collect()
    };
    assert_eq!(
        texts(A_EXAMPLE_COM),
        vec!["104.20.23.154", "172.66.147.243"]
    );
    assert_eq!(
        texts(AAAA_EXAMPLE_COM),
        vec!["2606:4700:10::ac42:93f3", "2606:4700:10::6814:179a"]
    );
    assert_eq!(
        texts(NS_EXAMPLE_COM),
        vec!["hera.ns.cloudflare.com", "elliott.ns.cloudflare.com"]
    );
    assert_eq!(texts(MX_GMAIL_COM)[2], "5 gmail-smtp-in.l.google.com");
    assert_eq!(texts(MX_EXAMPLE_COM), vec!["0 ."]);
    assert_eq!(texts(PTR_8_8_8_8), vec!["dns.google"]);
    assert_eq!(
        texts(TXT_DOMAINCONNECT_CLOUDFLARE_COM),
        vec!["api.cloudflare.com/client/v4/dns/domainconnect"]
    );
    assert_eq!(
        texts(SOA_EXAMPLE_COM),
        vec!["elliott.ns.cloudflare.com dns.cloudflare.com 2422151317 10000 2400 604800 1800"]
    );
    assert_eq!(texts(CAA_GOOGLE_COM), vec!["0 issue \"pki.goog\""]);
    assert_eq!(texts(A_WWW_GITHUB_COM), vec!["github.com", "140.82.121.4"]);
    assert_eq!(RecordData::Unknown.to_string(), "(unknown record type)");
}

// ---------------------------------------------------------------------------------------------
// Header, names and the functions of version 0.1

#[test]
fn header_flags() {
    let header = DnsHeader::parse(&unhex(A_EXAMPLE_COM)).unwrap();
    assert_eq!(header.flags, 0x8180);
    assert_eq!(header.opcode(), 0);
    let header = DnsHeader::parse(&unhex(A_EXAMPLE_COM_AUTHORITATIVE)).unwrap();
    assert_eq!(header.flags, 0x8400);
    assert!(DnsHeader::parse(&[0; 11]).is_err());
}

#[test]
fn parse_dns_header_maps_the_response_code() {
    assert!(parse_dns_header(&unhex(A_EXAMPLE_COM)).is_ok());
    assert!(matches!(
        parse_dns_header(&unhex(NXDOMAIN_GOOGLE_COM)),
        Err(Error::NxDomain)
    ));
    let mut servfail = unhex(A_EXAMPLE_COM);
    servfail[3] = 0x82;
    assert!(matches!(parse_dns_header(&servfail), Err(Error::ServFail)));
    servfail[3] = 0x85;
    assert!(matches!(
        parse_dns_header(&servfail),
        Err(Error::ServerError(5))
    ));
}

#[test]
fn skip_question_parse_answer_and_parse_dns_name() {
    let packet = unhex(A_EXAMPLE_COM);
    assert_eq!(parse_dns_name(&packet, 12).unwrap(), "example.com");
    // The owner of the first answer is a pointer to the name of the question.
    assert_eq!(parse_dns_name(&packet, 29).unwrap(), "example.com");

    let after_question = skip_question(&packet, 12).unwrap();
    assert_eq!(after_question, 29);
    let (record, next) = parse_answer(&packet, after_question).unwrap();
    assert_eq!(record.record_type, 1);
    assert_eq!(record.data, RecordData::A(Ipv4Addr::new(104, 20, 23, 154)));
    assert_eq!(next, 45);
}

#[test]
fn parse_mx_records_sorts_by_priority() {
    let records = parse_mx_records(&unhex(MX_GMAIL_COM)).unwrap();
    let priorities: Vec<u16> = records.iter().map(|r| r.priority).collect();
    assert_eq!(priorities, vec![5, 10, 20, 30, 40]);
    assert_eq!(
        records[0],
        MxRecord {
            priority: 5,
            server: "gmail-smtp-in.l.google.com".to_string()
        }
    );
}

#[test]
fn parse_ip_records_follows_the_cname_in_the_packet() {
    let ips = parse_ip_records(&unhex(A_WWW_GITHUB_COM)).unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(140, 82, 121, 4))]);
    let ips = parse_ip_records(&unhex(A_WWW_MICROSOFT_COM)).unwrap();
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(23, 59, 18, 102))]);
}

#[test]
fn the_legacy_parse_functions_tell_nxdomain_from_nodata() {
    assert!(matches!(
        parse_ip_records(&unhex(NXDOMAIN_GOOGLE_COM)),
        Err(Error::NxDomain)
    ));
    assert!(matches!(
        parse_ip_records(&unhex(NODATA_GITHUB_COM_CNAME)),
        Err(Error::NoRecordsFound)
    ));
    assert!(matches!(
        parse_mx_records(&unhex(A_EXAMPLE_COM)),
        Err(Error::NoRecordsFound)
    ));
}

#[test]
fn a_record_for_another_name_in_the_answer_does_not_count() {
    // The answer to a question for example.com holds an A record of another name. A server that
    // answers like this is wrong or hostile.
    let question = [wire_name("example.com"), vec![0, 1, 0, 1]].concat();
    let header = unhex("123481800001000100000000");
    let other = common::a_record(&wire_name("evil.example"), 60, [6, 6, 6, 6]);
    let packet = [header, question, other].concat();
    assert!(matches!(
        parse_ip_records(&packet),
        Err(Error::NoRecordsFound)
    ));
}

#[test]
fn names_are_escaped_so_that_they_stay_one_name() {
    // A label with a dot, a backslash, a control byte and a byte over 127.
    let mut packet = vec![0u8; 12];
    packet.extend_from_slice(&[
        7, b'a', b'.', b'b', b'\\', 0x07, 0xFF, b'z', 3, b'c', b'o', b'm', 0,
    ]);
    assert_eq!(
        parse_dns_name(&packet, 12).unwrap(),
        "a\\.b\\\\\\007\\255z.com"
    );
}

#[test]
fn query_names_with_escapes_round_trip() {
    for name in [
        "example.com",
        "example.com.",
        "a\\.b.example.com",
        "a\\\\b.example",
        "x\\007y.example",
        "x\\255y.example",
    ] {
        let bytes = Query::new(name, RecordType::TXT).to_bytes().unwrap();
        let message = Message::parse(&bytes).unwrap();
        let again = Query::new(&message.questions[0].name, RecordType::TXT)
            .to_bytes()
            .unwrap();
        assert_eq!(
            Message::parse(&again).unwrap().questions[0].name,
            message.questions[0].name,
            "{}",
            name
        );
    }
    // The escape `\065` is the letter A.
    let bytes = Query::new("\\065bc.example", RecordType::A)
        .to_bytes()
        .unwrap();
    assert_eq!(
        Message::parse(&bytes).unwrap().questions[0].name,
        "Abc.example"
    );
}

#[test]
fn the_root_name() {
    for name in ["", "."] {
        let bytes = Query::new(name, RecordType::NS).to_bytes().unwrap();
        assert_eq!(Message::parse(&bytes).unwrap().questions[0].name, "");
    }
}

#[test]
fn names_that_cannot_be_written() {
    let long_label = "a".repeat(64);
    let many = vec!["abcdefghi"; 30].join(".");
    for name in [
        "a..b",
        ".example",
        "example..",
        "bad\\",
        "bad\\2",
        "bad\\256",
        "bad\\2x5",
        long_label.as_str(),
        many.as_str(),
    ] {
        assert!(
            matches!(
                Query::new(name, RecordType::A).to_bytes(),
                Err(Error::InvalidName)
            ),
            "{}",
            name
        );
    }
    // A label of 63 bytes and a name of 253 characters are fine.
    let label = "a".repeat(63);
    assert!(Query::new(&label, RecordType::A).to_bytes().is_ok());
    let longest = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
    assert_eq!(longest.len(), 63 * 3 + 61 + 3);
    assert!(Query::new(&longest, RecordType::A).to_bytes().is_ok());
    let too_long = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(62));
    assert!(Query::new(&too_long, RecordType::A).to_bytes().is_err());
}

#[test]
fn query_bytes() {
    let query = Query {
        id: 0xBEEF,
        name: "example.com".to_string(),
        record_type: RecordType::TXT,
        recursion_desired: true,
        edns_payload_size: Some(1232),
    };
    assert_eq!(
        query.to_bytes().unwrap(),
        unhex(concat!(
            "beef",
            "0100",
            "0001",
            "0000",
            "0000",
            "0001", // header, one OPT in the additionals
            "076578616d706c6503636f6d00",
            "0010",
            "0001", // question
            "00",
            "0029",
            "04d0",
            "00000000",
            "0000", // OPT: 1232 bytes, no flags, no options
        ))
    );

    let plain = Query {
        id: 0x0102,
        name: "example.com".to_string(),
        record_type: RecordType::A,
        recursion_desired: false,
        edns_payload_size: None,
    };
    assert_eq!(
        plain.to_bytes().unwrap(),
        unhex("010200000001000000000000076578616d706c6503636f6d0000010001")
    );
}

#[test]
fn srv_query_bytes() {
    let query = Query {
        id: 0x0102,
        name: "_imaps._tcp.example.org".to_string(),
        record_type: RecordType::SRV,
        recursion_desired: true,
        edns_payload_size: None,
    };
    let expected = [
        unhex("010201000001000000000000"),
        wire_name("_imaps._tcp.example.org"),
        unhex("00210001"),
    ]
    .concat();
    assert_eq!(query.to_bytes().unwrap(), expected);
}

#[test]
fn queries_have_random_ids() {
    let mut ids = std::collections::HashSet::new();
    for _ in 0..1000 {
        ids.insert(Query::new("example.com", RecordType::A).id);
        let packet = build_dns_query("example.com", DNS_TYPE_MX).unwrap();
        ids.insert(u16::from_be_bytes([packet[0], packet[1]]));
    }
    // 2000 draws from 65536 values leave about 1970 different ones. A fixed id leaves one.
    assert!(ids.len() > 1500, "only {} different ids", ids.len());
    assert_eq!(DEFAULT_EDNS_PAYLOAD_SIZE, 1232);
}

#[test]
fn build_dns_query_is_a_plain_recursive_query() {
    let packet = build_dns_query("Example.COM", DNS_TYPE_MX).unwrap();
    let message = Message::parse(&packet).unwrap();
    assert!(message.header.recursion_desired());
    assert!(message.edns.is_none());
    assert_eq!(message.questions[0].name, "Example.COM");
    assert_eq!(message.questions[0].record_type, DNS_TYPE_MX);
    assert!(build_dns_query("a..b", 1).is_err());
}

// ---------------------------------------------------------------------------------------------
// Reverse names

#[test]
fn reverse_names() {
    assert_eq!(
        reverse_name("192.0.2.1".parse().unwrap()),
        "1.2.0.192.in-addr.arpa"
    );
    assert_eq!(
        reverse_name("2001:db8::1".parse().unwrap()),
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
    );
    assert_eq!(
        reverse_name("2001:4860:4860::8888".parse().unwrap()),
        "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.ip6.arpa"
    );
    // 4 bytes of address, or 32 labels of one digit.
    assert_eq!(
        reverse_name("0.0.0.0".parse().unwrap()).split('.').count(),
        6
    );
    assert_eq!(reverse_name("::".parse().unwrap()).split('.').count(), 34);
}

#[test]
fn reverse_names_parse_back() {
    for ip in [
        "192.0.2.1",
        "8.8.8.8",
        "255.255.255.255",
        "2001:db8::1",
        "::1",
        "fe80::1234:5678",
    ] {
        let ip: IpAddr = ip.parse().unwrap();
        assert_eq!(parse_reverse_name(&reverse_name(ip)), Some(ip));
        assert_eq!(
            parse_reverse_name(&format!("{}.", reverse_name(ip))),
            Some(ip)
        );
        assert_eq!(
            parse_reverse_name(&reverse_name(ip).to_uppercase()),
            Some(ip)
        );
    }
    for bad in [
        "",
        "in-addr.arpa",
        "1.2.3.in-addr.arpa",
        "1.2.3.4.5.in-addr.arpa",
        "256.2.3.4.in-addr.arpa",
        "+1.2.3.4.in-addr.arpa",
        "a.2.3.4.in-addr.arpa",
        "1.2.3.4.example.com",
        "1.0.0.ip6.arpa",
        "g.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
        "10.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
    ] {
        assert_eq!(parse_reverse_name(bad), None, "{}", bad);
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration

#[test]
fn resolv_conf() {
    let text = "\
# This file is generated.
search example.test
options edns0 trust-ad
nameserver 192.0.2.53
nameserver 2001:db8::53   # a comment after the address
nameserver fe80::1%en0
nameserver fe80::2%7
nameserver fe80::3
nameserver 192.0.2.53
nameserver
nameserver not-an-address
 nameserver   198.51.100.1
";
    let config = ResolverConfig::from_resolv_conf(text);
    let servers: Vec<String> = config.servers.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        servers,
        vec![
            "192.0.2.53:53",
            "[2001:db8::53]:53",
            "[fe80::2%7]:53",
            "198.51.100.1:53",
        ]
    );
}

#[test]
fn resolv_conf_keeps_at_most_eight_servers() {
    let text: String = (1..=12)
        .map(|i| format!("nameserver 192.0.2.{}\n", i))
        .collect();
    assert_eq!(ResolverConfig::from_resolv_conf(&text).servers.len(), 8);
    assert!(ResolverConfig::from_resolv_conf("").servers.is_empty());
}

#[test]
fn the_system_config_always_has_a_server() {
    assert!(!ResolverConfig::system().servers.is_empty());
}

#[test]
fn config_defaults() {
    let config = ResolverConfig::public();
    let servers: Vec<String> = config.servers.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        servers,
        vec!["1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "8.8.4.4:53"]
    );
    assert_eq!(config.timeout, Duration::from_secs(3));
    assert_eq!(config.attempts, 2);
    assert!(config.recursion_desired);
    assert_eq!(config.edns_payload_size, Some(1232));
    assert!(config.tcp_fallback);
    assert!(config.follow_cnames);
    assert_eq!(config.max_cname_hops, 8);
    assert_eq!(ResolverConfig::default(), config);

    let direct = ResolverConfig::direct(vec!["192.0.2.1:53".parse().unwrap()]);
    assert!(!direct.recursion_desired);
    assert!(!direct.follow_cnames);
    assert!(direct.tcp_fallback);
    assert_eq!(direct.edns_payload_size, Some(1232));
}

#[test]
fn with_fallback_adds_each_server_once() {
    let first: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let config = ResolverConfig::new(vec![first, "8.8.8.8:53".parse().unwrap()])
        .with_fallback(&ResolverConfig::public());
    let servers: Vec<String> = config.servers.iter().map(|s| s.to_string()).collect();
    assert_eq!(
        servers,
        vec![
            "192.0.2.1:53",
            "8.8.8.8:53",
            "1.1.1.1:53",
            "1.0.0.1:53",
            "8.8.4.4:53"
        ]
    );
}

#[test]
fn server_addresses() {
    assert_eq!(
        parse_server_address("1.1.1.1"),
        Some("1.1.1.1:53".parse().unwrap())
    );
    assert_eq!(
        parse_server_address(" 9.9.9.9:5353 "),
        Some("9.9.9.9:5353".parse().unwrap())
    );
    assert_eq!(
        parse_server_address("::1"),
        Some("[::1]:53".parse().unwrap())
    );
    assert_eq!(
        parse_server_address("[2001:db8::1]:853"),
        Some("[2001:db8::1]:853".parse().unwrap())
    );
    assert_eq!(parse_server_address("dns.example"), None);
    assert_eq!(parse_server_address(""), None);
}

#[test]
fn the_config_of_version_0_1_maps_to_a_resolver_config() {
    let old = DnsConfig {
        servers: vec![
            "192.0.2.1".to_string(),
            "192.0.2.2:5353".to_string(),
            "::1".to_string(),
        ],
        timeout: 7,
    };
    let config = ResolverConfig::from(&old);
    let servers: Vec<String> = config.servers.iter().map(|s| s.to_string()).collect();
    assert_eq!(servers, vec!["192.0.2.1:53", "192.0.2.2:5353", "[::1]:53"]);
    assert_eq!(config.timeout, Duration::from_secs(7));
    assert_eq!(config.attempts, 1);

    let default = DnsConfig::default();
    assert_eq!(default.timeout, 5);
    assert_eq!(
        ResolverConfig::from(&default).servers,
        ResolverConfig::public().servers
    );
}

#[test]
fn error_helpers() {
    assert!(Error::NxDomain.is_missing());
    assert!(Error::NoRecordsFound.is_missing());
    assert!(!Error::ServFail.is_missing());
    assert!(!Error::Timeout.is_missing());
    let timeout: Error = std::io::Error::from(std::io::ErrorKind::TimedOut).into();
    assert!(matches!(timeout, Error::Timeout));
    let would_block: Error = std::io::Error::from(std::io::ErrorKind::WouldBlock).into();
    assert!(matches!(would_block, Error::Timeout));
    let other: Error = std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into();
    assert!(matches!(other, Error::Io(_)));
    for error in [
        Error::NxDomain,
        Error::ServFail,
        Error::NoRecordsFound,
        Error::InvalidName,
        Error::CnameLoop,
        Error::NoServers,
    ] {
        assert!(!error.to_string().is_empty());
    }
}

#[test]
fn record_type_numbers() {
    for (record_type, code) in [
        (RecordType::A, 1),
        (RecordType::NS, 2),
        (RecordType::CNAME, 5),
        (RecordType::SOA, 6),
        (RecordType::PTR, 12),
        (RecordType::MX, 15),
        (RecordType::TXT, 16),
        (RecordType::AAAA, 28),
        (RecordType::CAA, 257),
    ] {
        assert_eq!(record_type.code(), code);
        assert_eq!(RecordType::from(code), record_type);
    }
    assert_eq!(RecordType::from(999), RecordType::Other(999));
    assert_eq!(RecordType::Other(999).code(), 999);
    assert_eq!(RecordType::Other(999).to_string(), "TYPE999");
    assert_eq!(RecordType::TXT.to_string(), "TXT");
}

#[test]
fn the_srv_record_type_is_a_constant() {
    // SRV is not a variant, so the enum of version 0.2.0 stays as it was.
    assert_eq!(DNS_TYPE_SRV, 33);
    assert_eq!(RecordType::SRV.code(), 33);
    assert_eq!(RecordType::SRV, RecordType::Other(33));
    assert_eq!(RecordType::from(33), RecordType::SRV);
    assert_eq!(u16::from(RecordType::SRV), 33);
    assert_eq!(RecordType::SRV.to_string(), "SRV");
    assert_eq!(RecordType::Other(34).to_string(), "TYPE34");
    // It works as a pattern, like a variant.
    assert!(matches!(RecordType::from(33), RecordType::SRV));
    assert!(!matches!(RecordType::from(34), RecordType::SRV));
}
