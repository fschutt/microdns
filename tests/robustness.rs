//! Input from the network is hostile. None of these inputs may panic, hang or allocate without
//! bound. Most of them have to be an error.

mod common;

use common::fixtures::*;
use common::{unhex, wire_name};
use microdns::{
    parse_answer, parse_dns_header, parse_dns_name, parse_ip_records, parse_mx_records,
    skip_question, DnsHeader, Error, Message, Query, RecordType,
};

/// A small deterministic generator (xorshift), so that a failure can be repeated
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

/// Every parser of the crate on the same bytes. The result does not matter, the call must return.
fn feed_everything(bytes: &[u8]) {
    let _ = Message::parse(bytes);
    let _ = DnsHeader::parse(bytes);
    let _ = parse_dns_header(bytes);
    let _ = parse_mx_records(bytes);
    let _ = parse_ip_records(bytes);
    for pos in [
        0,
        1,
        11,
        12,
        13,
        29,
        45,
        bytes.len().saturating_sub(1),
        bytes.len(),
    ] {
        let _ = parse_dns_name(bytes, pos);
        let _ = skip_question(bytes, pos);
        let _ = parse_answer(bytes, pos);
    }
}

fn fixtures() -> Vec<Vec<u8>> {
    [
        A_EXAMPLE_COM,
        AAAA_EXAMPLE_COM,
        NS_EXAMPLE_COM,
        SOA_EXAMPLE_COM,
        MX_EXAMPLE_COM,
        MX_GMAIL_COM,
        TXT_DOMAINCONNECT_CLOUDFLARE_COM,
        TXT_DKIM_GITHUB_COM,
        A_WWW_GITHUB_COM,
        A_WWW_MICROSOFT_COM,
        PTR_8_8_8_8,
        PTR_IPV6_GOOGLE_DNS,
        CAA_GOOGLE_COM,
        NODATA_GITHUB_COM_CNAME,
        NXDOMAIN_GOOGLE_COM,
        NXDOMAIN_CNAME_DKIM_MICROSOFT_COM,
        TXT_GITHUB_COM_TRUNCATED,
        TXT_GITHUB_COM_TCP,
        A_EXAMPLE_COM_AUTHORITATIVE,
        SRV_IMAPS_GMAIL_COM,
        SRV_IMAP_FASTMAIL_COM,
        SRV_SIP_TLS_MICROSOFT_COM,
        NXDOMAIN_SRV_XMPP_SERVER_GMAIL_COM,
    ]
    .iter()
    .map(|hex| unhex(hex))
    .collect()
}

/// A packet with one question for `example.com` and the given records in the answer section
fn answer_packet(count: u16, records: &[Vec<u8>]) -> Vec<u8> {
    let mut packet = unhex("123481800001");
    packet.extend_from_slice(&count.to_be_bytes());
    packet.extend_from_slice(&unhex("000000000000"));
    packet.truncate(12);
    packet.extend_from_slice(&wire_name("example.com"));
    packet.extend_from_slice(&[0, 1, 0, 1]);
    for record in records {
        packet.extend_from_slice(record);
    }
    packet
}

// ---------------------------------------------------------------------------------------------
// Random and damaged input

#[test]
fn random_bytes() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    for _ in 0..30_000 {
        let len = random.below(700);
        feed_everything(&random.bytes(len));
    }
}

#[test]
fn random_bytes_behind_a_plausible_header() {
    // Counts that are small enough to be believed, so that the record parsers get to run.
    let mut random = Random(0xDEAD_BEEF_CAFE_F00D);
    for _ in 0..30_000 {
        let mut packet = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 1, 0, 1];
        let len = random.below(300);
        packet.extend_from_slice(&random.bytes(len));
        feed_everything(&packet);
    }
}

#[test]
fn every_prefix_of_a_real_packet_is_an_error_and_never_a_panic() {
    for packet in fixtures() {
        for len in 0..packet.len() {
            assert!(
                Message::parse(&packet[..len]).is_err(),
                "a prefix of {} of {} bytes parsed",
                len,
                packet.len()
            );
            feed_everything(&packet[..len]);
        }
        assert!(Message::parse(&packet).is_ok());
    }
}

#[test]
fn every_byte_of_a_real_packet_changed() {
    for packet in fixtures() {
        // The big packet gets only a few values for each byte, so that the test stays quick.
        let values: &[u8] = if packet.len() > 1000 {
            &[0x00, 0xC0, 0xFF]
        } else {
            &[0x00, 0x01, 0x3F, 0x40, 0x7F, 0x80, 0xBF, 0xC0, 0xFF]
        };
        for index in 0..packet.len() {
            for &value in values {
                let mut changed = packet.clone();
                changed[index] = value;
                feed_everything(&changed);
            }
            let mut flipped = packet.clone();
            flipped[index] ^= 0x01;
            feed_everything(&flipped);
        }
    }
}

#[test]
fn two_bytes_of_a_real_packet_changed() {
    let mut random = Random(42);
    for packet in fixtures() {
        for _ in 0..2000 {
            let mut changed = packet.clone();
            for _ in 0..2 {
                let index = random.below(changed.len());
                changed[index] = random.next() as u8;
            }
            feed_everything(&changed);
        }
    }
}

#[test]
fn big_buffers() {
    for fill in [0x00u8, 0xFF, 0xC0, 0x3F] {
        feed_everything(&vec![fill; 65535]);
    }
    // Pointers all over the buffer.
    let mut packet = vec![0u8; 65535];
    for (index, byte) in packet.iter_mut().enumerate() {
        *byte = if index % 2 == 0 {
            0xC0
        } else {
            (index / 2 % 256) as u8
        };
    }
    feed_everything(&packet);
}

// ---------------------------------------------------------------------------------------------
// Names

#[test]
fn a_pointer_to_itself() {
    // The name at byte 12 is a pointer to byte 12.
    let mut packet = vec![0u8; 12];
    packet.extend_from_slice(&[0xC0, 0x0C]);
    assert!(matches!(
        parse_dns_name(&packet, 12),
        Err(Error::MalformedPacket)
    ));
}

#[test]
fn two_pointers_that_point_at_each_other() {
    let mut packet = vec![0u8; 12];
    packet.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C]);
    assert!(matches!(
        parse_dns_name(&packet, 12),
        Err(Error::MalformedPacket)
    ));
    assert!(matches!(
        parse_dns_name(&packet, 14),
        Err(Error::MalformedPacket)
    ));
}

#[test]
fn a_label_that_leads_into_a_pointer_loop() {
    // "a", then a pointer back to the start of the name: a.a.a.a... until the name is too long.
    let mut packet = vec![0u8; 12];
    packet.extend_from_slice(&[1, b'a', 0xC0, 0x0C]);
    assert!(matches!(
        parse_dns_name(&packet, 12),
        Err(Error::MalformedPacket)
    ));
}

#[test]
fn a_loop_inside_the_record_of_a_message() {
    // The owner name of the answer points at itself.
    let record = {
        let mut record = vec![0xC0, 12 + 13 + 4];
        record.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        record
    };
    let packet = answer_packet(1, &[record]);
    assert!(matches!(
        Message::parse(&packet),
        Err(Error::MalformedPacket)
    ));
    assert!(parse_ip_records(&packet).is_err());
}

#[test]
fn a_chain_of_pointers_is_followed_up_to_a_limit() {
    // Pointer after pointer, then the name "a". The chain is longer than any real name needs.
    fn chain(pointers: usize) -> Vec<u8> {
        let mut packet = vec![0u8; 12];
        for index in 0..pointers {
            let target = 12 + 2 * (index + 1);
            packet.extend_from_slice(&[0xC0, target as u8]);
        }
        packet.extend_from_slice(&[1, b'a', 0]);
        packet
    }
    assert_eq!(parse_dns_name(&chain(1), 12).unwrap(), "a");
    assert_eq!(parse_dns_name(&chain(32), 12).unwrap(), "a");
    assert!(parse_dns_name(&chain(33), 12).is_err());
    assert!(parse_dns_name(&chain(100), 12).is_err());
}

#[test]
fn a_pointer_that_leaves_the_buffer() {
    let mut packet = vec![0u8; 12];
    packet.extend_from_slice(&[0xC0, 0xFF]);
    assert!(parse_dns_name(&packet, 12).is_err());
    // A pointer in the last byte, without its second byte.
    let mut packet = vec![0u8; 12];
    packet.push(0xC0);
    assert!(parse_dns_name(&packet, 12).is_err());
}

#[test]
fn reserved_label_types() {
    for first in [0x40u8, 0x41, 0x80, 0xBF] {
        let mut packet = vec![0u8; 12];
        packet.extend_from_slice(&[first, 1, 2, 3, 0]);
        assert!(parse_dns_name(&packet, 12).is_err(), "{:#x}", first);
    }
}

#[test]
fn a_label_that_runs_past_the_buffer() {
    let mut packet = vec![0u8; 12];
    packet.extend_from_slice(&[63, b'a', b'b']);
    assert!(parse_dns_name(&packet, 12).is_err());
}

#[test]
fn a_name_without_its_end() {
    let mut packet = vec![0u8; 12];
    packet.extend_from_slice(&[3, b'c', b'o', b'm']);
    assert!(parse_dns_name(&packet, 12).is_err());
    assert!(parse_dns_name(&packet, 100).is_err());
    assert!(parse_dns_name(&[], 0).is_err());
}

#[test]
fn names_are_cut_at_255_bytes() {
    // 127 labels of one byte are 254 bytes with the final zero: 255, the longest name.
    let build = |labels: usize| {
        let mut packet = vec![0u8; 12];
        for _ in 0..labels {
            packet.extend_from_slice(&[1, b'a']);
        }
        packet.push(0);
        packet
    };
    assert!(parse_dns_name(&build(127), 12).is_ok());
    assert!(parse_dns_name(&build(128), 12).is_err());
    assert!(parse_dns_name(&build(5000), 12).is_err());
}

// ---------------------------------------------------------------------------------------------
// Counts and lengths

#[test]
fn counts_that_cannot_fit() {
    for header in [
        "123481800000ffff000000000000", // 65535 answers
        "12348180ffff000000000000",     // 65535 questions
        "123481800001000000ff00000000", // 255 authorities
        "12348180000000000000ffff",     // 65535 additionals
        "12348180ffffffffffffffffffff", // everything
    ] {
        let mut packet = unhex(header);
        packet.truncate(12);
        packet.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert!(
            matches!(Message::parse(&packet), Err(Error::MalformedPacket)),
            "{}",
            header
        );
    }
}

#[test]
fn a_count_that_is_one_too_high() {
    // One answer in the bytes, two in the header.
    let record = common::a_record(&[0xC0, 0x0C], 60, [1, 2, 3, 4]);
    let mut packet = answer_packet(1, &[record]);
    assert!(Message::parse(&packet).is_ok());
    packet[7] = 2;
    assert!(Message::parse(&packet).is_err());
}

#[test]
fn a_data_length_that_leaves_the_buffer() {
    let mut record = common::a_record(&[0xC0, 0x0C], 60, [1, 2, 3, 4]);
    let end = record.len();
    record[end - 5] = 0xFF; // the data length is now 255, the data has 4 bytes
    let packet = answer_packet(1, &[record]);
    assert!(Message::parse(&packet).is_err());
}

#[test]
fn data_of_the_wrong_size() {
    for (record_type, data) in [
        (1u16, vec![1, 2, 3]),    // A with 3 bytes
        (1, vec![1, 2, 3, 4, 5]), // A with 5 bytes
        (28, vec![0; 15]),        // AAAA with 15 bytes
        (28, vec![0; 17]),        // AAAA with 17 bytes
        (15, vec![0, 1]),         // MX without a name
        (15, vec![]),             // MX without anything
        (2, vec![]),              // NS without a name
        (5, vec![]),              // CNAME without a name
        (12, vec![]),             // PTR without a name
        (6, vec![0, 0]),          // SOA that is too short
        (
            6,
            vec![0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ), // SOA, 19 bytes
        (33, vec![]),             // SRV without anything
        (33, vec![0, 1]),         // SRV with a priority only
        (33, vec![0, 1, 0, 2]),   // SRV without a port
        (33, vec![0, 1, 0, 2, 1]), // SRV with half a port
        (33, vec![0, 1, 0, 2, 1, 0xBB]), // SRV without a target
        (257, vec![0]),           // CAA without a tag length
        (257, vec![0, 9, b'a']),  // CAA with a tag that is longer than the data
        (16, vec![5, b'a', b'b']), // TXT whose string is longer than the data
        (16, vec![255]),          // TXT with a length and no string
    ] {
        let packet = answer_packet(1, &[common::record(&[0xC0, 0x0C], record_type, 60, &data)]);
        assert!(
            matches!(Message::parse(&packet), Err(Error::MalformedPacket)),
            "type {} with {:?}",
            record_type,
            data
        );
    }
}

#[test]
fn a_name_in_the_data_that_runs_past_the_data() {
    // A CNAME whose data is 3 bytes: the label says 5 bytes, and the bytes after the record are
    // there, but they are not part of the data.
    let mut record = common::record(&[0xC0, 0x0C], 5, 60, &[5, b'a', b'b']);
    record.extend_from_slice(&[b'c', b'd', b'e', 0]);
    let packet = answer_packet(1, &[record]);
    assert!(matches!(
        Message::parse(&packet),
        Err(Error::MalformedPacket)
    ));
}

#[test]
fn an_mx_name_that_starts_after_the_data() {
    // The data holds only the priority, the bytes of a valid name follow it in the packet.
    let mut record = common::record(&[0xC0, 0x0C], 15, 60, &[0, 10]);
    record.extend_from_slice(&wire_name("mail.example.com"));
    let packet = answer_packet(1, &[record]);
    assert!(Message::parse(&packet).is_err());
}

#[test]
fn an_srv_name_that_runs_past_the_data() {
    // The target says 5 bytes, the data holds 3 of them, and the bytes after the record are
    // there, but they are not part of the data.
    let mut record = common::record(&[0xC0, 0x0C], 33, 60, &[0, 1, 0, 2, 1, 0xBB, 5, b'a', b'b']);
    record.extend_from_slice(&[b'c', b'd', b'e', 0]);
    let packet = answer_packet(1, &[record]);
    assert!(matches!(
        Message::parse(&packet),
        Err(Error::MalformedPacket)
    ));
}

#[test]
fn an_srv_target_that_starts_after_the_data() {
    // The data holds the three numbers. A valid name follows in the packet, outside the data.
    let mut record = common::record(&[0xC0, 0x0C], 33, 60, &[0, 1, 0, 2, 1, 0xBB]);
    record.extend_from_slice(&wire_name("imap.example.com"));
    let packet = answer_packet(1, &[record]);
    assert!(matches!(
        Message::parse(&packet),
        Err(Error::MalformedPacket)
    ));
}

#[test]
fn an_srv_target_is_cut_at_255_bytes() {
    // Three labels of 63 bytes and a fourth: 192 + 62 bytes with the length bytes, and the final
    // zero. A fourth label of 61 bytes makes 255, the longest name. 62 bytes make 256.
    let target = |last: usize| {
        wire_name(&format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(last)
        ))
    };
    let packet_with = |target: Vec<u8>| {
        let mut data = vec![0, 1, 0, 2, 1, 0xBB];
        data.extend_from_slice(&target);
        answer_packet(1, &[common::record(&[0xC0, 0x0C], 33, 60, &data)])
    };

    assert_eq!(target(61).len(), 255);
    assert!(Message::parse(&packet_with(target(61))).is_ok());
    assert_eq!(target(62).len(), 256);
    assert!(matches!(
        Message::parse(&packet_with(target(62))),
        Err(Error::MalformedPacket)
    ));
    // Far too long: eight labels of 63 bytes.
    let huge = wire_name(&vec!["e".repeat(63); 8].join("."));
    assert!(matches!(
        Message::parse(&packet_with(huge)),
        Err(Error::MalformedPacket)
    ));
}

#[test]
fn an_srv_target_that_loops_or_leaves_the_packet() {
    let packet_with = |target: &[u8]| {
        let mut data = vec![0, 1, 0, 2, 1, 0xBB];
        data.extend_from_slice(target);
        answer_packet(1, &[common::record(&[0xC0, 0x0C], 33, 60, &data)])
    };
    // The target starts at byte 47: the question ends at 29, then come the owner (2 bytes), the 10
    // fixed bytes and the 6 bytes of numbers.
    let target_at = answer_packet(1, &[]).len() + 2 + 10 + 6;
    assert_eq!(target_at, 47);

    // A pointer to itself.
    assert!(matches!(
        Message::parse(&packet_with(&[0xC0, target_at as u8])),
        Err(Error::MalformedPacket)
    ));
    // A label, then a pointer back to the label: the name grows until it is too long.
    assert!(matches!(
        Message::parse(&packet_with(&[1, b'a', 0xC0, target_at as u8])),
        Err(Error::MalformedPacket)
    ));
    // A pointer behind the end of the packet.
    assert!(matches!(
        Message::parse(&packet_with(&[0xC0, 0xFF])),
        Err(Error::MalformedPacket)
    ));
    // A pointer that is cut off.
    assert!(matches!(
        Message::parse(&packet_with(&[0xC0])),
        Err(Error::MalformedPacket)
    ));
    // The reserved label types.
    for first in [0x40u8, 0x80] {
        assert!(matches!(
            Message::parse(&packet_with(&[first, b'a', 0])),
            Err(Error::MalformedPacket)
        ));
    }
}

#[test]
fn every_srv_port_is_a_port() {
    // The port is any 16-bit number. There is no value that is refused, also not 0.
    for port in [0u16, 1, 80, 993, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF] {
        let record = common::srv_record(&[0xC0, 0x0C], 60, (1, 2, port), "imap.example.com");
        let message = Message::parse(&answer_packet(1, &[record])).unwrap();
        match &message.answers[0].data {
            microdns::RecordData::SRV(srv) => assert_eq!(srv.port, port),
            other => panic!("expected SRV, got {:?}", other),
        }
    }
}

#[test]
fn empty_txt_data_is_no_strings() {
    let packet = answer_packet(1, &[common::record(&[0xC0, 0x0C], 16, 60, &[])]);
    let message = Message::parse(&packet).unwrap();
    match &message.answers[0].data {
        microdns::RecordData::TXT(txt) => assert!(txt.strings.is_empty()),
        other => panic!("{:?}", other),
    }
}

#[test]
fn txt_with_empty_strings_and_odd_bytes() {
    let data = [0, 3, 0xFF, 0x00, b'\n', 0];
    let packet = answer_packet(1, &[common::record(&[0xC0, 0x0C], 16, 60, &data)]);
    let message = Message::parse(&packet).unwrap();
    match &message.answers[0].data {
        microdns::RecordData::TXT(txt) => {
            assert_eq!(txt.strings, vec![vec![], vec![0xFF, 0x00, b'\n'], vec![]]);
            // Bytes that are not UTF-8 do not stop the text.
            assert!(txt.to_string_lossy().contains('\u{FFFD}'));
        }
        other => panic!("{:?}", other),
    }
}

#[test]
fn two_opt_records_and_an_opt_with_a_name() {
    let opt = common::record(&[0], 41, 0, &[]);
    let mut packet = unhex("123481800001000000000002");
    packet.extend_from_slice(&wire_name("example.com"));
    packet.extend_from_slice(&[0, 1, 0, 1]);
    packet.extend_from_slice(&opt);
    packet.extend_from_slice(&opt);
    assert!(Message::parse(&packet).is_err());

    let named = common::record(&wire_name("example.com"), 41, 0, &[]);
    let mut packet = unhex("123481800001000000000001");
    packet.extend_from_slice(&wire_name("example.com"));
    packet.extend_from_slice(&[0, 1, 0, 1]);
    packet.extend_from_slice(&named);
    assert!(Message::parse(&packet).is_err());
}

#[test]
fn the_extended_response_code_joins_the_header() {
    // BADVERS is 16: an upper part of 1 and a lower part of 0.
    let mut packet = unhex("123481800001000000000001");
    packet.extend_from_slice(&wire_name("example.com"));
    packet.extend_from_slice(&[0, 1, 0, 1]);
    packet.extend_from_slice(&common::record(&[0], 41, 0x01000000, &[]));
    let message = Message::parse(&packet).unwrap();
    assert_eq!(message.header.rcode(), 0);
    assert_eq!(message.rcode(), 16);
}

#[test]
fn trailing_bytes_are_ignored() {
    let mut packet = unhex(A_EXAMPLE_COM);
    packet.extend_from_slice(&[1, 2, 3, 4, 5]);
    assert_eq!(Message::parse(&packet).unwrap().answers.len(), 2);
}

// ---------------------------------------------------------------------------------------------
// Names that the caller gives

#[test]
fn hostile_query_names() {
    let huge = "a".repeat(1_000_000);
    let backslashes = "\\".repeat(100_000);
    let dots = ".".repeat(100_000);
    let escapes = "\\255".repeat(100_000);
    for name in [
        huge.as_str(),
        backslashes.as_str(),
        dots.as_str(),
        escapes.as_str(),
        "\u{0}",
        "a\u{0}b",
        "\n",
    ] {
        // Either a packet or InvalidName. Not a panic.
        match Query::new(name, RecordType::A).to_bytes() {
            Ok(packet) => assert!(Message::parse(&packet).is_ok(), "{:?}", name.len()),
            Err(error) => assert!(matches!(error, Error::InvalidName)),
        }
    }
}
