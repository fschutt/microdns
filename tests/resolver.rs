//! The resolver against a stand-in DNS server on the loopback interface. These tests need no
//! network. The answers are the real packets of `common/fixtures.rs` and packets that are built
//! here.

mod common;

use common::fixtures::*;
use common::{
    a_record, cname_record, id_of, record, srv_record, txt_record, unhex, wire_name, with_id,
    Packet, Proto, Reply, StandIn, QUESTION_NAME,
};
use microdns::{
    lookup_dns_records, lookup_ip_addresses_with_config, lookup_mx_records_with_config,
    resolve_mx_server_ips_with_config, DnsConfig, Error, Message, RecordData, RecordType, Resolver,
    ResolverConfig, SrvRecord, Transport,
};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A configuration for the stand-in servers: one attempt, a short wait
fn fast(servers: Vec<SocketAddr>) -> ResolverConfig {
    let mut config = ResolverConfig::new(servers);
    config.timeout = Duration::from_millis(500);
    config.attempts = 1;
    config
}

fn resolver_for(server: &StandIn) -> Resolver {
    Resolver::new(fast(vec![server.addr]))
}

/// What a query asks for: the name and the type
fn question(query: &[u8]) -> (String, u16) {
    let message = Message::parse(query).expect("the query parses");
    let question = &message.questions[0];
    (question.name.clone(), question.record_type)
}

/// A server that answers every query with a real packet, with the id of the query
fn serve(hex: &'static str) -> StandIn {
    StandIn::start(move |_, query| vec![Reply::Msg(with_id(&unhex(hex), id_of(query)))])
}

/// A server that never answers
fn silent() -> StandIn {
    StandIn::start(|_, _| Vec::new())
}

fn ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

// ---------------------------------------------------------------------------------------------
// The query and the answer

#[test]
fn lookup_over_udp() {
    let server = serve(A_EXAMPLE_COM);
    let found = resolver_for(&server)
        .lookup("example.com", RecordType::A)
        .unwrap();
    assert_eq!(
        found.addresses(),
        vec![ip(104, 20, 23, 154), ip(172, 66, 147, 243)]
    );
    assert_eq!(found.values(), vec!["104.20.23.154", "172.66.147.243"]);
    assert_eq!(found.name, "example.com");
    assert_eq!(found.canonical_name, "example.com");
    assert!(found.cnames.is_empty());
    assert_eq!(found.transport, Transport::Udp);
    assert_eq!(found.server, server.addr);
    assert!(!found.authoritative);
    assert_eq!(found.ttl(), Some(88));

    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].proto, Proto::Udp);
    let query = seen[0].message();
    assert!(!query.header.is_response());
    assert!(query.header.recursion_desired());
    assert_eq!(query.questions[0].name, "example.com");
    assert_eq!(query.questions[0].record_type, 1);
    assert_eq!(query.questions[0].class, 1);
    // EDNS0 with 1232 bytes.
    assert_eq!(query.edns.unwrap().udp_payload_size, 1232);
}

#[test]
fn queries_use_random_ids_and_ports() {
    let server = serve(A_EXAMPLE_COM);
    let resolver = resolver_for(&server);
    for _ in 0..40 {
        resolver.lookup("example.com", RecordType::A).unwrap();
    }
    let seen = server.seen();
    let ids: HashSet<u16> = seen.iter().map(|s| id_of(&s.query)).collect();
    let ports: HashSet<u16> = seen.iter().map(|s| s.from.port()).collect();
    // A fixed id leaves one value. Draws from 65536 values hardly ever repeat in 40 tries.
    assert!(ids.len() >= 30, "{} different ids", ids.len());
    assert!(ports.len() >= 20, "{} different ports", ports.len());
}

#[test]
fn the_answer_may_spell_the_name_in_another_case() {
    let mut packet = unhex(A_EXAMPLE_COM);
    packet[13..20].make_ascii_uppercase();
    let server = StandIn::start(move |_, query| vec![Reply::Msg(with_id(&packet, id_of(query)))]);
    assert!(resolver_for(&server)
        .lookup("example.com", RecordType::A)
        .is_ok());
    assert!(resolver_for(&server)
        .lookup("EXAMPLE.com", RecordType::A)
        .is_ok());
}

#[test]
fn answers_that_do_not_belong_to_the_query_are_ignored() {
    // Four wrong packets come first, then the right one. The wrong ones carry an address that must
    // never be returned.
    let poison = |query: &[u8]| {
        Packet::response_to(query).answer(a_record(&QUESTION_NAME, 60, [6, 6, 6, 6]))
    };
    let server = StandIn::start(move |_, query| {
        let wrong_id = poison(query).id(id_of(query).wrapping_add(1));

        let mut wrong_name = poison(query);
        wrong_name.question = wire_name("evil.example");
        wrong_name.question.extend_from_slice(&[0, 1, 0, 1]);

        let mut wrong_type = poison(query);
        let len = wrong_type.question.len();
        wrong_type.question[len - 3] = 28;

        let mut wrong_class = poison(query);
        let len = wrong_class.question.len();
        wrong_class.question[len - 1] = 3;

        let mut not_a_response = poison(query);
        not_a_response.flags &= !0x8000;

        let mut two_questions = poison(query);
        two_questions.question_count = 2;

        let good = Packet::response_to(query).answer(a_record(&QUESTION_NAME, 60, [1, 2, 3, 4]));
        vec![
            wrong_id.reply(),
            wrong_name.reply(),
            wrong_type.reply(),
            wrong_class.reply(),
            not_a_response.reply(),
            two_questions.reply(),
            Reply::Raw(vec![1, 2, 3]),
            Reply::Raw(Vec::new()),
            good.reply(),
        ]
    });
    let found = resolver_for(&server)
        .lookup("example.com", RecordType::A)
        .unwrap();
    assert_eq!(found.addresses(), vec![ip(1, 2, 3, 4)]);
}

#[test]
fn only_wrong_answers_end_in_a_timeout() {
    let server = StandIn::start(|_, query| {
        let wrong = Packet::response_to(query)
            .id(id_of(query) ^ 0x8000)
            .answer(a_record(&QUESTION_NAME, 60, [6, 6, 6, 6]));
        vec![wrong.reply()]
    });
    let mut config = fast(vec![server.addr]);
    config.timeout = Duration::from_millis(250);
    let started = Instant::now();
    let result = Resolver::new(config).lookup("example.com", RecordType::A);
    assert!(matches!(result, Err(Error::Timeout)), "{:?}", result);
    assert!(started.elapsed() >= Duration::from_millis(250));
}

#[test]
fn a_flood_of_wrong_answers_does_not_stop_the_right_one() {
    let server = StandIn::start(|_, query| {
        let mut replies: Vec<Reply> = (1..=300u16)
            .map(|n| {
                Packet::response_to(query)
                    .id(id_of(query).wrapping_add(n))
                    .answer(a_record(&QUESTION_NAME, 60, [6, 6, 6, 6]))
                    .reply()
            })
            .collect();
        replies.push(
            Packet::response_to(query)
                .answer(a_record(&QUESTION_NAME, 60, [1, 2, 3, 4]))
                .reply(),
        );
        replies
    });
    let found = resolver_for(&server)
        .lookup("example.com", RecordType::A)
        .unwrap();
    assert_eq!(found.addresses(), vec![ip(1, 2, 3, 4)]);
}

#[test]
fn rd_flag_follows_the_config() {
    let server = serve(A_EXAMPLE_COM);
    let mut config = fast(vec![server.addr]);
    config.recursion_desired = false;
    Resolver::new(config)
        .lookup("example.com", RecordType::A)
        .unwrap();
    resolver_for(&server)
        .lookup("example.com", RecordType::A)
        .unwrap();
    let seen = server.seen();
    assert!(!seen[0].message().header.recursion_desired());
    assert!(seen[1].message().header.recursion_desired());
}

#[test]
fn invalid_names_do_not_reach_the_network() {
    let server = serve(A_EXAMPLE_COM);
    let result = resolver_for(&server).lookup("a..b", RecordType::A);
    assert!(matches!(result, Err(Error::InvalidName)));
    assert!(server.seen().is_empty());
}

#[test]
fn no_servers_is_an_error() {
    let resolver = Resolver::new(ResolverConfig::new(Vec::new()));
    assert!(matches!(
        resolver.lookup("example.com", RecordType::A),
        Err(Error::NoServers)
    ));
}

#[test]
fn query_server_asks_a_server_that_is_not_in_the_list() {
    let server = serve(A_EXAMPLE_COM_AUTHORITATIVE);
    let response = Resolver::new(ResolverConfig::new(Vec::new()))
        .query_server(server.addr, "example.com", RecordType::A)
        .unwrap();
    assert_eq!(response.server, server.addr);
    assert_eq!(response.transport, Transport::Udp);
    assert_eq!(response.message.answers.len(), 2);
    assert_eq!(
        response.bytes.len(),
        unhex(A_EXAMPLE_COM_AUTHORITATIVE).len()
    );
    assert!(response.message.header.is_authoritative());
}

// ---------------------------------------------------------------------------------------------
// Timeouts, retries and several servers

#[test]
fn a_timeout_is_tried_again() {
    let count = Arc::new(AtomicUsize::new(0));
    let counter = count.clone();
    let server = StandIn::start(move |_, query| {
        if counter.fetch_add(1, Ordering::SeqCst) == 0 {
            return Vec::new();
        }
        vec![Reply::Msg(with_id(&unhex(A_EXAMPLE_COM), id_of(query)))]
    });

    let mut config = fast(vec![server.addr]);
    config.timeout = Duration::from_millis(300);
    config.attempts = 2;
    let found = Resolver::new(config.clone())
        .lookup("example.com", RecordType::A)
        .unwrap();
    assert_eq!(found.records.len(), 2);
    assert_eq!(server.seen().len(), 2);

    // One attempt is not enough for a server that drops the first query.
    count.store(0, Ordering::SeqCst);
    config.attempts = 1;
    let result = Resolver::new(config).lookup("example.com", RecordType::A);
    assert!(matches!(result, Err(Error::Timeout)));
}

#[test]
fn the_next_server_answers_when_the_first_does_not() {
    let dead = silent();
    let live = serve(A_EXAMPLE_COM);
    let resolver = Resolver::new(fast(vec![dead.addr, live.addr]));
    let found = resolver.lookup("example.com", RecordType::A).unwrap();
    assert_eq!(found.server, live.addr);
    assert_eq!(dead.seen().len(), 1);
    assert_eq!(live.seen().len(), 1);
}

#[test]
fn a_closed_port_is_skipped() {
    let closed = {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap()
    };
    let live = serve(A_EXAMPLE_COM);
    let resolver = Resolver::new(fast(vec![closed, live.addr]));
    let found = resolver.lookup("example.com", RecordType::A).unwrap();
    assert_eq!(found.server, live.addr);
}

#[test]
fn servfail_and_refused_go_to_the_next_server() {
    let failing = StandIn::start(|_, query| vec![Packet::response_to(query).rcode(2).reply()]);
    let refusing = StandIn::start(|_, query| vec![Packet::response_to(query).rcode(5).reply()]);
    let live = serve(A_EXAMPLE_COM);

    let resolver = Resolver::new(fast(vec![failing.addr, refusing.addr, live.addr]));
    let found = resolver.lookup("example.com", RecordType::A).unwrap();
    assert_eq!(found.server, live.addr);

    // Without a server left, the error of the last one is the result.
    let resolver = Resolver::new(fast(vec![refusing.addr, failing.addr]));
    assert!(matches!(
        resolver.lookup("example.com", RecordType::A),
        Err(Error::ServFail)
    ));
    let resolver = Resolver::new(fast(vec![failing.addr, refusing.addr]));
    assert!(matches!(
        resolver.lookup("example.com", RecordType::A),
        Err(Error::ServerError(5))
    ));
}

#[test]
fn nxdomain_is_an_answer_and_does_not_go_to_the_next_server() {
    let first = serve(NXDOMAIN_GOOGLE_COM);
    let second = serve(A_EXAMPLE_COM);
    let resolver = Resolver::new(fast(vec![first.addr, second.addr]));
    let result = resolver.lookup("nonexistent-xyz-98127.google.com", RecordType::A);
    assert!(matches!(result, Err(Error::NxDomain)));
    assert!(second.seen().is_empty());
}

#[test]
fn nxdomain_nodata_and_servfail_are_three_results() {
    let nxdomain = serve(NXDOMAIN_GOOGLE_COM);
    let nodata = serve(NODATA_GITHUB_COM_CNAME);
    let servfail = StandIn::start(|_, query| vec![Packet::response_to(query).rcode(2).reply()]);

    let result = resolver_for(&nxdomain).lookup("nonexistent-xyz-98127.google.com", RecordType::A);
    let nx = result.unwrap_err();
    assert!(matches!(nx, Error::NxDomain));

    let result = resolver_for(&nodata).lookup("github.com", RecordType::CNAME);
    let no = result.unwrap_err();
    assert!(matches!(no, Error::NoRecordsFound));

    let result = resolver_for(&servfail).lookup("example.com", RecordType::A);
    let fail = result.unwrap_err();
    assert!(matches!(fail, Error::ServFail));

    assert!(nx.is_missing());
    assert!(no.is_missing());
    assert!(!fail.is_missing());
}

#[test]
fn query_returns_nxdomain_as_a_response() {
    let server = serve(NXDOMAIN_GOOGLE_COM);
    let response = resolver_for(&server)
        .query("nonexistent-xyz-98127.google.com", RecordType::A)
        .unwrap();
    assert_eq!(response.message.header.rcode(), 3);
    assert_eq!(response.message.authorities.len(), 1);
}

// ---------------------------------------------------------------------------------------------
// TCP

#[test]
fn a_truncated_answer_is_asked_again_over_tcp() {
    let server = StandIn::start(|proto, query| {
        let hex = match proto {
            Proto::Udp => TXT_GITHUB_COM_TRUNCATED,
            Proto::Tcp => TXT_GITHUB_COM_TCP,
        };
        vec![Reply::Msg(with_id(&unhex(hex), id_of(query)))]
    });
    let found = resolver_for(&server)
        .lookup("github.com", RecordType::TXT)
        .unwrap();
    assert_eq!(found.transport, Transport::Tcp);
    assert!(found.records.len() > 5);
    assert!(found.txt().iter().any(|text| text.starts_with("MS=")));

    let udp = server.seen_over(Proto::Udp);
    let tcp = server.seen_over(Proto::Tcp);
    assert_eq!((udp.len(), tcp.len()), (1, 1));
    assert_eq!(udp[0].query, tcp[0].query);
}

#[test]
fn a_truncated_answer_without_the_tcp_fallback_is_an_error() {
    let server = serve(TXT_GITHUB_COM_TRUNCATED);
    let mut config = fast(vec![server.addr]);
    config.tcp_fallback = false;
    let result = Resolver::new(config).lookup("github.com", RecordType::TXT);
    assert!(matches!(result, Err(Error::Truncated)));
    assert!(server.seen_over(Proto::Tcp).is_empty());
}

#[test]
fn tcp_that_fails_is_a_failure_of_that_server() {
    // The TCP side closes the connection without an answer.
    let broken = StandIn::start(|proto, query| match proto {
        Proto::Udp => vec![Reply::Msg(with_id(
            &unhex(TXT_GITHUB_COM_TRUNCATED),
            id_of(query),
        ))],
        Proto::Tcp => Vec::new(),
    });
    let live = StandIn::start(|proto, query| {
        let hex = match proto {
            Proto::Udp => TXT_GITHUB_COM_TRUNCATED,
            Proto::Tcp => TXT_GITHUB_COM_TCP,
        };
        vec![Reply::Msg(with_id(&unhex(hex), id_of(query)))]
    });
    let result = resolver_for(&broken).lookup("github.com", RecordType::TXT);
    assert!(matches!(result, Err(Error::Io(_))), "{:?}", result);

    // The next server of the list is asked.
    let both = Resolver::new(fast(vec![broken.addr, live.addr]));
    let found = both.lookup("github.com", RecordType::TXT).unwrap();
    assert_eq!(found.server, live.addr);
}

#[test]
fn hostile_tcp_answers() {
    let truncated =
        |query: &[u8]| Reply::Msg(with_id(&unhex(TXT_GITHUB_COM_TRUNCATED), id_of(query)));

    // The id of the TCP answer is wrong.
    let wrong_id = StandIn::start(move |proto, query| match proto {
        Proto::Udp => vec![truncated(query)],
        Proto::Tcp => vec![Reply::Msg(with_id(
            &unhex(TXT_GITHUB_COM_TCP),
            id_of(query).wrapping_add(1),
        ))],
    });
    let result = resolver_for(&wrong_id).lookup("github.com", RecordType::TXT);
    assert!(matches!(result, Err(Error::Mismatch)), "{:?}", result);

    // A length of 0, then a length of 1000 with 10 bytes behind it.
    for raw in [vec![0u8, 0], [vec![0x03u8, 0xE8], vec![7u8; 10]].concat()] {
        let server = StandIn::start(move |proto, query| match proto {
            Proto::Udp => vec![truncated(query)],
            Proto::Tcp => vec![Reply::Raw(raw.clone())],
        });
        let result = resolver_for(&server).lookup("github.com", RecordType::TXT);
        assert!(
            matches!(result, Err(Error::MalformedPacket) | Err(Error::Io(_))),
            "{:?}",
            result
        );
    }

    // A server that holds the connection and says nothing.
    let stalling = StandIn::start(move |proto, query| match proto {
        Proto::Udp => vec![truncated(query)],
        Proto::Tcp => {
            std::thread::sleep(Duration::from_millis(900));
            Vec::new()
        }
    });
    let mut config = fast(vec![stalling.addr]);
    config.timeout = Duration::from_millis(300);
    let started = Instant::now();
    let result = Resolver::new(config).lookup("github.com", RecordType::TXT);
    assert!(matches!(result, Err(Error::Timeout)), "{:?}", result);
    assert!(started.elapsed() < Duration::from_millis(800));
}

#[test]
fn a_tcp_answer_that_comes_in_pieces() {
    let server = StandIn::start(|proto, query| match proto {
        Proto::Udp => vec![Reply::Msg(with_id(
            &unhex(TXT_GITHUB_COM_TRUNCATED),
            id_of(query),
        ))],
        Proto::Tcp => {
            let body = with_id(&unhex(TXT_GITHUB_COM_TCP), id_of(query));
            let length = (body.len() as u16).to_be_bytes();
            let (first, second) = body.split_at(700);
            vec![
                Reply::Raw(vec![length[0]]),
                Reply::Raw(vec![length[1]]),
                Reply::Raw(first.to_vec()),
                Reply::Raw(second.to_vec()),
            ]
        }
    });
    let found = resolver_for(&server)
        .lookup("github.com", RecordType::TXT)
        .unwrap();
    assert_eq!(found.transport, Transport::Tcp);
    assert!(found.records.len() > 5);
}

// ---------------------------------------------------------------------------------------------
// EDNS0

#[test]
fn a_server_without_edns_gets_a_plain_query() {
    for rcode in [1u16, 4] {
        // FORMERR and NOTIMP: with the question, and without it.
        for with_question in [true, false] {
            let server = StandIn::start(move |_, query| {
                let parsed = Message::parse(query).unwrap();
                if parsed.edns.is_some() {
                    let mut packet = Packet::response_to(query).rcode(rcode);
                    if !with_question {
                        packet.question.clear();
                        packet.question_count = 0;
                    }
                    return vec![packet.reply()];
                }
                vec![Reply::Msg(with_id(&unhex(A_EXAMPLE_COM), id_of(query)))]
            });
            let found = resolver_for(&server)
                .lookup("example.com", RecordType::A)
                .unwrap();
            assert_eq!(found.records.len(), 2);

            let seen = server.seen();
            assert_eq!(seen.len(), 2);
            assert!(seen[0].message().edns.is_some());
            assert!(seen[1].message().edns.is_none());
        }
    }
}

#[test]
fn a_server_that_says_formerr_to_everything_is_an_error() {
    let server = StandIn::start(|_, query| vec![Packet::response_to(query).rcode(1).reply()]);
    let result = resolver_for(&server).lookup("example.com", RecordType::A);
    assert!(matches!(result, Err(Error::ServerError(1))));
    // Once with EDNS0, once without. Not more.
    assert_eq!(server.seen().len(), 2);
}

#[test]
fn queries_without_edns() {
    let server = serve(A_EXAMPLE_COM);
    let mut config = fast(vec![server.addr]);
    config.edns_payload_size = None;
    Resolver::new(config)
        .lookup("example.com", RecordType::A)
        .unwrap();
    assert!(server.seen()[0].message().edns.is_none());
}

// ---------------------------------------------------------------------------------------------
// CNAME chains

#[test]
fn cnames_inside_one_answer() {
    let server = serve(A_WWW_GITHUB_COM);
    let found = resolver_for(&server)
        .lookup("www.github.com", RecordType::A)
        .unwrap();
    assert_eq!(found.name, "www.github.com");
    assert_eq!(found.canonical_name, "github.com");
    assert_eq!(found.cnames.len(), 1);
    assert_eq!(
        found.cnames[0].data,
        RecordData::CNAME("github.com".to_string())
    );
    assert_eq!(found.addresses(), vec![ip(140, 82, 121, 4)]);
    assert!(!found.ends_in_cname());
    // One query was enough.
    assert_eq!(server.seen().len(), 1);

    let server = serve(A_WWW_MICROSOFT_COM);
    let found = resolver_for(&server)
        .lookup("www.microsoft.com", RecordType::A)
        .unwrap();
    assert_eq!(found.cnames.len(), 2);
    assert_eq!(found.canonical_name, "e13678.dscb.akamaiedge.net");
    assert_eq!(found.addresses(), vec![ip(23, 59, 18, 102)]);
}

#[test]
fn a_dkim_key_behind_a_cname_is_one_string() {
    let server = serve(TXT_DKIM_GITHUB_COM);
    let resolver = resolver_for(&server);
    let found = resolver
        .lookup("s1._domainkey.github.com", RecordType::TXT)
        .unwrap();
    assert_eq!(found.cnames.len(), 1);
    assert_eq!(
        found.canonical_name,
        "s1.domainkey.u51742174.wl175.sendgrid.net"
    );
    let texts = found.txt();
    assert_eq!(texts.len(), 1);
    assert!(texts[0].starts_with("k=rsa; t=s; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"));
    assert!(texts[0].len() > 255);

    assert_eq!(
        resolver.lookup_txt("s1._domainkey.github.com").unwrap(),
        texts
    );
}

#[test]
fn the_cname_itself_can_be_asked_for() {
    let server = StandIn::start(|_, query| {
        vec![Packet::response_to(query)
            .answer(cname_record(&QUESTION_NAME, 60, "github.com"))
            .reply()]
    });
    let found = resolver_for(&server)
        .lookup("www.github.com", RecordType::CNAME)
        .unwrap();
    assert!(found.cnames.is_empty());
    assert_eq!(found.names(), vec!["github.com".to_string()]);
}

/// A zone of aliases for the next tests: every `n<i>.example` is an alias of `n<i+1>.example`
/// until `last`, which has an address
fn alias_zone(chain: usize) -> StandIn {
    StandIn::start(move |_, query| {
        let (name, record_type) = question(query);
        let index: usize = name
            .strip_prefix('n')
            .and_then(|rest| rest.strip_suffix(".example"))
            .and_then(|number| number.parse().ok())
            .expect("a name of the zone");
        let packet = Packet::response_to(query);
        // A record of another name that must not count.
        let packet = packet.answer(a_record(&wire_name("evil.example"), 60, [6, 6, 6, 6]));
        let packet = if index < chain {
            packet.answer(cname_record(
                &QUESTION_NAME,
                60,
                &format!("n{}.example", index + 1),
            ))
        } else if record_type == 1 {
            packet.answer(a_record(&QUESTION_NAME, 60, [10, 0, 0, 1]))
        } else {
            packet
        };
        vec![packet.reply()]
    })
}

#[test]
fn a_cname_that_the_answer_does_not_resolve_is_followed_with_new_queries() {
    let server = alias_zone(3);
    let found = resolver_for(&server)
        .lookup("n0.example", RecordType::A)
        .unwrap();
    assert_eq!(found.cnames.len(), 3);
    assert_eq!(found.canonical_name, "n3.example");
    assert_eq!(found.addresses(), vec![ip(10, 0, 0, 1)]);
    let asked: Vec<String> = server
        .seen()
        .iter()
        .map(|seen| seen.message().questions[0].name.clone())
        .collect();
    assert_eq!(
        asked,
        vec!["n0.example", "n1.example", "n2.example", "n3.example"]
    );
}

#[test]
fn a_cname_that_the_answer_does_not_resolve_stays_when_following_is_off() {
    let server = alias_zone(3);
    let mut config = fast(vec![server.addr]);
    config.follow_cnames = false;
    let found = Resolver::new(config)
        .lookup("n0.example", RecordType::A)
        .unwrap();
    assert!(found.ends_in_cname());
    assert!(found.records.is_empty());
    assert_eq!(found.cnames.len(), 1);
    assert_eq!(found.canonical_name, "n1.example");
    assert_eq!(server.seen().len(), 1);
}

#[test]
fn a_cname_to_a_name_without_the_type_is_nodata() {
    let server = alias_zone(2);
    let result = resolver_for(&server).lookup("n0.example", RecordType::AAAA);
    assert!(matches!(result, Err(Error::NoRecordsFound)), "{:?}", result);
}

#[test]
fn a_cname_to_a_name_that_does_not_exist_is_nxdomain() {
    let server = StandIn::start(|_, query| {
        let (name, _) = question(query);
        if name == "alias.example" {
            return vec![Packet::response_to(query)
                .answer(cname_record(&QUESTION_NAME, 60, "gone.example"))
                .reply()];
        }
        vec![Packet::response_to(query).rcode(3).reply()]
    });
    let result = resolver_for(&server).lookup("alias.example", RecordType::A);
    assert!(matches!(result, Err(Error::NxDomain)), "{:?}", result);

    // The same through one answer: NXDOMAIN with a CNAME, as the real packet of Microsoft.
    let server = serve(NXDOMAIN_CNAME_DKIM_MICROSOFT_COM);
    let result =
        resolver_for(&server).lookup("selector1._domainkey.microsoft.com", RecordType::TXT);
    assert!(matches!(result, Err(Error::NxDomain)), "{:?}", result);
}

#[test]
fn cname_loops() {
    // Inside one answer: a -> b -> a.
    let one_answer = StandIn::start(|_, query| {
        vec![Packet::response_to(query)
            .answer(cname_record(&QUESTION_NAME, 60, "b.example"))
            .answer(cname_record(&wire_name("b.example"), 60, "a.example"))
            .reply()]
    });
    let result = resolver_for(&one_answer).lookup("a.example", RecordType::A);
    assert!(matches!(result, Err(Error::CnameLoop)), "{:?}", result);

    // A name that is an alias of itself.
    let itself = StandIn::start(|_, query| {
        vec![Packet::response_to(query)
            .answer(cname_record(&QUESTION_NAME, 60, "a.example"))
            .reply()]
    });
    let result = resolver_for(&itself).lookup("a.example", RecordType::A);
    assert!(matches!(result, Err(Error::CnameLoop)), "{:?}", result);

    // Over several queries: a -> b, then b -> a.
    let several = StandIn::start(|_, query| {
        let (name, _) = question(query);
        let target = if name == "a.example" {
            "b.example"
        } else {
            "a.example"
        };
        vec![Packet::response_to(query)
            .answer(cname_record(&QUESTION_NAME, 60, target))
            .reply()]
    });
    let result = resolver_for(&several).lookup("a.example", RecordType::A);
    assert!(matches!(result, Err(Error::CnameLoop)), "{:?}", result);
    assert_eq!(several.seen().len(), 2);
}

#[test]
fn the_cname_hop_limit() {
    // A chain that never ends.
    let endless = alias_zone(usize::MAX);
    let result = resolver_for(&endless).lookup("n0.example", RecordType::A);
    assert!(
        matches!(result, Err(Error::CnameChainTooLong)),
        "{:?}",
        result
    );
    // 8 hops are followed. The 9th is the error.
    assert_eq!(endless.seen().len(), 9);

    // The limit is the configured one.
    let five = alias_zone(5);
    let mut config = fast(vec![five.addr]);
    config.max_cname_hops = 4;
    let result = Resolver::new(config.clone()).lookup("n0.example", RecordType::A);
    assert!(
        matches!(result, Err(Error::CnameChainTooLong)),
        "{:?}",
        result
    );
    config.max_cname_hops = 5;
    let found = Resolver::new(config)
        .lookup("n0.example", RecordType::A)
        .unwrap();
    assert_eq!(found.cnames.len(), 5);

    // A long chain inside one answer is also cut.
    let long = StandIn::start(|_, query| {
        let mut packet = Packet::response_to(query);
        packet = packet.answer(cname_record(&QUESTION_NAME, 60, "n1.example"));
        for index in 1..20 {
            packet = packet.answer(cname_record(
                &wire_name(&format!("n{}.example", index)),
                60,
                &format!("n{}.example", index + 1),
            ));
        }
        vec![packet.reply()]
    });
    let result = resolver_for(&long).lookup("n0.example", RecordType::A);
    assert!(
        matches!(result, Err(Error::CnameChainTooLong)),
        "{:?}",
        result
    );
}

// ---------------------------------------------------------------------------------------------
// The record types as they are asked

#[test]
fn txt_ns_soa_caa_and_mx_lookups() {
    let server = serve(TXT_DOMAINCONNECT_CLOUDFLARE_COM);
    assert_eq!(
        resolver_for(&server)
            .lookup_txt("_domainconnect.cloudflare.com")
            .unwrap(),
        vec!["api.cloudflare.com/client/v4/dns/domainconnect".to_string()]
    );

    let server = serve(NS_EXAMPLE_COM);
    assert_eq!(
        resolver_for(&server).lookup_ns("example.com").unwrap(),
        vec![
            "hera.ns.cloudflare.com".to_string(),
            "elliott.ns.cloudflare.com".to_string()
        ]
    );

    let server = serve(MX_GMAIL_COM);
    let mx = resolver_for(&server).lookup_mx("gmail.com").unwrap();
    let priorities: Vec<u16> = mx.iter().map(|record| record.priority).collect();
    assert_eq!(priorities, vec![5, 10, 20, 30, 40]);
    assert_eq!(mx[0].server, "gmail-smtp-in.l.google.com");

    let server = serve(MX_EXAMPLE_COM);
    let mx = resolver_for(&server).lookup_mx("example.com").unwrap();
    assert_eq!((mx[0].priority, mx[0].server.as_str()), (0, ""));

    let server = serve(SOA_EXAMPLE_COM);
    let found = resolver_for(&server)
        .lookup("example.com", RecordType::SOA)
        .unwrap();
    assert!(matches!(&found.records[0].data, RecordData::SOA(soa) if soa.serial == 2422151317));

    let server = serve(CAA_GOOGLE_COM);
    let found = resolver_for(&server)
        .lookup("google.com", RecordType::CAA)
        .unwrap();
    assert!(matches!(&found.records[0].data, RecordData::CAA { tag, .. } if tag == "issue"));
}

#[test]
fn ptr_of_an_ipv4_address() {
    let server = StandIn::start(|_, query| {
        let (name, _) = question(query);
        let packet = Packet::response_to(query);
        let packet = if name == "4.3.2.1.in-addr.arpa" {
            packet.answer(record(
                &QUESTION_NAME,
                12,
                300,
                &wire_name("mail.example.org"),
            ))
        } else {
            packet.rcode(3)
        };
        vec![packet.reply()]
    });
    let resolver = resolver_for(&server);
    assert_eq!(
        resolver.lookup_ptr(ip(1, 2, 3, 4)).unwrap(),
        vec!["mail.example.org".to_string()]
    );
    assert_eq!(
        server.seen()[0].message().questions[0].name,
        "4.3.2.1.in-addr.arpa"
    );
    assert!(matches!(
        resolver.lookup_ptr(ip(1, 2, 3, 5)),
        Err(Error::NxDomain)
    ));
}

#[test]
fn ptr_of_real_packets() {
    let server = serve(PTR_8_8_8_8);
    assert_eq!(
        resolver_for(&server).lookup_ptr(ip(8, 8, 8, 8)).unwrap(),
        vec!["dns.google".to_string()]
    );
    let server = serve(PTR_IPV6_GOOGLE_DNS);
    assert_eq!(
        resolver_for(&server)
            .lookup_ptr("2001:4860:4860::8888".parse().unwrap())
            .unwrap(),
        vec!["dns.google".to_string()]
    );
}

fn srv(priority: u16, weight: u16, port: u16, target: &str) -> SrvRecord {
    SrvRecord {
        priority,
        weight,
        port,
        target: target.to_string(),
    }
}

#[test]
fn srv_lookups_of_real_packets() {
    let server = serve(SRV_IMAPS_GMAIL_COM);
    let resolver = resolver_for(&server);
    assert_eq!(
        resolver.lookup_srv("_imaps._tcp.gmail.com").unwrap(),
        vec![srv(5, 0, 993, "imap.gmail.com")]
    );
    // The query asks for type 33.
    let query = server.seen()[0].message();
    assert_eq!(query.questions[0].name, "_imaps._tcp.gmail.com");
    assert_eq!(query.questions[0].record_type, 33);

    let found = resolver
        .lookup("_imaps._tcp.gmail.com", RecordType::SRV)
        .unwrap();
    assert_eq!(found.record_type, RecordType::SRV);
    assert_eq!(found.values(), vec!["5 0 993 imap.gmail.com"]);
    assert_eq!(found.ttl(), Some(86400));
    assert!(found.cnames.is_empty());

    let server = serve(SRV_SIP_TLS_MICROSOFT_COM);
    assert_eq!(
        resolver_for(&server)
            .lookup_srv("_sip._tls.microsoft.com")
            .unwrap(),
        vec![srv(100, 1, 443, "sipdir.online.lync.com")]
    );
}

#[test]
fn an_srv_record_that_says_not_offered() {
    let server = serve(SRV_IMAP_FASTMAIL_COM);
    let found = resolver_for(&server)
        .lookup_srv("_imap._tcp.fastmail.com")
        .unwrap();
    assert_eq!(found, vec![srv(0, 0, 0, "")]);
    assert!(found[0].is_unavailable());
}

#[test]
fn srv_records_come_in_the_order_to_try_them() {
    // The port says which record it is. The order is the lowest priority first, within a
    // priority the highest weight first, and equal records stay in the order of the answer.
    let server = StandIn::start(|_, query| {
        let packet = [
            (20, 10, 2001, "c.example.org"),
            (10, 5, 1001, "a.example.org"),
            (10, 60, 1002, "b.example.org"),
            (30, 0, 3001, "d.example.org"),
            (10, 60, 1003, "e.example.org"),
            (10, 0, 1004, "f.example.org"),
        ]
        .iter()
        .fold(
            Packet::response_to(query),
            |packet, &(priority, weight, port, target)| {
                packet.answer(srv_record(
                    &QUESTION_NAME,
                    300,
                    (priority, weight, port),
                    target,
                ))
            },
        );
        vec![packet.reply()]
    });
    let found = resolver_for(&server)
        .lookup_srv("_imaps._tcp.example.org")
        .unwrap();
    let ports: Vec<u16> = found.iter().map(|record| record.port).collect();
    assert_eq!(ports, vec![1002, 1003, 1001, 1004, 2001, 3001]);
    let priorities: Vec<u16> = found.iter().map(|record| record.priority).collect();
    assert_eq!(priorities, vec![10, 10, 10, 10, 20, 30]);
    assert_eq!(found[0].target, "b.example.org");
}

#[test]
fn srv_records_behind_a_cname() {
    let server = StandIn::start(|_, query| {
        let packet = Packet::response_to(query)
            .answer(cname_record(
                &QUESTION_NAME,
                300,
                "_imaps._tcp.mail.example.net",
            ))
            .answer(srv_record(
                &wire_name("_imaps._tcp.mail.example.net"),
                300,
                (10, 20, 993),
                "imap.mail.example.net",
            ));
        vec![packet.reply()]
    });
    let found = resolver_for(&server)
        .lookup("_imaps._tcp.example.org", RecordType::SRV)
        .unwrap();
    assert_eq!(found.canonical_name, "_imaps._tcp.mail.example.net");
    assert_eq!(found.cnames.len(), 1);
    assert_eq!(found.srv(), vec![srv(10, 20, 993, "imap.mail.example.net")]);
    assert_eq!(server.seen().len(), 1);
}

#[test]
fn srv_nxdomain_nodata_and_a_bad_record() {
    let server = serve(NXDOMAIN_SRV_XMPP_SERVER_GMAIL_COM);
    let result = resolver_for(&server).lookup_srv("_xmpp-server._tcp.gmail.com");
    assert!(matches!(result, Err(Error::NxDomain)), "{:?}", result);

    // The name exists, it holds no SRV record.
    let server = StandIn::start(|_, query| vec![Packet::response_to(query).reply()]);
    let result = resolver_for(&server).lookup_srv("_imaps._tcp.example.org");
    assert!(matches!(result, Err(Error::NoRecordsFound)), "{:?}", result);

    // A record whose port is cut off is a bad packet, not an empty answer.
    let server = StandIn::start(|_, query| {
        let packet =
            Packet::response_to(query).answer(record(&QUESTION_NAME, 33, 60, &[0, 1, 0, 2, 1]));
        vec![packet.reply()]
    });
    let result = resolver_for(&server).lookup_srv("_imaps._tcp.example.org");
    assert!(
        matches!(result, Err(Error::MalformedPacket)),
        "{:?}",
        result
    );
}

/// What a server says about one type of a host name
#[derive(Clone, Copy)]
enum Host {
    /// One address
    Address,
    /// The name exists, but has no record of the type
    NoData,
    /// A response code
    Rcode(u16),
}

/// A server for host names. It says what is set for the A and for the AAAA record.
fn host_server(a: Host, aaaa: Host) -> StandIn {
    StandIn::start(move |_, query| {
        let (_, record_type) = question(query);
        let packet = Packet::response_to(query);
        let packet = match if record_type == 1 { a } else { aaaa } {
            Host::Address if record_type == 1 => {
                packet.answer(a_record(&QUESTION_NAME, 60, [192, 0, 2, 1]))
            }
            Host::Address => packet.answer(record(
                &QUESTION_NAME,
                28,
                60,
                &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            )),
            Host::NoData => packet,
            Host::Rcode(code) => packet.rcode(code),
        };
        vec![packet.reply()]
    })
}

#[test]
fn ip_lookup_joins_a_and_aaaa() {
    let both = host_server(Host::Address, Host::Address);
    assert_eq!(
        resolver_for(&both).lookup_ip("host.example").unwrap(),
        vec![ip(192, 0, 2, 1), IpAddr::V6("2001:db8::1".parse().unwrap())]
    );

    let only_v6 = host_server(Host::NoData, Host::Address);
    assert_eq!(
        resolver_for(&only_v6).lookup_ip("host.example").unwrap(),
        vec![IpAddr::V6("2001:db8::1".parse().unwrap())]
    );

    // One of the two failing does not hide the other.
    let v6_fails = host_server(Host::Address, Host::Rcode(2));
    assert_eq!(
        resolver_for(&v6_fails).lookup_ip("host.example").unwrap(),
        vec![ip(192, 0, 2, 1)]
    );
}

#[test]
fn ip_lookup_without_addresses() {
    let nodata = host_server(Host::NoData, Host::NoData);
    assert!(matches!(
        resolver_for(&nodata).lookup_ip("host.example"),
        Err(Error::NoRecordsFound)
    ));
    let nxdomain = host_server(Host::Rcode(3), Host::Rcode(3));
    assert!(matches!(
        resolver_for(&nxdomain).lookup_ip("host.example"),
        Err(Error::NxDomain)
    ));
    let servfail = host_server(Host::Rcode(2), Host::Rcode(2));
    assert!(matches!(
        resolver_for(&servfail).lookup_ip("host.example"),
        Err(Error::ServFail)
    ));
    // A failure is more important than a clean "not there".
    let mixed = host_server(Host::NoData, Host::Rcode(2));
    assert!(matches!(
        resolver_for(&mixed).lookup_ip("host.example"),
        Err(Error::ServFail)
    ));
}

// ---------------------------------------------------------------------------------------------
// Asking every server

#[test]
fn query_each_keeps_the_answers_apart() {
    let has_it = StandIn::start(|_, query| {
        vec![Packet::response_to(query)
            .authoritative()
            .answer(txt_record(&QUESTION_NAME, 300, "v=DMARC1; p=none"))
            .reply()]
    });
    let not_yet = StandIn::start(|_, query| vec![Packet::response_to(query).rcode(3).reply()]);
    let no_txt = StandIn::start(|_, query| vec![Packet::response_to(query).reply()]);
    let broken = StandIn::start(|_, query| vec![Packet::response_to(query).rcode(2).reply()]);
    let quiet = silent();

    let servers = vec![
        has_it.addr,
        not_yet.addr,
        no_txt.addr,
        broken.addr,
        quiet.addr,
    ];
    let mut config = ResolverConfig::direct(servers.clone());
    config.timeout = Duration::from_millis(300);
    config.attempts = 1;
    let answers = Resolver::new(config).query_each("_dmarc.example.org", RecordType::TXT);

    // The answers come in the order of the servers.
    let order: Vec<SocketAddr> = answers.iter().map(|answer| answer.server).collect();
    assert_eq!(order, servers);

    let found = answers[0].result.as_ref().unwrap();
    assert_eq!(found.txt(), vec!["v=DMARC1; p=none".to_string()]);
    assert!(found.authoritative);
    assert!(matches!(answers[1].result, Err(Error::NxDomain)));
    assert!(matches!(answers[2].result, Err(Error::NoRecordsFound)));
    assert!(matches!(answers[3].result, Err(Error::ServFail)));
    assert!(matches!(answers[4].result, Err(Error::Timeout)));

    // Missing is not failing.
    let missing: Vec<bool> = answers
        .iter()
        .map(|answer| answer.result.as_ref().err().is_some_and(|e| e.is_missing()))
        .collect();
    assert_eq!(missing, vec![false, true, true, false, false]);

    // Direct servers get a query without RD.
    assert!(!has_it.seen()[0].message().header.recursion_desired());
}

#[test]
fn query_each_asks_all_servers_at_the_same_time() {
    let silent_servers = [silent(), silent(), silent(), silent()];
    let mut config = ResolverConfig::direct(silent_servers.iter().map(|s| s.addr).collect());
    config.timeout = Duration::from_millis(400);
    config.attempts = 1;
    let started = Instant::now();
    let answers = Resolver::new(config).query_each("example.org", RecordType::TXT);
    let elapsed = started.elapsed();
    assert_eq!(answers.len(), 4);
    assert!(answers
        .iter()
        .all(|answer| matches!(answer.result, Err(Error::Timeout))));
    // One after the other it would take 1.6 seconds.
    assert!(elapsed < Duration::from_millis(1200), "{:?}", elapsed);
}

#[test]
fn query_each_with_no_servers() {
    assert!(Resolver::direct(Vec::new())
        .query_each("example.org", RecordType::TXT)
        .is_empty());
}

// ---------------------------------------------------------------------------------------------
// The servers of a zone

/// A resolver that knows the zone `example.org`: two name servers, one with an address
fn zone_directory() -> StandIn {
    StandIn::start(|_, query| {
        let (name, record_type) = question(query);
        let packet = Packet::response_to(query);
        let packet = match (name.as_str(), record_type) {
            ("example.org", 2) => packet
                .answer(record(
                    &QUESTION_NAME,
                    2,
                    300,
                    &wire_name("ns1.example.org"),
                ))
                .answer(record(
                    &QUESTION_NAME,
                    2,
                    300,
                    &wire_name("ns2.example.org"),
                )),
            ("ns1.example.org", 1) => packet.answer(a_record(&QUESTION_NAME, 300, [127, 0, 0, 1])),
            ("ns2.example.org", _) => packet.rcode(3),
            ("deep.sub.example.org", _) => packet.rcode(3),
            // An alias: the answer holds the NS records of its target, which are not its own.
            ("alias.example.org", 2) => packet
                .answer(cname_record(&QUESTION_NAME, 60, "example.org"))
                .answer(record(
                    &wire_name("example.org"),
                    2,
                    300,
                    &wire_name("ns9.example.org"),
                )),
            _ => packet,
        };
        vec![packet.reply()]
    })
}

#[test]
fn the_servers_of_a_zone_are_found_by_walking_up() {
    let directory = zone_directory();
    let delegation = resolver_for(&directory)
        .find_delegation("deep.sub.example.org")
        .unwrap();
    assert_eq!(delegation.zone, "example.org");
    assert_eq!(delegation.servers.len(), 2);
    assert_eq!(delegation.servers[0].host, "ns1.example.org");
    assert_eq!(delegation.servers[0].addresses, vec![ip(127, 0, 0, 1)]);
    assert_eq!(delegation.servers[1].host, "ns2.example.org");
    assert!(delegation.servers[1].addresses.is_empty());
    assert_eq!(delegation.addresses(), vec![ip(127, 0, 0, 1)]);

    let asked: Vec<(String, u16)> = directory
        .seen()
        .iter()
        .map(|seen| question(&seen.query))
        .take(3)
        .collect();
    assert_eq!(
        asked,
        vec![
            ("deep.sub.example.org".to_string(), 2),
            ("sub.example.org".to_string(), 2),
            ("example.org".to_string(), 2),
        ]
    );

    // The zone itself needs no walk.
    let delegation = resolver_for(&directory)
        .find_delegation("example.org")
        .unwrap();
    assert_eq!(delegation.zone, "example.org");

    // An alias has no NS records. The NS records of its target are not its own: the zone is the
    // zone of its parent, and the servers are those of the zone.
    let delegation = resolver_for(&directory)
        .find_delegation("alias.example.org")
        .unwrap();
    assert_eq!(delegation.zone, "example.org");
    assert_eq!(delegation.servers[0].host, "ns1.example.org");
}

#[test]
fn the_servers_of_a_zone_are_asked_directly() {
    let directory = zone_directory();
    let zone = StandIn::start(|_, query| {
        vec![Packet::response_to(query)
            .authoritative()
            .answer(txt_record(&QUESTION_NAME, 300, "hello"))
            .reply()]
    });
    let delegation = resolver_for(&directory)
        .find_delegation("sub.example.org")
        .unwrap();
    let resolver = delegation.resolver_on_port(zone.addr.port());
    assert_eq!(resolver.config().servers, vec![zone.addr]);
    assert!(!resolver.config().recursion_desired);
    assert!(!resolver.config().follow_cnames);

    let answers = resolver.query_each("sub.example.org", RecordType::TXT);
    assert_eq!(answers.len(), 1);
    let found = answers[0].result.as_ref().unwrap();
    assert!(found.authoritative);
    assert_eq!(found.txt(), vec!["hello".to_string()]);
    assert!(!zone.seen()[0].message().header.recursion_desired());

    // Port 53 is the port of `Delegation::resolver`.
    assert_eq!(
        delegation.resolver().config().servers,
        vec!["127.0.0.1:53".parse::<SocketAddr>().unwrap()]
    );
}

#[test]
fn a_zone_that_does_not_exist_has_no_servers() {
    let nothing = StandIn::start(|_, query| vec![Packet::response_to(query).rcode(3).reply()]);
    assert!(matches!(
        resolver_for(&nothing).find_delegation("nothing.example"),
        Err(Error::NxDomain)
    ));

    // NS records without an address are not servers to ask.
    let no_address = StandIn::start(|_, query| {
        let (_, record_type) = question(query);
        let packet = Packet::response_to(query);
        let packet = if record_type == 2 {
            packet.answer(record(&QUESTION_NAME, 2, 300, &wire_name("ns.example.org")))
        } else {
            packet.rcode(3)
        };
        vec![packet.reply()]
    });
    assert!(matches!(
        resolver_for(&no_address).find_delegation("example.org"),
        Err(Error::NoServers)
    ));
    assert!(matches!(
        resolver_for(&no_address).authoritative("example.org"),
        Err(Error::NoServers)
    ));
}

// ---------------------------------------------------------------------------------------------
// Hostile servers

/// What a hostile server sends for a query
type Hostile = Box<dyn Fn(&[u8]) -> Vec<Reply> + Send + Sync>;

#[test]
fn a_server_with_a_malicious_answer() {
    let hostile: Vec<Hostile> = vec![
        // The owner name of the answer points at itself.
        Box::new(|query| {
            let packet = Packet::response_to(query);
            let own_offset = 12 + packet.question.len();
            let owner = [0xC0, own_offset as u8];
            vec![packet.answer(a_record(&owner, 60, [1, 2, 3, 4])).reply()]
        }),
        // Counts that cannot fit.
        Box::new(|query| {
            let mut bytes = Packet::response_to(query).bytes();
            bytes[6] = 0xFF;
            bytes[7] = 0xFF;
            vec![Reply::Msg(bytes)]
        }),
        // A header and a question that match, then junk.
        Box::new(|query| {
            let mut bytes = Packet::response_to(query).bytes();
            bytes[7] = 3;
            bytes.extend_from_slice(&[0xFF; 40]);
            vec![Reply::Msg(bytes)]
        }),
        // An answer that is cut in the middle of a record.
        Box::new(|query| {
            let packet =
                Packet::response_to(query).answer(a_record(&QUESTION_NAME, 60, [1, 2, 3, 4]));
            let mut bytes = packet.bytes();
            bytes.truncate(bytes.len() - 3);
            vec![Reply::Msg(bytes)]
        }),
    ];
    for answer in hostile {
        let server = StandIn::start(move |_, query| answer(query));
        let result = resolver_for(&server).lookup("example.com", RecordType::A);
        assert!(
            matches!(result, Err(Error::MalformedPacket)),
            "{:?}",
            result
        );
    }
}

#[test]
fn a_server_that_sends_noise() {
    let server = StandIn::start(|_, query| {
        vec![
            Reply::Raw(query.to_vec()), // our own query, mirrored
            Reply::Raw(vec![0xFF; 12]),
            Reply::Raw(vec![0; 100]),
            Reply::Raw(vec![0xC0; 5000]),
        ]
    });
    let mut config = fast(vec![server.addr]);
    config.timeout = Duration::from_millis(300);
    let result = Resolver::new(config).lookup("example.com", RecordType::A);
    assert!(matches!(result, Err(Error::Timeout)), "{:?}", result);
}

// ---------------------------------------------------------------------------------------------
// The functions of version 0.1, on the same resolver

fn old_config(server: &StandIn) -> Option<DnsConfig> {
    Some(DnsConfig {
        servers: vec![server.addr.to_string()],
        timeout: 2,
    })
}

#[test]
fn legacy_mx_lookup() {
    let server = serve(MX_GMAIL_COM);
    let records = lookup_mx_records_with_config("gmail.com", old_config(&server)).unwrap();
    assert_eq!(records.len(), 5);
    assert_eq!(records[0].priority, 5);
}

#[test]
fn legacy_ip_lookup_follows_the_cname() {
    let server = StandIn::start(|_, query| {
        let (_, record_type) = question(query);
        let bytes = if record_type == 1 {
            with_id(&unhex(A_WWW_GITHUB_COM), id_of(query))
        } else {
            Packet::response_to(query).bytes()
        };
        vec![Reply::Msg(bytes)]
    });
    let ips = lookup_ip_addresses_with_config("www.github.com", old_config(&server)).unwrap();
    assert_eq!(ips, vec![ip(140, 82, 121, 4)]);
}

#[test]
fn legacy_dns_records_are_the_bytes_of_the_answer() {
    let server = serve(MX_GMAIL_COM);
    let bytes = lookup_dns_records("gmail.com", 15, old_config(&server)).unwrap();
    let message = Message::parse(&bytes).unwrap();
    assert_eq!(message.answers.len(), 5);
    // An answer of NXDOMAIN is returned as it is.
    let server = serve(NXDOMAIN_GOOGLE_COM);
    let bytes =
        lookup_dns_records("nonexistent-xyz-98127.google.com", 1, old_config(&server)).unwrap();
    assert_eq!(Message::parse(&bytes).unwrap().header.rcode(), 3);
}

#[test]
fn legacy_mail_server_addresses_skip_servers_that_do_not_exist() {
    let server = StandIn::start(|_, query| {
        let (name, record_type) = question(query);
        let packet = Packet::response_to(query);
        let packet = match (name.as_str(), record_type) {
            ("example.org", 15) => packet
                .answer(record(
                    &QUESTION_NAME,
                    15,
                    60,
                    &[&[0, 10][..], &wire_name("mx1.example.org")].concat(),
                ))
                .answer(record(
                    &QUESTION_NAME,
                    15,
                    60,
                    &[&[0, 20][..], &wire_name("gone.example.org")].concat(),
                ))
                .answer(record(
                    &QUESTION_NAME,
                    15,
                    60,
                    &[&[0, 30][..], &wire_name("mx3.example.org")].concat(),
                )),
            ("mx1.example.org", 1) => packet.answer(a_record(&QUESTION_NAME, 60, [192, 0, 2, 25])),
            ("gone.example.org", _) => packet.rcode(3),
            _ => packet,
        };
        vec![packet.reply()]
    });
    let servers = resolve_mx_server_ips_with_config("example.org", old_config(&server)).unwrap();
    // `gone` does not exist and `mx3` has no address: both are left out.
    assert_eq!(servers.len(), 1);
    assert_eq!(servers[0].server, "mx1.example.org");
    assert_eq!(servers[0].ip_addresses, vec![ip(192, 0, 2, 25)]);
}

#[test]
fn legacy_errors() {
    let nxdomain = StandIn::start(|_, query| vec![Packet::response_to(query).rcode(3).reply()]);
    assert!(matches!(
        lookup_ip_addresses_with_config("nothing.example", old_config(&nxdomain)),
        Err(Error::NxDomain)
    ));
    assert!(matches!(
        lookup_mx_records_with_config("nothing.example", old_config(&nxdomain)),
        Err(Error::NxDomain)
    ));
    let nodata = StandIn::start(|_, query| vec![Packet::response_to(query).reply()]);
    assert!(matches!(
        lookup_mx_records_with_config("example.org", old_config(&nodata)),
        Err(Error::NoRecordsFound)
    ));
    assert!(matches!(
        lookup_ip_addresses_with_config("example.org", old_config(&nodata)),
        Err(Error::NoRecordsFound)
    ));
}
