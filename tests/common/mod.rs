//! Helpers for the tests: hex packets, a packet builder and a stand-in DNS server on the
//! loopback interface. No test that uses them talks to the network.

#![allow(dead_code)]

pub mod fixtures;

use microdns::Message;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// The bytes of a hex string
pub fn unhex(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex
        .chars()
        .map(|c| c.to_digit(16).expect("a hex digit") as u8)
        .collect();
    let mut bytes = Vec::with_capacity(digits.len() / 2);
    let mut rest = digits.iter();
    while let (Some(high), Some(low)) = (rest.next(), rest.next()) {
        bytes.push((high << 4) | low);
    }
    assert_eq!(bytes.len() * 2, digits.len(), "odd number of hex digits");
    bytes
}

/// The packet with another transaction id
pub fn with_id(packet: &[u8], id: u16) -> Vec<u8> {
    let mut packet = packet.to_vec();
    packet[0..2].copy_from_slice(&id.to_be_bytes());
    packet
}

/// The transaction id of a packet
pub fn id_of(packet: &[u8]) -> u16 {
    u16::from_be_bytes([packet[0], packet[1]])
}

/// A name in wire format, without compression
pub fn wire_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// The pointer to the name of the question, which starts at byte 12
pub const QUESTION_NAME: [u8; 2] = [0xC0, 0x0C];

/// One resource record: the owner name as bytes, then type, class IN, TTL and data
pub fn record(owner: &[u8], record_type: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut out = owner.to_vec();
    out.extend_from_slice(&record_type.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// An A record
pub fn a_record(owner: &[u8], ttl: u32, octets: [u8; 4]) -> Vec<u8> {
    record(owner, 1, ttl, &octets)
}

/// A CNAME record with the target written out
pub fn cname_record(owner: &[u8], ttl: u32, target: &str) -> Vec<u8> {
    record(owner, 5, ttl, &wire_name(target))
}

/// An SRV record with the target written out
pub fn srv_record(
    owner: &[u8],
    ttl: u32,
    (priority, weight, port): (u16, u16, u16),
    target: &str,
) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&priority.to_be_bytes());
    data.extend_from_slice(&weight.to_be_bytes());
    data.extend_from_slice(&port.to_be_bytes());
    data.extend_from_slice(&wire_name(target));
    record(owner, 33, ttl, &data)
}

/// A TXT record with one character-string
pub fn txt_record(owner: &[u8], ttl: u32, text: &str) -> Vec<u8> {
    let mut data = vec![text.len() as u8];
    data.extend_from_slice(text.as_bytes());
    record(owner, 16, ttl, &data)
}

/// A message that is built from parts
#[derive(Clone)]
pub struct Packet {
    pub id: u16,
    pub flags: u16,
    pub question: Vec<u8>,
    pub question_count: u16,
    pub answers: Vec<Vec<u8>>,
    pub authorities: Vec<Vec<u8>>,
    pub additionals: Vec<Vec<u8>>,
}

impl Packet {
    /// A response with the id and the question of the query, the QR, RD and RA flags set
    pub fn response_to(query: &[u8]) -> Packet {
        let parsed = Message::parse(query).expect("the stand-in server got a bad query");
        let question = parsed.questions.first().expect("a question");
        let mut bytes = wire_name(&question.name);
        bytes.extend_from_slice(&question.record_type.to_be_bytes());
        bytes.extend_from_slice(&question.class.to_be_bytes());
        Packet {
            id: parsed.header.id,
            flags: 0x8180,
            question: bytes,
            question_count: 1,
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
        }
    }

    pub fn rcode(mut self, rcode: u16) -> Packet {
        self.flags = (self.flags & !0x000F) | rcode;
        self
    }

    pub fn truncated(mut self) -> Packet {
        self.flags |= 0x0200;
        self
    }

    pub fn authoritative(mut self) -> Packet {
        self.flags |= 0x0400;
        self
    }

    pub fn id(mut self, id: u16) -> Packet {
        self.id = id;
        self
    }

    pub fn answer(mut self, record: Vec<u8>) -> Packet {
        self.answers.push(record);
        self
    }

    pub fn authority(mut self, record: Vec<u8>) -> Packet {
        self.authorities.push(record);
        self
    }

    pub fn additional(mut self, record: Vec<u8>) -> Packet {
        self.additionals.push(record);
        self
    }

    /// The bytes of the packet
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.question_count.to_be_bytes());
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.authorities.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.additionals.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.question);
        for record in self
            .answers
            .iter()
            .chain(&self.authorities)
            .chain(&self.additionals)
        {
            out.extend_from_slice(record);
        }
        out
    }

    /// The packet as a reply of the stand-in server
    pub fn reply(&self) -> Reply {
        Reply::Msg(self.bytes())
    }
}

/// What the stand-in server sends
pub enum Reply {
    /// A DNS message. Over TCP it gets the 2-byte length in front.
    Msg(Vec<u8>),
    /// Bytes that are sent as they are, also over TCP
    Raw(Vec<u8>),
}

/// The transport of a query that the stand-in server received
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

/// A query that the stand-in server has received
#[derive(Debug, Clone)]
pub struct Seen {
    pub proto: Proto,
    pub from: SocketAddr,
    pub query: Vec<u8>,
}

impl Seen {
    pub fn message(&self) -> Message {
        Message::parse(&self.query).expect("the query parses")
    }
}

type Handler = dyn Fn(Proto, &[u8]) -> Vec<Reply> + Send + Sync + 'static;

/// A DNS server on 127.0.0.1 that listens on UDP and TCP at the same port. The handler gets
/// every query and says what to send back: nothing, one message, or several.
pub struct StandIn {
    pub addr: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl StandIn {
    pub fn start<F>(handler: F) -> StandIn
    where
        F: Fn(Proto, &[u8]) -> Vec<Reply> + Send + Sync + 'static,
    {
        let handler: Arc<Handler> = Arc::new(handler);
        let (listener, socket) = bind_pair();
        let addr = socket.local_addr().expect("local address");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));

        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("read timeout");
        listener.set_nonblocking(true).expect("non-blocking");

        let udp_thread = {
            let (handler, seen, stop) = (handler.clone(), seen.clone(), stop.clone());
            thread::spawn(move || {
                let mut buffer = vec![0u8; 65535];
                while !stop.load(Ordering::Relaxed) {
                    let Ok((len, from)) = socket.recv_from(&mut buffer) else {
                        continue;
                    };
                    let query = buffer[..len].to_vec();
                    seen.lock().unwrap().push(Seen {
                        proto: Proto::Udp,
                        from,
                        query: query.clone(),
                    });
                    for reply in handler(Proto::Udp, &query) {
                        let (Reply::Msg(bytes) | Reply::Raw(bytes)) = reply;
                        let _ = socket.send_to(&bytes, from);
                    }
                }
            })
        };

        let tcp_thread = {
            let (handler, seen, stop) = (handler.clone(), seen.clone(), stop.clone());
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, from)) => {
                            let (handler, seen) = (handler.clone(), seen.clone());
                            thread::spawn(move || serve_tcp(stream, from, handler, seen));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
        };

        StandIn {
            addr,
            seen,
            stop,
            threads: vec![udp_thread, tcp_thread],
        }
    }

    /// Every query that arrived, in the order of arrival
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// The queries that arrived over one transport
    pub fn seen_over(&self, proto: Proto) -> Vec<Seen> {
        self.seen()
            .into_iter()
            .filter(|seen| seen.proto == proto)
            .collect()
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
    }
}

/// A TCP listener and a UDP socket on the same free port
fn bind_pair() -> (TcpListener, UdpSocket) {
    for _ in 0..100 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind TCP");
        let port = listener.local_addr().expect("local address").port();
        if let Ok(socket) = UdpSocket::bind(("127.0.0.1", port)) {
            return (listener, socket);
        }
    }
    panic!("no port is free for both UDP and TCP");
}

fn serve_tcp(
    mut stream: TcpStream,
    from: SocketAddr,
    handler: Arc<Handler>,
    seen: Arc<Mutex<Vec<Seen>>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut prefix = [0u8; 2];
    if stream.read_exact(&mut prefix).is_err() {
        return;
    }
    let mut query = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    if stream.read_exact(&mut query).is_err() {
        return;
    }
    seen.lock().unwrap().push(Seen {
        proto: Proto::Tcp,
        from,
        query: query.clone(),
    });
    for reply in handler(Proto::Tcp, &query) {
        let bytes = match reply {
            Reply::Msg(bytes) => {
                let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&bytes);
                framed
            }
            Reply::Raw(bytes) => bytes,
        };
        if stream.write_all(&bytes).is_err() {
            return;
        }
    }
}
