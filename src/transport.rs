//! One query over UDP or TCP to one server.

use crate::error::Error;
use crate::message::DnsHeader;
use crate::name::{names_equal, read_name};
use crate::record::DNS_CLASS_IN;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// What a response has to repeat from its query. A packet that differs is not an answer to the
/// query: it is a late answer to an older query, noise, or an attack.
pub(crate) struct Expected {
    /// The transaction id of the query
    pub id: u16,
    /// The name of the question in the form that `read_name` gives
    pub name: String,
    /// The type of the question
    pub record_type: u16,
}

impl Expected {
    /// True when the packet is a response with the id and the question of the query
    pub(crate) fn matches(&self, packet: &[u8]) -> bool {
        let Ok(header) = DnsHeader::parse(packet) else {
            return false;
        };
        if header.id != self.id || !header.is_response() || header.opcode() != 0 {
            return false;
        }
        match header.questions {
            // A server that does not understand the query (FORMERR, NOTIMP) may leave the
            // question out.
            0 => matches!(header.rcode(), 1 | 4),
            1 => {
                let Ok((name, after)) = read_name(packet, 12) else {
                    return false;
                };
                let Some(fixed) = packet.get(after..after + 4) else {
                    return false;
                };
                names_equal(&name, &self.name)
                    && u16::from_be_bytes([fixed[0], fixed[1]]) == self.record_type
                    && u16::from_be_bytes([fixed[2], fixed[3]]) == DNS_CLASS_IN
            }
            _ => false,
        }
    }
}

/// The time that is left, or a timeout
fn remaining(deadline: Instant) -> Result<Duration, Error> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(Error::Timeout)
    } else {
        Ok(left)
    }
}

/// Sends the query over UDP and waits for the answer that belongs to it
///
/// Every query uses a new socket. The operating system gives it a new local port, and the
/// operating systems that we know choose that port at random. The socket is connected to the
/// server, so the system drops packets from other addresses. A packet from the server that does
/// not belong to the query is ignored until the time is up.
pub(crate) fn udp_exchange(
    server: SocketAddr,
    wire: &[u8],
    expected: &Expected,
    timeout: Duration,
) -> Result<Vec<u8>, Error> {
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(local)?;
    socket.connect(server)?;
    let deadline = Instant::now() + timeout;
    socket.send(wire)?;

    // The largest UDP packet, so that an answer is never cut by our buffer.
    let mut buffer = vec![0u8; 65535];
    loop {
        socket.set_read_timeout(Some(remaining(deadline)?))?;
        match socket.recv(&mut buffer) {
            Ok(len) => {
                if expected.matches(&buffer[..len]) {
                    buffer.truncate(len);
                    return Ok(buffer);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
}

/// Sends the query over TCP with the 2-byte length in front (RFC 1035, 4.2.2) and reads the
/// answer
///
/// The time is for the whole exchange: connecting, writing and reading.
pub(crate) fn tcp_exchange(
    server: SocketAddr,
    wire: &[u8],
    expected: &Expected,
    timeout: Duration,
) -> Result<Vec<u8>, Error> {
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&server, timeout)?;
    // The stream is for one query and does not need to wait for more data.
    let _ = stream.set_nodelay(true);

    let length = u16::try_from(wire.len()).map_err(|_| Error::InvalidName)?;
    let mut framed = Vec::with_capacity(wire.len() + 2);
    framed.extend_from_slice(&length.to_be_bytes());
    framed.extend_from_slice(wire);
    stream.set_write_timeout(Some(remaining(deadline)?))?;
    stream.write_all(&framed)?;

    let mut prefix = [0u8; 2];
    read_full(&mut stream, &mut prefix, deadline)?;
    let length = usize::from(u16::from_be_bytes(prefix));
    if length < 12 {
        return Err(Error::MalformedPacket);
    }
    let mut response = vec![0u8; length];
    read_full(&mut stream, &mut response, deadline)?;

    if !expected.matches(&response) {
        return Err(Error::Mismatch);
    }
    Ok(response)
}

/// Reads until the buffer is full or the time is up
fn read_full(stream: &mut TcpStream, buffer: &mut [u8], deadline: Instant) -> Result<(), Error> {
    let mut filled = 0;
    while filled < buffer.len() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => return Err(Error::Io(io::Error::from(io::ErrorKind::UnexpectedEof))),
            Ok(count) => filled += count,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}
