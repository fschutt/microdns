//! The error type of the crate.

use std::error;
use std::fmt;
use std::io;

/// Error type for DNS operations
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// An IO error occurred
    Io(io::Error),
    /// DNS query timed out
    Timeout,
    /// DNS server returned an error code (not NXDOMAIN and not SERVFAIL, those have their own variants)
    ServerError(u16),
    /// The name exists, but it holds no record of the requested type (NODATA)
    NoRecordsFound,
    /// Malformed DNS packet
    MalformedPacket,
    /// The name does not exist (NXDOMAIN, response code 3)
    NxDomain,
    /// The server failed to answer (SERVFAIL, response code 2)
    ServFail,
    /// The name cannot be written as a DNS name: an empty label, a label over 63 bytes, a name
    /// over 255 bytes or a bad escape
    InvalidName,
    /// The answer did not fit into one UDP packet and the TCP fallback is off
    Truncated,
    /// A CNAME chain leads back to a name that it has already visited
    CnameLoop,
    /// A CNAME chain is longer than `max_cname_hops`
    CnameChainTooLong,
    /// There is no server to ask: the list is empty, or a zone has no name server address
    NoServers,
    /// A response over TCP does not belong to its query (id, name or type differ)
    Mismatch,
}

impl Error {
    /// True when the answer is a clean "not there": the name does not exist (NXDOMAIN) or it has
    /// no record of that type (NODATA). Every other error says that the question was not answered.
    pub fn is_missing(&self) -> bool {
        matches!(self, Error::NxDomain | Error::NoRecordsFound)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "IO error: {}", err),
            Error::Timeout => write!(f, "DNS query timed out"),
            Error::ServerError(code) => write!(f, "DNS server returned error code: {}", code),
            Error::NoRecordsFound => write!(f, "No DNS records found"),
            Error::MalformedPacket => write!(f, "Malformed DNS packet"),
            Error::NxDomain => write!(f, "The name does not exist (NXDOMAIN)"),
            Error::ServFail => write!(f, "The DNS server failed (SERVFAIL)"),
            Error::InvalidName => write!(f, "Invalid DNS name"),
            Error::Truncated => write!(f, "The DNS answer was truncated"),
            Error::CnameLoop => write!(f, "CNAME chain loops"),
            Error::CnameChainTooLong => write!(f, "CNAME chain is too long"),
            Error::NoServers => write!(f, "No DNS server to ask"),
            Error::Mismatch => write!(f, "The DNS response does not match the query"),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    /// Maps a timeout of the operating system to [`Error::Timeout`]. Every other IO error becomes
    /// [`Error::Io`].
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Error::Timeout,
            _ => Error::Io(err),
        }
    }
}
