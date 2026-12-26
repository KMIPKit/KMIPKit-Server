//! One request to the ESKM and its answer: HTTP/1.1 over TLS, with a
//! connection for each. Decision 0061 has why it is written here.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use kmipkit_plugin::{BackendError, ErrorKind};
use openssl::ssl::{HandshakeError, SslConnector, SslMethod, SslStream, SslVersion};
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::{X509, X509VerifyResult};
use zeroize::Zeroizing;

use crate::settings::{Settings, wrong};

/// The largest answer that is read, its head included. The largest this
/// plugin asks for is 4096 random bytes in base64.
const MOST_ANSWER: usize = 64 * 1024;

/// Where the ESKM is, and who the plugin is for it.
pub(crate) struct Eskm {
    host: String,
    port: u16,
    server_name: String,
    connector: SslConnector,
    /// The value of the header, with the password in it.
    authorization: Zeroizing<String>,
}

/// What the ESKM answered. It may have a key, so it is erased.
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

/// Why there is no answer. None of its texts has anything of the request or
/// of the answer.
#[derive(Debug)]
pub(crate) enum Failed {
    /// Nothing was sent: there was no connection.
    NoConnection(String),
    /// Nothing was sent: the certificate is not one to trust, or the two do
    /// not agree on TLS.
    NoTrust(String),
    /// The request, or part of it, was sent and no answer came.
    Lost(String),
    /// An answer came, and it is not one of HTTP, or is too large.
    Unreadable(&'static str),
}

impl Failed {
    /// What it means for a call that asks for a change, or for one that does
    /// not.
    pub(crate) fn means(self, changes: bool) -> BackendError {
        let (kind, why) = match self {
            Failed::NoConnection(why) | Failed::NoTrust(why) => (ErrorKind::Unavailable, why),
            Failed::Lost(why) if changes => (ErrorKind::OutcomeUnknown, why),
            Failed::Lost(why) => (ErrorKind::Unavailable, why),
            Failed::Unreadable(why) if changes => (ErrorKind::OutcomeUnknown, why.to_owned()),
            Failed::Unreadable(why) => (ErrorKind::Internal, why.to_owned()),
        };
        BackendError::new(kind, format!("the ESKM: {why}"))
    }
}

/// A socket none of whose waits goes beyond the deadline.
#[derive(Debug)]
struct Socket {
    tcp: TcpStream,
    deadline: Instant,
}

fn left(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    match left.is_zero() {
        true => Err(io::ErrorKind::TimedOut.into()),
        false => Ok(left),
    }
}

/// The system says that a time limit passed as if the socket did not block,
/// and OpenSSL would take it for that.
fn late(error: io::Error) -> io::Error {
    match error.kind() {
        io::ErrorKind::WouldBlock => io::ErrorKind::TimedOut.into(),
        _ => error,
    }
}

impl Read for Socket {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.tcp.set_read_timeout(Some(left(self.deadline)?))?;
        self.tcp.read(buffer).map_err(late)
    }
}

impl Write for Socket {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.tcp.set_write_timeout(Some(left(self.deadline)?))?;
        self.tcp.write(bytes).map_err(late)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Eskm {
    pub(crate) fn new(settings: &Settings) -> Result<Eskm, BackendError> {
        let ca = |why: String| wrong(format!("\"server_ca_file\": {why}"));
        let pem = std::fs::read(&settings.server_ca_file).map_err(|error| ca(error.to_string()))?;
        let authorities = X509::stack_from_pem(&pem).unwrap_or_default();
        if authorities.is_empty() {
            return Err(ca("it has no certificate in PEM".to_owned()));
        }
        let connector = || {
            // It verifies the certificate and its name. It would trust the
            // authorities of the system too: only those of the settings are.
            let mut store = X509StoreBuilder::new()?;
            authorities
                .into_iter()
                .try_for_each(|authority| store.add_cert(authority))?;
            let mut connector = SslConnector::builder(SslMethod::tls_client())?;
            connector.set_cert_store(store.build());
            connector.set_min_proto_version(Some(SslVersion::TLS1_2))?;
            Ok(connector.build())
        };
        let connector =
            connector().map_err(|error: openssl::error::ErrorStack| ca(error.to_string()))?;
        let password = settings.password()?;
        let both = Zeroizing::new([settings.user.as_bytes(), b":", password.as_bytes()].concat());
        Ok(Eskm {
            host: settings.host.clone(),
            port: settings.port,
            server_name: settings.server_name.clone(),
            connector,
            authorization: Zeroizing::new(openssl::base64::encode_block(&both)),
        })
    }

    /// shortcut: the name of the host is looked up with the time limits of
    /// the system and not with the deadline, write the address if the
    /// resolver is not to be trusted.
    fn connect(&self, deadline: Instant) -> Result<SslStream<Socket>, Failed> {
        let no = |error: io::Error| Failed::NoConnection(error.to_string());
        let mut tcp = Err(io::ErrorKind::NotFound.into());
        for address in (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(no)?
        {
            tcp = left(deadline).and_then(|left| TcpStream::connect_timeout(&address, left));
            if tcp.is_ok() {
                break;
            }
        }
        let tcp = tcp.map_err(no)?;
        let connected = self
            .connector
            .connect(&self.server_name, Socket { tcp, deadline });
        connected.map_err(|failed| {
            let HandshakeError::Failure(half) = failed else {
                return Failed::NoConnection(format!("the TLS handshake: {failed}"));
            };
            let verified = half.ssl().verify_result();
            if verified != X509VerifyResult::OK {
                return Failed::NoTrust(format!("its certificate: {}", verified.error_string()));
            }
            let why = format!("the TLS handshake: {}", half.error());
            // OpenSSL says that the other side went away as an error of TLS.
            let is_of_tls = half.error().ssl_error().is_some() && !why.contains("unexpected eof");
            match is_of_tls {
                true => Failed::NoTrust(why),
                false => Failed::NoConnection(why),
            }
        })
    }

    /// Sends a request, once, and reads its answer by the deadline.
    pub(crate) fn exchange(
        &self,
        deadline: Instant,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Answer, Failed> {
        let mut stream = self.connect(deadline)?;
        // Whole from the start, as the answer: a buffer that grows leaves
        // copies behind.
        let size = 512 + self.host.len() + path.len() + self.authorization.len() + body.len();
        let mut request = Zeroizing::new(Vec::with_capacity(size));
        // An IPv6 address goes in brackets (RFC 3986, section 3.2.2).
        let (open, close) = match self.host.contains(':') {
            true => ("[", "]"),
            false => ("", ""),
        };
        let written = write!(
            &mut *request,
            "{method} {path} HTTP/1.1\r\nHost: {open}{}{close}:{}\r\nAuthorization: Basic {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.host,
            self.port,
            *self.authorization,
            body.len()
        );
        written.map_err(|_| Failed::NoConnection("no memory".to_owned()))?;
        request.extend_from_slice(body);
        let lost = |error: io::Error| Failed::Lost(error.to_string());
        stream.write_all(&request).map_err(lost)?;

        let mut read = Zeroizing::new(vec![0; MOST_ANSWER]);
        let mut filled = 0;
        while filled < read.len() {
            let more = stream.read(&mut read[filled..]).map_err(lost)?;
            filled += more;
            let ended = more == 0;
            if let Some(answer) = parse(&read[..filled], ended).map_err(Failed::Unreadable)? {
                let _ = stream.shutdown();
                return Ok(answer);
            }
            if ended {
                return Err(Failed::Lost("it closed the connection".to_owned()));
            }
        }
        Err(Failed::Unreadable("an answer that is too large"))
    }
}

fn find(bytes: &[u8], what: &[u8]) -> Option<usize> {
    bytes.windows(what.len()).position(|part| part == what)
}

/// Reads an answer (RFC 9112) from all that has come. `None`: there is more
/// to come. `ended`: there is not, because the connection was closed.
fn parse(mut bytes: &[u8], ended: bool) -> Result<Option<Answer>, &'static str> {
    const NOT_HTTP: &str = "an answer that is not HTTP";
    loop {
        let Some(end) = find(bytes, b"\r\n\r\n") else {
            return Ok(None);
        };
        let head = std::str::from_utf8(&bytes[..end]).map_err(|_| NOT_HTTP)?;
        bytes = &bytes[end + 4..];
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.strip_prefix("HTTP/1."))
            .and_then(|line| line.get(2..5))
            .and_then(|status| status.parse().ok())
            .filter(|status| (100..600).contains(status))
            .ok_or(NOT_HTTP)?;
        // One that comes before the answer (RFC 9110, section 15.2).
        if status < 200 {
            continue;
        }
        let (mut length, mut chunked) = (None, false);
        for line in lines {
            let (name, value) = line.split_once(':').ok_or(NOT_HTTP)?;
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                let said: usize = value.parse().map_err(|_| NOT_HTTP)?;
                if length.is_some_and(|length| length != said) {
                    return Err(NOT_HTTP);
                }
                length = Some(said);
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                if !value.eq_ignore_ascii_case("chunked") {
                    return Err("an answer in an encoding that was not asked for");
                }
                chunked = true;
            }
        }
        let body = match length {
            _ if chunked => chunks(bytes)?,
            Some(length) => bytes.get(..length).map(|body| body.to_vec().into()),
            None => ended.then(|| bytes.to_vec().into()),
        };
        return Ok(body.map(|body| Answer { status, body }));
    }
}

/// A body in chunks (RFC 9112, section 7.1), if all of it has come.
fn chunks(mut bytes: &[u8]) -> Result<Option<Zeroizing<Vec<u8>>>, &'static str> {
    const BROKEN: &str = "an answer whose chunks are broken";
    let mut body = Zeroizing::new(Vec::with_capacity(bytes.len()));
    loop {
        let Some(end) = find(bytes, b"\r\n") else {
            return Ok(None);
        };
        let size = std::str::from_utf8(&bytes[..end]).map_err(|_| BROKEN)?;
        let size = size.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size, 16).map_err(|_| BROKEN)?;
        if size == 0 {
            // From the end of the line of the last chunk: the headers that
            // may follow it, and an empty line.
            return Ok(find(&bytes[end..], b"\r\n\r\n").map(|_| body));
        }
        if size > MOST_ANSWER {
            return Err("an answer that is too large");
        }
        bytes = &bytes[end + 2..];
        if bytes.len() < size + 2 {
            return Ok(None);
        }
        if &bytes[size..size + 2] != b"\r\n" {
            return Err(BROKEN);
        }
        body.extend_from_slice(&bytes[..size]);
        bytes = &bytes[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer in a text, which must be read only when all of it is there
    /// and never make a panic on the way.
    fn whole(text: &str) -> (u16, String) {
        for end in 0..text.len() {
            let half = parse(&text.as_bytes()[..end], false);
            assert!(matches!(half, Ok(None)), "read at {end}: {text:?}");
        }
        let answer = parse(text.as_bytes(), false).unwrap().unwrap();
        (
            answer.status,
            String::from_utf8(answer.body.to_vec()).unwrap(),
        )
    }

    #[test]
    fn an_answer_is_read_when_it_is_whole() {
        let one = "HTTP/1.1 200 OK\r\ncontent-LENGTH:  2 \r\n\r\n{}";
        assert_eq!(whole(one), (200, "{}".to_owned()));
        let before = format!("HTTP/1.1 100 Continue\r\n\r\n{one}");
        assert_eq!(whole(&before), (200, "{}".to_owned()));
        let empty = "HTTP/1.1 412\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(whole(empty), (412, String::new()));
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                       3\r\nabc\r\nA;x=y\r\n0123456789\r\n0\r\nTrailer: x\r\n\r\n";
        assert_eq!(whole(chunked), (200, "abc0123456789".to_owned()));
        let plain = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n\r\n";
        assert_eq!(whole(plain), (200, "a".to_owned()));

        // One with no length ends with the connection.
        let open = b"HTTP/1.0 500 x\r\nA: b\r\n\r\nall of it";
        assert!(parse(open, false).unwrap().is_none());
        let answer = parse(open, true).unwrap().unwrap();
        assert_eq!((answer.status, &answer.body[..]), (500, &b"all of it"[..]));
    }

    #[test]
    fn what_is_not_an_answer_is_refused() {
        for text in [
            "SSH-2.0-x\r\n\r\n",
            "HTTP/1.1 99 x\r\n\r\n",
            "HTTP/1.1 2\u{e9}0 x\r\n\r\n",
            "HTTP/1.1 200 OK\r\nno colon\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nabc\r\n",
        ] {
            assert!(parse(text.as_bytes(), true).is_err(), "{text:?}");
        }
    }
}
