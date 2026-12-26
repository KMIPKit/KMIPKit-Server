//! The door of the server: the listener, the connections and their limits.
//!
//! Everything a stranger can send arrives here first. A connection is a
//! thread, and there is a limit to how many there are
//! (`docs/decisions/0003-a-synchronous-core-one-thread-per-connection.md`).
//! TLS, and reading a message off a connection, are the listener's of
//! `kmipkit`; what a message is answered is in [`request`], and who sent
//! it, in [`clients`]. `docs/configuration.md` has the settings.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kmipkit::Secret;
use kmipkit::transport::listener::{Incoming, Listener, ListenerConfig, is_accept_timeout};
use kmipkit::transport::{Error as Transport, Responder as _};
use openssl::pkey::PKey;
use openssl::x509::X509;

#[cfg(feature = "lab")]
pub mod certificates;
pub mod clients;
pub mod request;
#[cfg(feature = "testing")]
pub mod testing;

pub use clients::{Clients, Enrolment, Permissions, WrittenPermissions, seen};
pub use kmipkit::s2c::Refusal;
pub use request::{Call, NoOperations, OPERATIONS, Operations, Step};

/// Where the server listens, and as whom.
#[derive(Debug, Clone)]
pub struct Settings {
    /// The address and port, such as `0.0.0.0:5696`.
    pub address: String,
    /// The certificate of the server, in a PEM file, followed by its chain.
    pub certificate_file: PathBuf,
    /// Its private key, in a PEM file.
    pub key_file: PathBuf,
    /// The authorities that may have signed the certificate of a client,
    /// in a PEM file. A client without one of theirs ends at the handshake.
    pub client_ca_file: PathBuf,
    /// How much of everything a client may take.
    pub limits: Limits,
}

impl Settings {
    /// Whether the door could open with these files and this address,
    /// without opening it. The error starts with the setting that is wrong,
    /// and quotes nothing of a file.
    pub fn check(&self) -> Result<(), String> {
        if let Err(error) = self.address.to_socket_addrs() {
            return Err(format!("address: {error}"));
        }
        let read = |setting: &str, file: &PathBuf| {
            std::fs::read(file).map_err(|error| format!("{setting}: {error}"))
        };
        let certificates = |setting: &str, file: &PathBuf| {
            X509::stack_from_pem(&read(setting, file)?)
                .ok()
                .filter(|certificates| !certificates.is_empty())
                .ok_or_else(|| format!("{setting}: it cannot be read as PEM certificates"))
        };
        certificates("client_ca_file", &self.client_ca_file)?;
        let chain = certificates("certificate_file", &self.certificate_file)?;
        let key = Secret::new(read("key_file", &self.key_file)?);
        // With no password: OpenSSL would ask for one at the terminal.
        let key = PKey::private_key_from_pem_callback(&key, |_| Ok(0))
            .map_err(|_| "key_file: it cannot be read as a private key in PEM with no password")?;
        match chain[0].public_key() {
            Ok(public) if public.public_eq(&key) => Ok(()),
            _ => Err("key_file: it is not the key of certificate_file".to_owned()),
        }
    }
}

/// The limits of the door. Each is a setting, with a default.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Connections at once, the ones still in their handshake too. 256.
    /// Half of them at most are handshakes of one machine.
    pub max_connections: usize,
    /// Connections at once of one client. 16.
    pub max_connections_per_client: usize,
    /// The largest request, in bytes. 1 MiB.
    pub max_request_bytes: usize,
    /// The most items in one request. 64.
    pub max_batch_items: usize,
    /// The largest response, in bytes, for a client that asks for no less.
    /// 16 MiB. What does not fit is answered *Response Too Large*.
    pub max_response_bytes: usize,
    /// The deepest nesting of structures in a request. 32.
    pub max_depth: usize,
    /// How long the whole TLS handshake may take. 10 seconds.
    pub handshake_timeout: Duration,
    /// How long a connection may say nothing: between two requests, and
    /// between two parts of one. 60 seconds.
    pub idle_timeout: Duration,
    /// How long the requests being answered have to end when the server
    /// is told to stop. 10 seconds.
    pub shutdown_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            max_connections: 256,
            max_connections_per_client: 16,
            max_request_bytes: 1024 * 1024,
            max_batch_items: 64,
            max_response_bytes: 16 * 1024 * 1024,
            max_depth: 32,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            shutdown_timeout: Duration::from_secs(10),
        }
    }
}

/// The door, listening.
pub struct Door {
    listener: Listener,
    shared: Arc<Shared>,
}

/// What every connection has of the door.
struct Shared {
    limits: Limits,
    clients: Clients,
    responder: request::Responder,
    /// Connections open, the ones still in their handshake too.
    connections: AtomicUsize,
    /// Connections open of each client.
    of_client: Mutex<HashMap<String, usize>>,
    /// Connections of each [`machine`] that are still in their handshake.
    handshakes: Mutex<HashMap<IpAddr, usize>>,
    /// Requests being answered.
    answering: AtomicUsize,
    /// Set when the server stops: no request is answered from then on.
    stopping: AtomicBool,
}

impl Door {
    /// Starts listening. `operations` performs what the door does not:
    /// the [core](crate::core::Core), or [`NoOperations`] in a test.
    pub fn open(
        settings: &Settings,
        clients: Clients,
        permissions: Box<dyn Permissions>,
        operations: Box<dyn Operations>,
    ) -> Result<Door, String> {
        let limits = settings.limits.clone();
        let mut sizes = kmipkit::ttlv::Limits::default();
        sizes.max_message_size = limits.max_request_bytes;
        sizes.max_depth = limits.max_depth;
        // TLS 1.2 or later with the cipher suites `kmipkit` chooses: the
        // listener of `kmipkit` 1.1.0 has no setting for them. From 1.2.0
        // it has, and they are set here, from `Settings`.
        let config = ListenerConfig::new()
            .identity_files(&settings.certificate_file, &settings.key_file)
            .ca_file(&settings.client_ca_file)
            .limits(sizes)
            .handshake_timeout(Some(limits.handshake_timeout))
            .timeout(Some(limits.idle_timeout))
            // How often `run` looks at whether to stop.
            .accept_timeout(Some(Duration::from_millis(50)));
        let listener = Listener::bind(&settings.address, &config)
            .map_err(|error| format!("cannot listen on {}: {error}", settings.address))?;
        let mut run = [0; 8];
        openssl::rand::rand_bytes(&mut run).map_err(|error| error.to_string())?;
        let responder = request::Responder {
            limits: sizes,
            max_batch_items: limits.max_batch_items,
            max_response_bytes: limits.max_response_bytes,
            permissions,
            operations,
            run: u64::from_be_bytes(run),
            answered: AtomicU64::new(1),
        };
        let shared = Shared {
            limits,
            clients,
            responder,
            connections: AtomicUsize::new(0),
            of_client: Mutex::default(),
            handshakes: Mutex::default(),
            answering: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
        };
        Ok(Door {
            listener,
            shared: Arc::new(shared),
        })
    }

    /// The address the door listens on: the port, when the settings said 0.
    pub fn address(&self) -> Result<std::net::SocketAddr, String> {
        self.listener.local_addr().map_err(|e| e.to_string())
    }

    /// How many connections are open now.
    pub fn connections(&self) -> usize {
        self.shared.connections.load(Ordering::SeqCst)
    }

    /// Serves clients until `stop` is set. Then it accepts no connection
    /// and answers no new request, waits for the requests being answered,
    /// for [`Limits::shutdown_timeout`] at most, and returns: the program
    /// ends, and the connections with it.
    pub fn run(&self, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            match self.listener.incoming() {
                Ok(incoming) => self.admit(incoming),
                Err(error) if is_accept_timeout(&error) => {}
                Err(error) => {
                    // Out of file descriptors, for one: wait for some.
                    log::warn!("a connection could not be accepted: {error}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
        self.listener.close();
        self.shared.stopping.store(true, Ordering::SeqCst);
        let until = Instant::now() + self.shared.limits.shutdown_timeout;
        while self.shared.answering.load(Ordering::SeqCst) > 0 && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        let left = self.shared.answering.load(Ordering::SeqCst);
        if left > 0 {
            log::warn!("stopping with {left} requests not answered in time");
        }
    }

    /// Gives a connection its thread, if there is room for one more.
    fn admit(&self, incoming: Incoming) {
        let most = self.shared.limits.max_connections;
        let mut place = Place {
            shared: Arc::clone(&self.shared),
            client: None,
            handshake: None,
        };
        // Counted before it is compared: two cannot take the last place.
        if self.shared.connections.fetch_add(1, Ordering::SeqCst) >= most {
            log::warn!("{most} connections are open: one more was closed");
            return;
        }
        // shortcut: several machines together still take every place, until
        // their handshakes time out. With an `Incoming::closer()` in
        // `kmipkit` the oldest handshake could be closed for the new one.
        if let Some(peer) = incoming.peer_addr() {
            let from = machine(peer.ip());
            let most = most.div_ceil(2);
            let mut handshakes = locked(&self.shared.handshakes);
            let count = handshakes.entry(from).or_default();
            if *count >= most {
                log::warn!("{peer}: {most} handshakes of {from} are open: one more was closed");
                return;
            }
            *count += 1;
            place.handshake = Some(from);
        }
        let serve = move || place.serve(incoming);
        if let Err(error) = std::thread::Builder::new().name("door".into()).spawn(serve) {
            log::warn!("no thread for a connection, which was closed: {error}");
        }
    }
}

/// The place of a connection among those the limits allow. Dropping it
/// gives the place back, however the thread of the connection ends.
struct Place {
    shared: Arc<Shared>,
    /// The client, once known and counted.
    client: Option<String>,
    /// Whose handshake it is, while it is one and counted.
    handshake: Option<IpAddr>,
}

impl Drop for Place {
    fn drop(&mut self) {
        self.shared.connections.fetch_sub(1, Ordering::SeqCst);
        self.handshake_is_over();
        if let Some(client) = &self.client {
            let mut of_client = locked(&self.shared.of_client);
            if let Some(count) = of_client.get_mut(client) {
                *count -= 1;
            }
        }
    }
}

/// A count, also if a thread panicked while it counted.
fn locked<T>(count: &Mutex<T>) -> MutexGuard<'_, T> {
    count.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The address a machine is counted by: an IPv4 address, however it is
/// written, or the /64 of an IPv6 one, which one machine has whole.
fn machine(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => Ipv6Addr::from_bits(address.to_bits() & (!0 << 64)).into(),
        address => address,
    }
}

impl Place {
    fn handshake_is_over(&mut self) {
        let Some(from) = self.handshake.take() else {
            return;
        };
        let mut handshakes = locked(&self.shared.handshakes);
        if let Some(count) = handshakes.get_mut(&from) {
            *count -= 1;
            // Anybody can add an address: none stays that has nothing.
            if *count == 0 {
                handshakes.remove(&from);
            }
        }
    }

    /// The life of a connection, on its thread.
    fn serve(mut self, incoming: Incoming) {
        let shared = Arc::clone(&self.shared);
        let address = incoming.peer_addr();
        let peer = address.map_or_else(|| "an unknown address".to_owned(), |peer| peer.to_string());
        // A certificate no authority of the listener signed, or one that
        // has expired, ends here.
        let mut connection = match incoming.handshake() {
            Ok(connection) => connection,
            Err(error) => {
                // One from this machine that says nothing is a probe of its
                // health, every few seconds: not worth a line each.
                let probe = says_nothing(&error)
                    && address.is_some_and(|peer| peer.ip().to_canonical().is_loopback());
                let level = if probe {
                    log::Level::Debug
                } else {
                    log::Level::Info
                };
                return log::log!(level, "{peer}: {error}");
            }
        };
        self.handshake_is_over();
        let certificate = connection.peer_certificate().unwrap_or_default();
        let (identity, fingerprint) = shared.clients.of_certificate(&certificate);
        let Some(identity) = identity else {
            // Nothing is read from it, and nothing is said to it.
            log::warn!("{peer}: its certificate, SHA-256 {fingerprint}, is not enrolled: closed");
            return;
        };
        let client = identity.name.as_str();
        {
            let most = shared.limits.max_connections_per_client;
            let mut of_client = locked(&shared.of_client);
            let count = of_client.entry(client.to_owned()).or_default();
            if *count >= most {
                log::warn!("{peer}: {client:?} has {most} connections open: one more was closed");
                return;
            }
            *count += 1;
            self.client = Some(client.to_owned());
        }
        log::debug!("{peer}: {client:?} connected, certificate SHA-256 {fingerprint}");
        // `kmipkit` 1.2.0: the deadline for a whole message is set on this
        // connection, and its handle to end it from another thread is kept
        // in `shared`, for a server that stops and for a call to the plugin
        // that outlives its client.
        loop {
            let request = match connection.receive() {
                Ok(Some(request)) => Secret::new(request),
                Ok(None) => break,
                Err(Transport::Framing(error)) => {
                    log::info!("{peer}: {client:?} sent what is not a request: {error}");
                    let _ = connection.reply(&shared.responder.refuse_unread(&error));
                    break;
                }
                // Silence for too long, or a connection cut.
                Err(error) => break log::debug!("{peer}: {client:?}: {error}"),
            };
            let _answering = Answering::start(&shared);
            if shared.stopping.load(Ordering::SeqCst) {
                break;
            }
            let response = shared.responder.respond(&identity, &request);
            if let Err(error) = connection.reply(&response) {
                break log::debug!("{peer}: {client:?}: {error}");
            }
        }
        log::debug!("{peer}: {client:?} is gone");
    }
}

/// Whether a handshake failed because the other end closed the connection
/// before it had said a word. The listener of `kmipkit` tells it in its text
/// alone; were the text another, such a connection would have its line.
fn says_nothing(error: &Transport) -> bool {
    matches!(error, Transport::Handshake(why) if why.contains("unexpected EOF"))
}

/// A request being answered: what a server that stops waits for.
struct Answering<'a>(&'a Shared);

impl<'a> Answering<'a> {
    fn start(shared: &'a Shared) -> Answering<'a> {
        shared.answering.fetch_add(1, Ordering::SeqCst);
        Answering(shared)
    }
}

impl Drop for Answering<'_> {
    fn drop(&mut self) {
        self.0.answering.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_is_its_ipv4_address_or_its_ipv6_network() {
        let machine = |text: &str| machine(text.parse().unwrap()).to_string();
        assert_eq!(machine("192.0.2.7"), "192.0.2.7");
        assert_eq!(machine("::ffff:192.0.2.7"), "192.0.2.7");
        assert_eq!(machine("2001:db8:1:2:3:4:5:6"), "2001:db8:1:2::");
        assert_eq!(machine("2001:db8:1:2:ffff::1"), "2001:db8:1:2::");
        assert_ne!(machine("2001:db8:1:3::1"), "2001:db8:1:2::");
    }
}
