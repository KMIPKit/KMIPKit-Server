//! A plugin in a process of its own, looked at from the socket: who is
//! served, what is refused before the plugin sees it, and how it ends.
//!
//! The other end is a few lines of HTTP/2 that can send anything. That the
//! server understands this process is in the tests of the server, which is
//! under another licence.

use std::convert::Infallible;
use std::fs::Permissions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::Poll;
use std::thread::sleep;
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper::body::{Body, Bytes, Frame};
use hyper::client::conn::http2::{SendRequest, handshake};
use hyper_util::rt::{TokioExecutor, TokioIo};
use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::spec::CryptographicUsageMask;
use kmipkit_plugin::kmipkit::spec::ProtectionStorageMask;
use kmipkit_plugin::{
    Backend, BackendError, Call, Capabilities, Config, Context, CreateKey, Created, Cursor,
    Destroyed, ErrorKind, Found, Health, KeyClass, KeyFacts, KeyPage, KeyRef, KeySpec, Listing,
    ObjectId, Plugin, PluginInfo, RequestId, Storage, Support,
};
use kmipkit_plugin_grpc::{ROOM, largest_message, proto};
use prost::Message;
use rustix::process::{Pid, Signal, geteuid, kill_process};
use tokio::runtime::Runtime;

use crate::session::MOST_CALLS;
use crate::{Place, TURN, serve};

const MILLISECOND: Duration = Duration::from_millis(1);
const SECOND: Duration = Duration::from_secs(1);

// --- The plugin --------------------------------------------------------------

/// Says in a file what it is asked to do. Its settings are how many calls it
/// takes at once, and that file.
struct Slow;

struct OpenSlow {
    events: PathBuf,
    most: u32,
    inside: AtomicU32,
}

/// What no log may have.
const SECRET: &str = "the-secret-of-a-request";
/// How many calls the plugin takes at once.
const MOST: u32 = 2;
/// How many bytes of data.
const DATA: u32 = 1024;
/// How many random bytes take four seconds.
const SLOW: u32 = 99;
/// And how many never come.
const HANGS: u32 = 98;

fn spec() -> KeySpec {
    KeySpec::new(KeyClass::Opaque, None, 8)
}

impl OpenSlow {
    fn say(&self, what: &str) {
        use std::io::Write;
        let events = std::fs::File::options()
            .append(true)
            .create(true)
            .open(&self.events);
        // In one write: `writeln!` makes two, and two calls may be at it.
        let line = format!("{what}\n");
        events.unwrap().write_all(line.as_bytes()).unwrap();
    }
}

impl Plugin for Slow {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("slow", "tests", "1")
    }
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let (most, events) = config.settings.split_once(' ').unwrap();
        let backend = OpenSlow {
            events: events.into(),
            most: most.parse().unwrap(),
            inside: AtomicU32::new(0),
        };
        backend.say("open");
        Ok(Box::new(backend))
    }
}

impl Drop for OpenSlow {
    fn drop(&mut self) {
        self.say("closed");
    }
}

impl Backend for OpenSlow {
    fn capabilities(&self) -> Capabilities {
        let mut capabilities = Capabilities::new(
            Storage::Resident,
            ProtectionStorageMask::SOFTWARE,
            self.most,
            DATA,
        );
        let calls = [Call::CreateKey, Call::Random, Call::ListKeys];
        capabilities.supports = calls.map(Support::new).to_vec();
        capabilities.listing = Listing::Full;
        capabilities
    }
    fn health(&self, _: Instant) -> Health {
        Health::Ok
    }
    fn describe_key(
        &self,
        _: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        panic!("{id:?} {:?}", String::from_utf8_lossy(&key.0));
    }
    fn destroy_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.say("destroyed");
        Ok(Destroyed::Now)
    }
    fn create_key(&self, _: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.say("creating");
        // One that is slow takes longer than there is to finish and to close.
        let slow = req.id.0 == "slow";
        sleep(if slow { 5 * SECOND } else { 700 * MILLISECOND });
        self.say(&format!("created {}", req.id.0));
        Ok(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
    }
    fn random(&self, _: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        let inside = self.inside.fetch_add(1, Ordering::SeqCst) + 1;
        self.say(&format!("{inside} inside"));
        sleep(match bytes {
            SLOW => 4 * SECOND,
            HANGS => 60 * SECOND,
            _ => 60 * MILLISECOND,
        });
        self.inside.fetch_sub(1, Ordering::SeqCst);
        Ok(vec![7; bytes as usize].into())
    }
    /// As many as it is asked for, each with the largest reference.
    fn list_keys(
        &self,
        _: &Context<'_>,
        _: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        let key = KeyRef(vec![1; KeyRef::MAX_BYTES]);
        let found = Found::new(key, None, KeyFacts::new(spec(), true));
        Ok(KeyPage::new(vec![found; limit as usize], None))
    }
}

const SOCKET: &str = "KMIPKIT_PLUGIN_TEST_SOCKET";
const SERVER: &str = "KMIPKIT_PLUGIN_TEST_SERVER";

struct Stderr;

impl log::Log for Stderr {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &log::Record<'_>) {
        eprintln!("{} {}", record.level(), record.args());
    }
    fn flush(&self) {}
}

/// Not a test: the process of the plugin of the tests below, which run this
/// same program and ask for this alone.
#[test]
#[ignore = "it is the plugin process of other tests, and ends when it is told"]
fn plugin_process() {
    log::set_logger(&Stderr).unwrap();
    log::set_max_level(log::LevelFilter::Trace);
    let socket = std::env::var_os(SOCKET).expect("another test runs this");
    let server = std::env::var(SERVER).unwrap().parse().unwrap();
    if let Err(why) = serve(Slow, &Place::new(socket, server).unwrap()) {
        eprintln!("ERROR {why}");
        std::process::exit(1);
    }
}

// --- Its process ---------------------------------------------------------------

fn me() -> u32 {
    geteuid().as_raw()
}

/// A folder in `/tmp`, because the path of a socket is short. The one of the
/// socket is inside, and the plugin makes it.
struct Lab(PathBuf);

impl Lab {
    fn new() -> Lab {
        static NUMBER: AtomicU32 = AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let folder = PathBuf::from(format!("/tmp/kmipkit-own-{}-{number}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        std::fs::set_permissions(&folder, Permissions::from_mode(0o700)).unwrap();
        Lab(folder)
    }
    fn socket(&self) -> PathBuf {
        self.0.join("own/plugin.sock")
    }
    fn events(&self) -> Vec<String> {
        let events = std::fs::read_to_string(self.0.join("events")).unwrap_or_default();
        events.lines().map(str::to_owned).collect()
    }
    fn log(&self) -> String {
        std::fs::read_to_string(self.0.join("log")).unwrap()
    }

    fn command(&self, server: u32) -> Command {
        let log = std::fs::File::create(self.0.join("log")).unwrap();
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--ignored",
                "--exact",
                "--nocapture",
                "process::plugin_process",
            ])
            .env(SOCKET, self.socket())
            .env(SERVER, server.to_string())
            .stdout(Stdio::null())
            .stderr(log);
        command
    }

    /// Starts the plugin, and waits until it says that it listens, as systemd
    /// does.
    fn start_for(&self, server: u32) -> Process {
        let path = self.0.join("notify");
        std::fs::remove_file(&path).ok();
        let notify = UnixDatagram::bind(&path).unwrap();
        notify.set_read_timeout(Some(20 * SECOND)).unwrap();
        let process = self.command(server).env("NOTIFY_SOCKET", &path).spawn();
        let process = Process(process.unwrap());
        let mut said = [0; 32];
        let length = notify
            .recv(&mut said)
            .unwrap_or_else(|_| panic!("{}", self.log()));
        assert_eq!(&said[..length], b"READY=1");
        process
    }
    fn start(&self) -> Process {
        self.start_for(me())
    }

    /// What it says when it does not start.
    fn does_not_start(&self, why: &str) {
        let mut process = Process(self.command(me()).spawn().unwrap());
        let start = Instant::now();
        let ended = loop {
            if let Some(ended) = process.0.try_wait().unwrap() {
                break ended;
            }
            assert!(start.elapsed() < 10 * SECOND, "it started: {why}");
            sleep(5 * MILLISECOND);
        };
        assert_eq!(ended.code(), Some(1));
        assert!(self.log().contains(why), "{why}: {}", self.log());
    }

    #[track_caller]
    fn until(&self, event: &str) {
        let start = Instant::now();
        while !self.events().iter().any(|said| said == event) {
            assert!(
                start.elapsed() < 10 * SECOND,
                "{event}: {:?}",
                self.events()
            );
            sleep(5 * MILLISECOND);
        }
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

struct Process(Child);

impl Process {
    fn tell_to_stop(&self) {
        kill_process(Pid::from_child(&self.0), Signal::TERM).unwrap();
    }
    fn stop(mut self) -> Option<i32> {
        self.tell_to_stop();
        self.0.wait().unwrap().code()
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

// --- The other end ---------------------------------------------------------------

type Sending = http_body_util::combinators::UnsyncBoxBody<Bytes, Infallible>;

struct Server {
    runtime: Runtime,
    sender: SendRequest<Sending>,
}

fn whole(bytes: Vec<u8>) -> Sending {
    Full::from(bytes).boxed_unsync()
}

fn frame(message: &[u8]) -> Vec<u8> {
    let length = (message.len() as u32).to_be_bytes();
    [&[0][..], &length, message].concat()
}

impl Server {
    fn connect(socket: &Path) -> Server {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let sender = runtime.block_on(async {
            let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
            let (sender, connection) = handshake(TokioExecutor::new(), TokioIo::new(stream))
                .await
                .unwrap();
            tokio::spawn(connection);
            sender
        });
        Server { runtime, sender }
    }

    /// One that has greeted and has the backend open.
    fn open(lab: &Lab) -> Server {
        Server::open_for(lab, MOST)
    }

    /// And the plugin says it takes so many calls at once.
    fn open_for(lab: &Lab, most: u32) -> Server {
        let server = Server::connect(&lab.socket());
        server.greet();
        // It comes also when nothing is open.
        server.ask::<_, proto::CloseReply>("Close", proto::CloseRequest {});
        let config = Config::new(format!("{most} {}", lab.0.join("events").display()));
        let open: proto::OpenReply = server.ask("Open", proto::OpenRequest::new(&config).unwrap());
        open.read().unwrap().unwrap();
        server
    }

    fn greet(&self) {
        let greeting: proto::GreetReply = self.ask("Greet", proto::GreetRequest::new().unwrap());
        assert_eq!(greeting.read().unwrap(), Slow.info());
    }

    /// The message of the answer, or the status that is not OK. `None`: the
    /// connection was lost.
    fn send(
        &self,
        call: &str,
        body: Sending,
    ) -> impl Future<Output = Option<Result<Vec<u8>, String>>> + Send + use<> {
        let request = Request::post(format!("http://localhost/kmipkit.plugin.Plugin/{call}"))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(body)
            .unwrap();
        let mut sender = self.sender.clone();
        async move {
            let answer = sender.send_request(request).await.ok()?;
            let answer = answer.into_body().collect().await.ok()?;
            let status = answer.trailers()?.get("grpc-status")?.to_str().ok()?;
            Some(match status {
                "0" => Ok(answer.to_bytes()[5..].to_vec()),
                other => Err(other.to_owned()),
            })
        }
    }

    fn raw(&self, call: &str, bytes: Vec<u8>) -> Result<Vec<u8>, String> {
        let answer = self.runtime.block_on(self.send(call, whole(bytes)));
        answer.expect("the connection is good")
    }

    fn ask<Q: Message, R: Message + Default>(&self, call: &str, request: Q) -> R {
        let answer = self.raw(call, frame(&request.encode_to_vec())).unwrap();
        R::decode(&answer[..]).unwrap()
    }

    fn create(&self, name: &str) -> Result<Created, BackendError> {
        let reply: proto::CreateKeyReply = self.ask("CreateKey", create(name, 5 * SECOND));
        reply.read().unwrap()
    }
}

fn within(time: Duration) -> Context<'static> {
    Context::new(RequestId([7; 16]), Instant::now() + time)
}

fn create(name: &str, time: Duration) -> proto::CreateKeyRequest {
    let usage = CryptographicUsageMask::default();
    let create = CreateKey::new(ObjectId(name.to_owned()), spec(), usage, true);
    proto::CreateKeyRequest::new(&within(time), &create).unwrap()
}

fn random(time: Duration) -> Vec<u8> {
    random_bytes(16, time)
}

fn random_bytes(bytes: u32, time: Duration) -> Vec<u8> {
    let request = proto::RandomRequest::new(&within(time), bytes).unwrap();
    frame(&request.encode_to_vec())
}

fn kind_of_random(answer: &[u8]) -> Option<ErrorKind> {
    let answer = proto::RandomReply::decode(answer).unwrap().read().unwrap();
    answer.err().map(|error| error.kind)
}

/// What a connection that is refused reads: nothing, and its end.
fn refused(socket: &Path, within: Duration) {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.set_read_timeout(Some(within)).unwrap();
    let mut read = Vec::new();
    // One that is closed with bytes unread is reset, and this sent none.
    stream.read_to_end(&mut read).unwrap();
    assert_eq!(read, b"");
}

// --- Who is served -----------------------------------------------------------------

/// The user is another number in the options: this test has one user. The
/// continuous integration has two, with the units of systemd.
#[test]
fn a_user_who_is_not_the_server_is_told_nothing() {
    let lab = Lab::new();
    let process = lab.start_for(me() + 1);
    refused(&lab.socket(), SECOND);
    assert!(lab.log().contains("who is not that of the server"));
    assert_eq!(process.stop(), Some(0));
    assert_eq!(lab.events(), Vec::<String>::new());
}

#[test]
fn a_second_connection_waits_and_is_closed_and_the_next_one_finds_nothing_of_the_first() {
    let lab = Lab::new();
    let process = lab.start();
    let first = Server::open(&lab);
    let start = Instant::now();
    refused(&lab.socket(), TURN + 3 * SECOND);
    assert!(start.elapsed() >= TURN - 100 * MILLISECOND);
    assert!(lab.log().contains("Another connection is served"));
    // It did not harm the first, which is cut now, in a creation.
    let cut = first.send(
        "CreateKey",
        whole(frame(&create("cut", SECOND).encode_to_vec())),
    );
    first.runtime.spawn(cut);
    lab.until("creating");
    drop(first.sender);
    first.runtime.shutdown_background();

    let second = Server::open(&lab);
    second.create("next").unwrap();
    assert_eq!(process.stop(), Some(0));
    let events = ["open", "creating", "created cut", "closed"];
    let events = [events, ["open", "creating", "created next", "closed"]].concat();
    assert_eq!(lab.events(), events);
}

#[test]
fn nothing_is_done_before_a_greeting_with_a_version_in_common() {
    let lab = Lab::new();
    let _process = lab.start();
    let server = Server::connect(&lab.socket());
    let not_greeted = || {
        for call in ["Open", "Close", "Capabilities", "Health", "CreateKey"] {
            assert_eq!(server.raw(call, frame(&[])), Err("9".to_owned()), "{call}");
        }
    };
    not_greeted();
    // Contract 9.0. It is told what we speak, and no more.
    let greeting = server
        .raw("Greet", frame(&[0x0a, 4, 0x08, 9, 0x10, 0]))
        .unwrap();
    assert!(!greeting.is_empty());
    assert!(lab.log().contains("9.0"), "{}", lab.log());
    not_greeted();
    server.greet();
    // And before it is open.
    assert_eq!(server.raw("Capabilities", frame(&[])), Err("9".to_owned()));
    assert_eq!(
        server.create("early").unwrap_err().kind,
        ErrorKind::Unavailable
    );
    assert_eq!(lab.events(), Vec::<String>::new());
}

// --- What is refused -----------------------------------------------------------------

#[test]
fn what_is_too_large_or_is_not_a_request_does_not_reach_the_plugin() {
    let lab = Lab::new();
    let _process = lab.start();
    let server = Server::open(&lab);
    let claims = |bytes: u32| [&[0][..], &bytes.to_be_bytes(), &[0x0a]].concat();

    // By its head: the message never comes. The contract has an error for it.
    let most = largest_message(DATA);
    for bytes in [most + 1, u32::MAX] {
        let answer = server.raw("CreateKey", claims(bytes)).unwrap();
        let answer = proto::CreateKeyReply::decode(&answer[..]).unwrap().read();
        assert_eq!(answer.unwrap().unwrap_err().kind, ErrorKind::NoSpace);
    }
    assert_eq!(server.raw("Open", claims(ROOM + 1)), Err("8".to_owned()));

    let whole = frame(&create("malformed", SECOND).encode_to_vec());
    let compressed = [&[1][..], &whole[1..]].concat();
    let longer = [&whole[..], &[0]].concat();
    for wrong in [
        Vec::new(),
        vec![0, 0, 0],
        claims(most),
        frame(&[0xff; 64]),
        frame(&[]),
        frame(&whole[5..whole.len() - 1]),
        whole[..whole.len() - 1].to_vec(),
        compressed,
        longer,
    ] {
        assert_eq!(
            server.raw("CreateKey", wrong.clone()),
            Err("3".to_owned()),
            "{wrong:?}"
        );
    }
    assert_eq!(server.raw("NoSuchCall", frame(&[])), Err("12".to_owned()));
    assert_eq!(lab.events(), ["open"]);
    // The connection is good.
    server.create("right").unwrap();
}

#[test]
fn every_call_of_the_messages_is_served() {
    let lab = Lab::new();
    let _process = lab.start();
    let server = Server::open(&lab);
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../kmipkit-plugin-grpc/proto");
    let files = protox::compile(["plugin.proto"], [folder]).unwrap();
    let pool = protox::prost_reflect::DescriptorPool::from_file_descriptor_set(files).unwrap();
    let service = pool.get_service_by_name("kmipkit.plugin.Plugin").unwrap();
    for method in service.methods() {
        // Most have more to say than nothing, and are refused for that.
        let answer = server.raw(method.name(), frame(&[]));
        assert_ne!(answer, Err("12".to_owned()), "{}", method.name());
    }
}

#[test]
fn a_call_that_is_late_does_not_reach_the_plugin() {
    let lab = Lab::new();
    let _process = lab.start();
    let server = Server::open(&lab);
    let late = |answer: &[u8]| assert_eq!(kind_of_random(answer), Some(ErrorKind::Unavailable));
    late(&server.raw("Random", random(Duration::ZERO)).unwrap());
    // Its time counts from when it begins to arrive.
    let whole = random(200 * MILLISECOND);
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let answer = server.send("Random", InPieces(receiver).boxed_unsync());
    let answer = server.runtime.spawn(answer);
    sender.send(Bytes::copy_from_slice(&whole[..9])).unwrap();
    sleep(400 * MILLISECOND);
    sender.send(Bytes::copy_from_slice(&whole[9..])).unwrap();
    drop(sender);
    late(&server.runtime.block_on(answer).unwrap().unwrap().unwrap());
    assert_eq!(lab.events(), ["open"]);
}

/// A body whose pieces are sent when the test wants.
struct InPieces(tokio::sync::mpsc::UnboundedReceiver<Bytes>);

impl Body for InPieces {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let piece = self.0.poll_recv(context);
        piece.map(|piece| piece.map(|piece| Ok(Frame::data(piece))))
    }
}

#[test]
fn there_are_never_more_calls_in_the_plugin_than_it_takes() {
    let lab = Lab::new();
    let _process = lab.start();
    let server = Server::open(&lab);
    let calls: Vec<_> = (0..10)
        .map(|_| {
            server
                .runtime
                .spawn(server.send("Random", whole(random(5 * SECOND))))
        })
        .collect();
    for call in calls {
        let answer = server.runtime.block_on(call).unwrap().unwrap().unwrap();
        assert_eq!(kind_of_random(&answer), None);
    }
    let events = lab.events();
    assert_eq!(events.len(), 11);
    assert!(events.contains(&format!("{MOST} inside")), "{events:?}");
    assert!(
        !events.contains(&format!("{} inside", MOST + 1)),
        "{events:?}"
    );
}

/// The server gives up at the deadline, and loses the connection if the call
/// was a change: it is told before.
#[test]
fn a_call_with_no_place_is_told_so_while_the_server_still_waits() {
    let lab = Lab::new();
    let _process = lab.start();
    let server = Server::open(&lab);
    for _ in 0..MOST {
        let slow = whole(random_bytes(SLOW, 30 * SECOND));
        server.runtime.spawn(server.send("Random", slow));
    }
    lab.until(&format!("{MOST} inside"));

    let time = 2 * SECOND;
    let start = Instant::now();
    let body = whole(frame(&create("late", time).encode_to_vec()));
    let made = server.runtime.spawn(server.send("CreateKey", body));
    let request = proto::HealthRequest::new(Instant::now() + time);
    let health: proto::HealthReply = server.ask("Health", request);
    // Degraded, and not down: the server would use it no more.
    let health = health.read().unwrap();
    assert!(matches!(health, Health::Degraded(_)), "{health:?}");
    let made = server.runtime.block_on(made).unwrap().unwrap().unwrap();
    assert!(start.elapsed() < time, "{:?}", start.elapsed());
    let made = proto::CreateKeyReply::decode(&made[..]).unwrap().read();
    assert_eq!(made.unwrap().unwrap_err().kind, ErrorKind::NoSpace);
    assert!(!lab.events().contains(&"creating".to_owned()));
}

#[test]
fn a_plugin_is_said_to_take_no_more_calls_than_are_served() {
    let lab = Lab::new();
    let _process = lab.start();
    let server = Server::open_for(&lab, MOST_CALLS + 1);
    let said: proto::CapabilitiesReply = server.ask("Capabilities", proto::CapabilitiesRequest {});
    assert_eq!(said.read().unwrap().max_concurrent, MOST_CALLS);
}

#[test]
fn a_page_that_does_not_fit_is_made_shorter() {
    let lab = Lab::new();
    let _process = lab.start();
    let server = Server::open(&lab);
    let request = proto::ListKeysRequest::new(&within(5 * SECOND), None, 1000).unwrap();
    let page: proto::ListKeysReply = server.ask("ListKeys", request);
    assert!(page.encoded_len() <= ROOM as usize);
    let page = page.read().unwrap().unwrap();
    assert!((31..=63).contains(&page.keys.len()), "{}", page.keys.len());
}

// --- Secrets ------------------------------------------------------------------------

#[test]
fn a_panic_says_where_it_was_and_not_what_was_in_the_request() {
    let lab = Lab::new();
    let process = lab.start();
    // The kernel gives what a process that has no core dumps is to root.
    let environment = format!("/proc/{}/environ", process.0.id());
    assert_eq!(std::fs::metadata(environment).unwrap().uid(), 0);
    let server = Server::open(&lab);
    let (id, key) = (ObjectId(SECRET.to_owned()), KeyRef(SECRET.into()));
    let request = proto::DescribeKeyRequest::new(&within(5 * SECOND), &id, &key).unwrap();
    let reply: proto::DescribeKeyReply = server.ask("DescribeKey", request);
    let error = reply.read().unwrap().unwrap_err();
    assert_eq!(error.kind, ErrorKind::OutcomeUnknown);
    // It is still there, and the place of that call is free.
    server.create("after").unwrap();
    server.create("again").unwrap();
    server.create(SECRET).unwrap();
    assert_eq!(process.stop(), Some(0));
    let log = lab.log();
    assert!(
        log.contains("a panic at ") && log.contains("process.rs:"),
        "{log}"
    );
    assert!(log.contains("CreateKeyRequest: "), "{log}");
    assert!(!log.contains(SECRET), "{log}");
}

// --- The end ------------------------------------------------------------------------

#[test]
fn told_to_stop_in_a_creation_it_ends_it_answers_and_closes() {
    let lab = Lab::new();
    let mut process = lab.start();
    let server = Server::open(&lab);
    let body = whole(frame(&create("last", 5 * SECOND).encode_to_vec()));
    let answer = server.runtime.spawn(server.send("CreateKey", body));
    lab.until("creating");
    process.tell_to_stop();
    let answer = server.runtime.block_on(answer).unwrap().unwrap().unwrap();
    let created = proto::CreateKeyReply::decode(&answer[..]).unwrap().read();
    created.unwrap().unwrap();
    assert_eq!(process.0.wait().unwrap().code(), Some(0), "{}", lab.log());
    assert_eq!(lab.events(), ["open", "creating", "created last", "closed"]);
    assert!(!lab.socket().exists());
}

/// The times to finish and to close are shorter in these tests, and both have
/// passed when the creation ends.
#[test]
fn a_creation_is_waited_for_however_long_it_takes() {
    let lab = Lab::new();
    let mut process = lab.start();
    let server = Server::open(&lab);
    let body = whole(frame(&create("slow", 30 * SECOND).encode_to_vec()));
    server.runtime.spawn(server.send("CreateKey", body));
    lab.until("creating");
    process.tell_to_stop();
    assert_eq!(process.0.wait().unwrap().code(), Some(0), "{}", lab.log());
    assert_eq!(lab.events(), ["open", "creating", "created slow", "closed"]);
}

/// A creation that waits for its place goes with its connection, and does not
/// begin when the place comes: it would keep the backend open.
#[test]
fn a_creation_that_has_not_begun_does_not_keep_the_backend_open() {
    let lab = Lab::new();
    let mut process = lab.start();
    let server = Server::open_for(&lab, 1);
    let slow = whole(random_bytes(SLOW, 60 * SECOND));
    server.runtime.spawn(server.send("Random", slow));
    lab.until("1 inside");
    let body = whole(frame(&create("queued", 60 * SECOND).encode_to_vec()));
    server.runtime.spawn(server.send("CreateKey", body));
    // The random bytes come 4 seconds after they were asked for: between 3
    // seconds after the stop, when no change begins any more, and 4, when
    // the process gives up.
    sleep(500 * MILLISECOND);
    process.tell_to_stop();
    assert_eq!(process.0.wait().unwrap().code(), Some(0), "{}", lab.log());
    assert_eq!(lab.events(), ["open", "1 inside", "closed"]);
}

/// The server that waits for its turn while the process is told to stop does
/// not get it: nothing is opened again.
#[test]
fn who_waits_for_its_turn_is_not_served_by_a_process_that_stops() {
    let lab = Lab::new();
    let mut process = lab.start();
    let first = Server::open(&lab);
    let body = whole(frame(&create("last", 5 * SECOND).encode_to_vec()));
    first.runtime.spawn(first.send("CreateKey", body));
    lab.until("creating");
    let second = Server::connect(&lab.socket());
    let greeting = proto::GreetRequest::new().unwrap().encode_to_vec();
    let greeted = second.send("Greet", whole(frame(&greeting)));
    let greeted = second.runtime.spawn(greeted);
    sleep(200 * MILLISECOND);
    process.tell_to_stop();
    assert_eq!(second.runtime.block_on(greeted).unwrap(), None);
    assert_eq!(process.0.wait().unwrap().code(), Some(0), "{}", lab.log());
    assert_eq!(lab.events(), ["open", "creating", "created last", "closed"]);
}

#[test]
fn a_call_that_changes_nothing_and_hangs_is_left_and_it_is_an_error() {
    let lab = Lab::new();
    let mut process = lab.start();
    let server = Server::open(&lab);
    let hangs = whole(random_bytes(HANGS, 60 * SECOND));
    server.runtime.spawn(server.send("Random", hangs));
    lab.until("1 inside");
    process.tell_to_stop();
    assert_eq!(process.0.wait().unwrap().code(), Some(1), "{}", lab.log());
    assert_eq!(lab.events(), ["open", "1 inside"]);
}

// --- The place ------------------------------------------------------------------------

#[test]
fn the_folder_and_the_socket_are_private_and_what_a_dead_plugin_left_is_taken_away() {
    let lab = Lab::new();
    let mode = |path: &Path| std::fs::symlink_metadata(path).unwrap().mode() & 0o7777;
    let folder = lab.0.join("own");
    let process = lab.start();
    assert_eq!(mode(&folder), 0o750);
    assert_eq!(mode(&lab.socket()), 0o660);
    // Two in one folder.
    lab.does_not_start("another plugin runs there");
    // What is locked, nobody else can open. The folder, its group can.
    assert_eq!(mode(&folder.join(".lock")), 0o600);
    // Killed: its socket stays, and is not in the way of the next.
    drop(process);
    assert!(lab.socket().exists());
    let of_the_group = std::fs::File::open(&folder).unwrap();
    of_the_group.lock().unwrap();
    let process = lab.start();
    drop(Server::open(&lab));
    assert_eq!(process.stop(), Some(0));

    // What is not a socket nobody listens at stays.
    std::fs::write(lab.socket(), "mine").unwrap();
    lab.does_not_start("is not removed");
    assert_eq!(std::fs::read(lab.socket()).unwrap(), b"mine");
    std::fs::remove_file(lab.socket()).unwrap();
    symlink("/nowhere", lab.socket()).unwrap();
    lab.does_not_start("is not removed");
    std::fs::remove_file(lab.socket()).unwrap();
    let listener = UnixListener::bind(lab.socket()).unwrap();
    lab.does_not_start("another process listens there");
    drop(listener);
    std::fs::remove_file(lab.socket()).unwrap();

    // A place that others can change, or a way to it that is a link.
    for wrong in [0o755, 0o770, 0o701] {
        std::fs::set_permissions(&folder, Permissions::from_mode(wrong)).unwrap();
        lab.does_not_start("it must be private");
    }
    std::fs::set_permissions(&folder, Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&lab.0, Permissions::from_mode(0o770)).unwrap();
    lab.does_not_start("others than its owner can write");
    std::fs::set_permissions(&lab.0, Permissions::from_mode(0o700)).unwrap();
    std::fs::rename(&folder, lab.0.join("other")).unwrap();
    symlink(lab.0.join("other"), &folder).unwrap();
    lab.does_not_start("a symbolic link");
    // Nothing is made where others can write.
    std::fs::remove_file(&folder).unwrap();
    std::fs::set_permissions(&lab.0, Permissions::from_mode(0o777)).unwrap();
    lab.does_not_start("others than its owner can write");
    assert!(!folder.exists());
    assert_eq!(lab.events(), ["open", "closed"]);
}
