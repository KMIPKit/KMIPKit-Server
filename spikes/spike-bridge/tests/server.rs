//! The bridge against a real KMIP server: the checker of the contract, and
//! what the checker cannot see.
//!
//! Every test here needs a server, and is ignored without one. The settings
//! of the bridge (the documentation of the package lists them) come in the
//! variable `KMIPKIT_BRIDGE_SETTINGS`:
//!
//! ```bash
//! KMIPKIT_BRIDGE_SETTINGS='{"host": "127.0.0.1", "server_name": "localhost",
//!     "ca": "ca.crt", "cert": "client.crt", "key": "client.key"}' \
//!     cargo test -p spike-bridge --test server -- --ignored --nocapture --test-threads=1
//! ```
//!
//! The tests print what they find, in lines that start with `bridge:`. They
//! destroy the keys they make; a key they could not destroy is named. After
//! a run that was cut, `the_keys_of_the_tests_are_destroyed` destroys what
//! is left: the keys whose label starts as the labels of the tests do.
//!
//! A server may answer on its port before it is ready for TLS: wait a few
//! seconds after it starts.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{env, thread};

use kmipkit_plugin::kmipkit::client::WithAttributes;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, ObjectType,
    RevocationReasonCode, State,
};
use kmipkit_plugin::{
    Backend, BackendError, Config, Context, CreateKey, Created, Crypt, Destroyed, Direction,
    ErrorKind, Health, KeyClass, KeyFacts, KeyRef, KeySpec, ObjectId, Plugin, RequestId,
    StateChange,
};
use kmipkit_plugin_check::check;
use spike_bridge::BridgePlugin;

const NEEDS: &str = "needs a KMIP server: its settings in KMIPKIT_BRIDGE_SETTINGS";

fn settings() -> serde_json::Value {
    let text = env::var("KMIPKIT_BRIDGE_SETTINGS").expect(NEEDS);
    serde_json::from_str(&text).expect("KMIPKIT_BRIDGE_SETTINGS is not JSON")
}

fn config(settings: &serde_json::Value) -> Config {
    Config::new(settings.to_string())
}

fn open(settings: &serde_json::Value) -> Box<dyn Backend> {
    BridgePlugin.open(&config(settings)).expect("the settings")
}

fn ctx(seconds: u64) -> Context<'static> {
    Context::new(
        RequestId([7; 16]),
        Instant::now() + Duration::from_secs(seconds),
    )
}

/// An identifier nobody used.
fn id(what: &str) -> ObjectId {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    ObjectId(format!("spike-bridge-test-{what}-{:x}", now.as_nanos()))
}

fn aes(id: &ObjectId, extractable: bool) -> CreateKey {
    let spec = KeySpec::new(
        KeyClass::Symmetric,
        Some(CryptographicAlgorithm::Aes.into()),
        256,
    );
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    CreateKey::new(id.clone(), spec, usage, extractable)
}

fn compromised() -> StateChange {
    StateChange::Revoke {
        reason: RevocationReasonCode::KeyCompromise.into(),
        compromised_at: None,
        message: Some("spike-bridge test".to_owned()),
    }
}

/// Destroys a key of a test, whatever its state.
fn clean(backend: &dyn Backend, id: &ObjectId, key: &KeyRef) {
    let destroy = || backend.destroy_key(&ctx(30), id, key);
    let mut destroyed = destroy();
    if destroyed.is_err() {
        let _ = backend.set_state(&ctx(30), id, key, &compromised());
        destroyed = destroy();
    }
    if let Err(error) = destroyed {
        println!("bridge: the key {:?} could not be destroyed: {error}", id.0);
    }
}

fn state(facts: &KeyFacts) -> Option<State> {
    facts.kept.iter().find_map(|attribute| match attribute {
        Attribute::State(state) => state.known(),
        _ => None,
    })
}

/// The names of the kept attributes that are in one and not in the other.
fn moved(before: &KeyFacts, after: &KeyFacts) -> Vec<String> {
    let only = |these: &KeyFacts, those: &KeyFacts| {
        let missing = |attribute: &&Attribute| !those.kept.contains(attribute);
        let name = |attribute: &Attribute| attribute.tag().to_string();
        these
            .kept
            .iter()
            .filter(missing)
            .map(name)
            .collect::<Vec<_>>()
    };
    let mut names = only(before, after);
    names.extend(only(after, before));
    names.sort();
    names.dedup();
    names
}

// --- The checker ---------------------------------------------------------------

#[test]
#[ignore = "needs a KMIP server: its settings in KMIPKIT_BRIDGE_SETTINGS"]
fn the_bridge_passes_the_checker() {
    let report = check(&BridgePlugin, &config(&settings()));
    println!("{report}");
    assert!(report.passed(), "{report}");
}

// --- A connection cut on purpose ------------------------------------------------

/// What the proxy does with the bytes that pass.
#[derive(Clone, Copy, Default)]
enum Cut {
    /// Passes everything.
    #[default]
    Nothing,
    /// Closes a connection as soon as it is opened.
    AtOnce,
    /// Closes when the client sends: the request never arrives.
    Request,
    /// Closes when the server answers: the request arrived, the answer is
    /// lost.
    Answer,
    /// Drops what the server answers and closes nothing.
    Silence,
    /// Holds the request for [`HELD`] before it passes: a slow network, or
    /// a server that is busy.
    Late,
}

/// How long a request is held with [`Cut::Late`].
const HELD: Duration = Duration::from_secs(4);

/// A TCP proxy in front of the server, to cut the connection at a chosen
/// moment. It cannot read what passes, which is TLS: it counts. A request
/// of the bridge is one piece of bytes from the client, on a connection
/// that is already open.
struct Proxy {
    port: u16,
    plan: Arc<Plan>,
}

#[derive(Default)]
struct Plan {
    cut: AtomicU8,
    /// How many requests pass before the cut.
    pass: AtomicU8,
    /// The request to cut has come.
    now: AtomicBool,
}

impl Proxy {
    fn start(server: String) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let plan = Arc::new(Plan::default());
        let shared = Arc::clone(&plan);
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                if shared.cut.load(Ordering::SeqCst) == Cut::AtOnce as u8 {
                    continue;
                }
                let Ok(upstream) = TcpStream::connect(&server) else {
                    continue;
                };
                let both = (client.try_clone().unwrap(), upstream.try_clone().unwrap());
                pump(both.0, upstream, Arc::clone(&shared), true);
                pump(both.1, client, Arc::clone(&shared), false);
            }
        });
        Proxy { port, plan }
    }

    /// Cuts at the request that comes after `pass` others.
    fn cut(&self, cut: Cut, pass: u8) {
        self.plan.now.store(false, Ordering::SeqCst);
        self.plan.pass.store(pass, Ordering::SeqCst);
        self.plan.cut.store(cut as u8, Ordering::SeqCst);
    }
}

fn pump(mut from: TcpStream, mut to: TcpStream, plan: Arc<Plan>, from_client: bool) {
    thread::spawn(move || {
        let mut buffer = [0; 16 * 1024];
        loop {
            let read = match from.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => read,
            };
            let cut = plan.cut.load(Ordering::SeqCst);
            if from_client && cut != Cut::Nothing as u8 {
                // One client at a time sends through the proxy.
                let left = plan.pass.load(Ordering::SeqCst);
                plan.pass.store(left.saturating_sub(1), Ordering::SeqCst);
                plan.now.store(left == 0, Ordering::SeqCst);
            }
            if plan.now.load(Ordering::SeqCst) {
                if (cut == Cut::Request as u8 && from_client)
                    || (cut == Cut::Answer as u8 && !from_client)
                {
                    break;
                }
                if cut == Cut::Silence as u8 && !from_client {
                    continue;
                }
                if cut == Cut::Late as u8 && from_client {
                    thread::sleep(HELD);
                    // The client is gone by now. The server still reads
                    // what it sent, and has a moment before the end.
                    let _ = to.write_all(&buffer[..read]);
                    thread::sleep(Duration::from_secs(1));
                    break;
                }
            }
            if to.write_all(&buffer[..read]).is_err() {
                break;
            }
        }
        let _ = from.shutdown(Shutdown::Both);
        let _ = to.shutdown(Shutdown::Both);
    });
}

/// "Nothing changed" is what the journal of the server leans on: every kind
/// of error but `OutcomeUnknown` promises it. The connection is cut at each
/// moment, and the answer is compared with what really happened.
///
/// The test counts the requests of a call to cut at the right one. It
/// counts well when *Locate* by the label answers only the keys that have
/// it. Cosmian KMS 5.30.0 ignores a vendor attribute in *Locate*, so with
/// `"label": "vendor"` against it the count is wrong and the test fails.
#[test]
#[ignore = "needs a KMIP server: its settings in KMIPKIT_BRIDGE_SETTINGS"]
fn a_cut_connection_is_unavailable_only_if_nothing_can_have_changed() {
    let settings = settings();
    let host = settings["host"].as_str().unwrap().to_owned();
    let port = settings["port"].as_u64().unwrap_or(5696);
    let truth = open(&settings);
    if !truth.capabilities().labels {
        println!("bridge: no labels, so nobody can see what a cut left: not tried");
        return;
    }
    let found = |id: &ObjectId| truth.find_key(&ctx(30), id).unwrap();

    let proxy = Proxy::start(format!("{host}:{port}"));
    let mut through = settings.clone();
    through["host"] = "127.0.0.1".into();
    through["port"] = proxy.port.into();
    through["connections"] = 1.into();
    if through.get("server_name").is_none() {
        through["server_name"] = host.into();
    }
    let bridge = open(&through);
    let connect = || {
        proxy.cut(Cut::Nothing, 0);
        assert_eq!(
            bridge.health(Instant::now() + Duration::from_secs(30)),
            Health::Ok
        );
    };
    let kind = |result: Result<Created, BackendError>| result.map(drop).unwrap_err().kind;

    // Nobody listens: nothing was sent.
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut nowhere = through.clone();
    nowhere["port"] = closed.into();
    let nobody = id("nobody-listens");
    let answer = kind(open(&nowhere).create_key(&ctx(30), &aes(&nobody, false)));
    assert_eq!(answer, ErrorKind::Unavailable);

    // The connection closes before the TLS handshake: nothing was sent.
    proxy.cut(Cut::AtOnce, 0);
    let no_handshake = id("no-handshake");
    let answer = kind(bridge.create_key(&ctx(30), &aes(&no_handshake, false)));
    println!("bridge: cut before the handshake: {answer:?}");
    assert!(found(&no_handshake).is_empty());
    assert_eq!(answer, ErrorKind::Unavailable);

    // The first request of a creation is the Locate by the label, which
    // only reads: lost on its way, nothing can have changed.
    connect();
    proxy.cut(Cut::Request, 0);
    let lost = id("locate-lost");
    let answer = kind(bridge.create_key(&ctx(30), &aes(&lost, false)));
    assert!(found(&lost).is_empty());
    assert_eq!(answer, ErrorKind::Unavailable);

    // The second is the Create. Lost on its way, nothing changed, and the
    // bridge cannot know.
    connect();
    proxy.cut(Cut::Request, 1);
    let lost = id("create-lost");
    let answer = kind(bridge.create_key(&ctx(30), &aes(&lost, false)));
    assert!(found(&lost).is_empty());
    assert_eq!(answer, ErrorKind::OutcomeUnknown);

    // The same with a request that changes: an activation.
    connect();
    let active = id("activate");
    let key = bridge.create_key(&ctx(30), &aes(&active, false)).unwrap();
    proxy.cut(Cut::Request, 0);
    let answer = bridge.set_state(&ctx(30), &active, &key.key, &StateChange::Activate);
    assert_eq!(answer.unwrap_err().kind, ErrorKind::OutcomeUnknown);
    let facts = truth.describe_key(&ctx(30), &active, &key.key).unwrap();
    assert_eq!(state(&facts), Some(State::PreActive));

    // The answer is lost: it was done, and the bridge cannot know.
    connect();
    proxy.cut(Cut::Answer, 0);
    let answer = bridge.set_state(&ctx(30), &active, &key.key, &StateChange::Activate);
    assert_eq!(answer.unwrap_err().kind, ErrorKind::OutcomeUnknown);
    // What the journal does next: it asks, and copies what it sees.
    let facts = truth.describe_key(&ctx(30), &active, &key.key).unwrap();
    assert_eq!(state(&facts), Some(State::Active));

    // A request that only reads changed nothing, arrived or not.
    connect();
    proxy.cut(Cut::Answer, 0);
    let answer = bridge.describe_key(&ctx(30), &active, &key.key);
    assert_eq!(answer.unwrap_err().kind, ErrorKind::Unavailable);
    clean(&*truth, &active, &key.key);

    // The answer of the Create never comes: the call ends by its deadline,
    // the key is there, and the server finds it by its label.
    connect();
    proxy.cut(Cut::Silence, 1);
    let late = id("answer-late");
    let started = Instant::now();
    let answer = kind(bridge.create_key(&ctx(3), &aes(&late, false)));
    let took = started.elapsed();
    println!(
        "bridge: a creation whose answer never comes, deadline 3 s: {answer:?} after {took:?}"
    );
    assert_eq!(answer, ErrorKind::OutcomeUnknown);
    assert!(took < Duration::from_secs(5), "{took:?}");
    connect();
    let left = found(&late);
    println!(
        "bridge: after that, find_key by the label finds {} key",
        left.len()
    );
    let [left] = left.as_slice() else {
        panic!("find_key finds one key after a timeout: {left:?}");
    };
    let key = left.key.clone();

    // Repeated after the timeout, with the same identifier.
    let repeat = kind(bridge.create_key(&ctx(30), &aes(&late, false)));
    assert_eq!(repeat, ErrorKind::AlreadyExists);

    // The Create arrives when the bridge has given up. The server looks for
    // the key at once and does not find it; the key appears afterwards.
    connect();
    proxy.cut(Cut::Late, 1);
    let slow = id("create-late");
    let answer = kind(bridge.create_key(&ctx(2), &aes(&slow, false)));
    assert_eq!(answer, ErrorKind::OutcomeUnknown);
    let at_once = found(&slow).len();
    thread::sleep(HELD + Duration::from_secs(2));
    let later = found(&slow);
    println!(
        "bridge: a Create that arrives after the deadline: find_key finds {at_once} keys at \
         once, and {} six seconds later",
        later.len()
    );
    assert_eq!(at_once, 0);
    for orphan in &later {
        truth.destroy_key(&ctx(30), &slow, &orphan.key).unwrap();
    }

    // Destroy with the answer lost, then again: a repeat is not an error.
    connect();
    proxy.cut(Cut::Answer, 0);
    let answer = bridge.destroy_key(&ctx(30), &late, &key);
    assert_eq!(answer.unwrap_err().kind, ErrorKind::OutcomeUnknown);
    connect();
    assert_eq!(
        bridge.destroy_key(&ctx(30), &late, &key),
        Ok(Destroyed::Now)
    );
    let gone = bridge.describe_key(&ctx(30), &late, &key).unwrap_err();
    assert_eq!(gone.kind, ErrorKind::KeyNotFound);
    assert!(found(&late).is_empty());
}

// --- What a real server says of a key -------------------------------------------

/// Check 2 of the checker compares the facts of a creation and of
/// `describe_key`. A real server keeps attributes that change by
/// themselves: this shows which, and when.
#[test]
#[ignore = "needs a KMIP server: its settings in KMIPKIT_BRIDGE_SETTINGS"]
fn the_facts_of_a_key_and_what_moves_in_them() {
    let bridge = open(&settings());
    let id = id("facts");
    let created = bridge.create_key(&ctx(30), &aes(&id, false)).unwrap();
    let describe = || bridge.describe_key(&ctx(30), &id, &created.key).unwrap();
    let facts = &created.facts;
    let names: Vec<String> = facts
        .kept
        .iter()
        .map(|kept| kept.tag().to_string())
        .collect();
    println!("bridge: a key asked for with extractable: false");
    println!(
        "bridge:   spec {:?}, extractable {}",
        facts.spec, facts.extractable
    );
    println!("bridge:   digests {:?}", facts.digests);
    println!(
        "bridge:   attributes the server gives: {}",
        names.join(", ")
    );

    let first = describe();
    println!(
        "bridge: moved between the creation and describe_key: {:?}",
        moved(facts, &first)
    );
    thread::sleep(Duration::from_secs(2));
    let second = describe();
    println!(
        "bridge: moved by two seconds and a describe_key: {:?}",
        moved(&first, &second)
    );

    let activate = bridge.set_state(&ctx(30), &id, &created.key, &StateChange::Activate);
    activate.unwrap();
    let active = describe();
    println!(
        "bridge: moved by an activation: {:?}",
        moved(&second, &active)
    );

    let parameters = CryptographicParameters::new()
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .block_cipher_mode(BlockCipherMode::Gcm)
        .tag_length(16);
    let mut encrypt = Crypt::new(Direction::Encrypt, &parameters, b"sixteen bytes!!!");
    encrypt.iv = Some(&[7; 12]);
    let used = bridge.crypt(&ctx(30), &id, &created.key, &encrypt);
    println!(
        "bridge: an encryption: {:?}",
        used.as_ref().map(|_| "done").map_err(|e| e.kind)
    );
    let after_use = describe();
    println!(
        "bridge: moved by an encryption: {:?}",
        moved(&active, &after_use)
    );

    let extractable = self::id("extractable");
    let other = bridge
        .create_key(&ctx(30), &aes(&extractable, true))
        .unwrap();
    println!(
        "bridge: a key asked for with extractable: true says {}",
        other.facts.extractable
    );

    clean(&*bridge, &id, &created.key);
    clean(&*bridge, &extractable, &other.key);
    assert!(!facts.extractable, "asked for a key that never leaves");
    assert!(other.facts.extractable, "asked for a key that may leave");
}

// --- Two keys with one label ----------------------------------------------------

/// Nothing in KMIP stops a server from keeping two keys with one label:
/// another client of that server can make the second. `find_key` answers
/// every one, so that the server destroys every one.
#[test]
#[ignore = "needs a KMIP server: its settings in KMIPKIT_BRIDGE_SETTINGS"]
fn two_keys_with_one_label() {
    let settings = settings();
    let bridge = open(&settings);
    let id = id("twice");
    let (mut client, label) = spike_bridge::direct(&config(&settings), &id).unwrap();
    let Some(label) = label else {
        println!("bridge: no labels: not tried");
        return;
    };
    let mut make = || {
        client
            .create(ObjectType::SymmetricKey)
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .cryptographic_length(256)
            .cryptographic_usage_mask(CryptographicUsageMask::ENCRYPT)
            .attribute(label.clone())
            .send()
    };
    make().unwrap();
    let twice = match make() {
        Ok(_) => true,
        Err(error) => {
            println!("bridge: the server refuses a second key with the label: {error}");
            false
        }
    };
    if twice {
        println!("bridge: the server keeps two keys with one label");
    }
    let repeat = bridge.create_key(&ctx(30), &aes(&id, false)).unwrap_err();
    assert_eq!(repeat.kind, ErrorKind::AlreadyExists);

    let found = bridge.find_key(&ctx(30), &id).unwrap();
    println!("bridge: find_key answers {} keys", found.len());
    assert_eq!(found.len(), if twice { 2 } else { 1 });
    for found in &found {
        assert_eq!(found.id.as_ref(), Some(&id));
        bridge.destroy_key(&ctx(30), &id, &found.key).unwrap();
    }
    assert_eq!(bridge.find_key(&ctx(30), &id).unwrap(), []);
}

// --- The states -------------------------------------------------------------------

/// `StateChange::Deactivate` has no operation of its own in KMIP 2.0 and
/// 2.1, and a server may refuse a step that KMIP allows.
#[test]
#[ignore = "needs a KMIP server: its settings in KMIPKIT_BRIDGE_SETTINGS"]
fn deactivating_and_the_steps_a_server_refuses() {
    let settings = settings();
    let bridge = open(&settings);
    let set = |id: &ObjectId, key: &Created, change: &StateChange| {
        bridge.set_state(&ctx(30), id, &key.key, change)
    };
    let describe = |id: &ObjectId, key: &Created| bridge.describe_key(&ctx(30), id, &key.key);

    let id = self::id("deactivate");
    let key = bridge.create_key(&ctx(30), &aes(&id, false)).unwrap();
    set(&id, &key, &StateChange::Activate).unwrap();
    let active = describe(&id, &key).unwrap();
    set(&id, &key, &StateChange::Deactivate).unwrap();
    let after = describe(&id, &key).unwrap();
    println!(
        "bridge: Deactivate, sent as a Revoke with the reason Unspecified: {:?}; it moved {:?}",
        state(&after),
        moved(&active, &after)
    );
    assert_eq!(state(&after), Some(State::Deactivated));
    let again = set(&id, &key, &StateChange::Activate).unwrap_err();
    println!("bridge: activating a deactivated key: {again}");
    assert_eq!(again.kind, ErrorKind::WrongState);
    clean(&*bridge, &id, &key.key);

    // KMIP lets a Pre-Active key be revoked as compromised.
    let id = self::id("revoke-new");
    let key = bridge.create_key(&ctx(30), &aes(&id, false)).unwrap();
    match set(&id, &key, &compromised()) {
        Ok(()) => println!(
            "bridge: revoking a Pre-Active key as compromised: {:?}",
            describe(&id, &key).map(|facts| state(&facts))
        ),
        Err(error) => println!("bridge: revoking a Pre-Active key as compromised: {error}"),
    }
    clean(&*bridge, &id, &key.key);

    // The other way KMIP has to deactivate: a Deactivation Date that passed.
    let id = self::id("deactivation-date");
    let key = bridge.create_key(&ctx(30), &aes(&id, false)).unwrap();
    set(&id, &key, &StateChange::Activate).unwrap();
    let uid = key.facts.backend_id.clone().unwrap();
    let (mut client, _) = spike_bridge::direct(&config(&settings), &id).unwrap();
    let past = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        - 60;
    let dated = client
        .add_attribute(uid, Attribute::DeactivationDate(past))
        .send();
    match dated {
        Ok(_) => println!(
            "bridge: an Active key given a Deactivation Date that passed is {:?}",
            describe(&id, &key).map(|facts| state(&facts))
        ),
        Err(error) => println!("bridge: giving an Active key a Deactivation Date: {error}"),
    }
    clean(&*bridge, &id, &key.key);
}

// --- The IV ---------------------------------------------------------------------

/// Who makes the IV: the contract lets the server give one, or leave it to
/// the backend, which then says which it chose.
#[test]
#[ignore = "needs a KMIP server: its settings in KMIPKIT_BRIDGE_SETTINGS"]
fn who_makes_the_iv() {
    let bridge = open(&settings());
    let id = id("iv");
    let key = bridge.create_key(&ctx(30), &aes(&id, false)).unwrap();
    bridge
        .set_state(&ctx(30), &id, &key.key, &StateChange::Activate)
        .unwrap();
    let gcm = CryptographicParameters::new()
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .block_cipher_mode(BlockCipherMode::Gcm)
        .tag_length(16);
    let random = gcm.clone().random_iv(true);
    let plaintext = b"the data to protect";
    let crypt = |request: &Crypt<'_>| bridge.crypt(&ctx(30), &id, &key.key, request);

    for (what, parameters, iv) in [
        ("an IV given", &gcm, Some(&[7u8; 12][..])),
        ("no IV", &gcm, None),
        ("no IV and Random IV", &random, None),
    ] {
        let mut encrypt = Crypt::new(Direction::Encrypt, parameters, plaintext);
        encrypt.iv = iv;
        let encrypted = match crypt(&encrypt) {
            Ok(encrypted) => encrypted,
            Err(error) => {
                println!("bridge: encrypting with {what}: {error}");
                continue;
            }
        };
        let answered = encrypted.iv.as_deref();
        println!(
            "bridge: encrypting with {what}: the answer has {}",
            match (answered, iv) {
                (None, _) => "no IV".to_owned(),
                (Some(answered), Some(given)) if answered == given => "the IV given".to_owned(),
                (Some(answered), Some(_)) => format!("another IV, of {} bytes", answered.len()),
                (Some(answered), None) => format!("an IV of {} bytes", answered.len()),
            }
        );
        let Some(used) = answered.or(iv) else {
            println!("bridge:   nobody knows the IV: what was encrypted cannot be decrypted");
            continue;
        };
        let mut decrypt = Crypt::new(Direction::Decrypt, &gcm, &encrypted.data);
        decrypt.iv = Some(used);
        decrypt.tag = encrypted.tag.as_deref();
        let decrypted = crypt(&decrypt).unwrap();
        assert_eq!(&decrypted.data[..], plaintext, "with {what}");
    }
    clean(&*bridge, &id, &key.key);
}

// --- At the end -----------------------------------------------------------------

/// Destroys what the tests and the checker left in the server after a run
/// that was cut: the keys whose label is one of theirs. Run it last, by its
/// name.
#[test]
#[ignore = "needs a KMIP server: its settings in KMIPKIT_BRIDGE_SETTINGS"]
fn the_keys_of_the_tests_are_destroyed() {
    let bridge = open(&settings());
    let ours = |id: &ObjectId| {
        id.0.starts_with("spike-bridge-test-") || id.0.starts_with("kmipkit-plugin-check-")
    };
    let (mut after, mut left) = (None, Vec::new());
    loop {
        let page = bridge.list_keys(&ctx(120), after.as_ref(), 100).unwrap();
        left.extend(page.keys.into_iter().filter_map(|found| {
            let id = found.id.filter(ours)?;
            Some((id, found.key))
        }));
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    for (id, key) in &left {
        clean(&*bridge, id, key);
    }
    println!(
        "bridge: {} keys of the tests were left, and are destroyed",
        left.len()
    );
}
