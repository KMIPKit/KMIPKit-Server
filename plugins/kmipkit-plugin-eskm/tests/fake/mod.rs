//! An ESKM that is not one: the calls of its REST interface that the plugin
//! uses, over TLS, written from the reference of the vendor. It fails on
//! purpose, as a test tells it.
//!
//! **It shows that the plugin does what the reference says, and not that an
//! ESKM does.** Where the reference is not clear it takes the stricter
//! reading: the public key of a pair only if the private one may leave, and
//! the limit of a signature on its base64.

// Each test program that has this module uses a part of it.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use openssl::asn1::Asn1Time;
use openssl::base64::{decode_block, encode_block};
use openssl::bn::BigNum;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer};
use openssl::ssl::{SslAcceptor, SslMethod, SslStream};
use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};
use openssl::x509::{X509, X509Builder, X509NameBuilder};
use serde_json::{Value, json};

pub const USER: &str = "kmipkit";
pub const PASSWORD: &str = "a password: not one to use";

/// What goes wrong with a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The connection is closed when the request has come. Nothing is done.
    CutBefore,
    /// It is done, and the connection is closed without an answer.
    CutAfter,
    /// It is done, and nothing is answered while the client waits.
    Silence,
    /// It is done, and the answer is not JSON.
    NotJson,
    /// It is done, and the answer never ends.
    TooLarge,
    /// The answer to a creation says that something was not saved.
    NotSaved,
    /// A key that must not leave is made one that may.
    MadeToLeave,
    /// A signature with a bit changed.
    WrongSignature,
    /// It fails, and does not say more.
    Fails,
}

enum Material {
    Aes(Vec<u8>),
    Rsa(PKey<Private>),
}

struct Key {
    material: Material,
    exportable: bool,
    deletable: bool,
}

#[derive(Default)]
struct State {
    keys: Mutex<BTreeMap<String, Key>>,
    /// The next request with this method and this in its path, and what
    /// goes wrong with it.
    fault: Mutex<Option<(&'static str, &'static str, Fault)>>,
    /// Gives the public key of a pair that must not leave. The reference
    /// says that an ESKM does not.
    gives_public: AtomicBool,
    /// The key and crypto operations are off.
    is_off: AtomicBool,
    /// Nobody is there: a connection is closed as it comes.
    is_away: AtomicBool,
    requests: AtomicUsize,
}

/// The fake ESKM, listening. Its folder goes with it.
pub struct Fake {
    pub port: u16,
    folder: PathBuf,
    state: Arc<State>,
}

type Response = (u16, String);

fn no(status: u16, why: &str) -> Response {
    (status, json!({ "error": why }).to_string())
}

impl Fake {
    pub fn start() -> Fake {
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, Ordering::Relaxed);
        let name = format!("kmipkit-fake-eskm-{}-{number}", std::process::id());
        Fake::start_in(&std::env::temp_dir().join(name))
    }

    /// With its files in this folder, which is made.
    pub fn start_in(folder: &Path) -> Fake {
        std::fs::create_dir_all(folder).unwrap();
        let (authority, certificate, key) = certificates().unwrap();
        std::fs::write(folder.join("ca.pem"), authority.to_pem().unwrap()).unwrap();
        let password = folder.join("password");
        std::fs::write(&password, format!("{PASSWORD}\n")).unwrap();
        std::fs::set_permissions(&password, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server()).unwrap();
        acceptor.set_certificate(&certificate).unwrap();
        acceptor.set_private_key(&key).unwrap();
        let acceptor = acceptor.build();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(State::default());
        let shared = Arc::clone(&state);
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                if shared.is_away.load(Ordering::SeqCst) {
                    continue;
                }
                let (acceptor, state) = (acceptor.clone(), Arc::clone(&shared));
                thread::spawn(move || {
                    let _ = client.set_read_timeout(Some(Duration::from_secs(60)));
                    if let Ok(mut client) = acceptor.accept(client) {
                        let _ = state.serve(&mut client);
                    }
                });
            }
        });
        Fake {
            port,
            folder: folder.to_owned(),
            state,
        }
    }

    pub fn settings(&self) -> Value {
        json!({
            "host": "127.0.0.1",
            "port": self.port,
            "server_ca_file": self.folder.join("ca.pem"),
            "user": USER,
            "password_file": self.folder.join("password"),
        })
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// The next request with this method, and this in its path, goes wrong.
    pub fn fail(&self, method: &'static str, path: &'static str, fault: Fault) {
        *self.state.fault.lock().unwrap() = Some((method, path, fault));
    }

    pub fn gives_public(&self, gives: bool) {
        self.state.gives_public.store(gives, Ordering::SeqCst);
    }

    pub fn is_off(&self, off: bool) {
        self.state.is_off.store(off, Ordering::SeqCst);
    }

    /// A switch for the checker: it takes the ESKM away, and brings it back.
    pub fn switch(&self) -> impl Fn(bool) + Send + Sync + 'static {
        let state = Arc::clone(&self.state);
        move |there| state.is_away.store(!there, Ordering::SeqCst)
    }

    /// The names of the keys.
    pub fn keys(&self) -> Vec<String> {
        self.state.keys.lock().unwrap().keys().cloned().collect()
    }

    /// How many requests came since the last time.
    pub fn requests(&self) -> usize {
        self.state.requests.swap(0, Ordering::SeqCst)
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

/// An authority and a certificate of it, for this machine.
fn certificates() -> Result<(X509, X509, PKey<Private>), ErrorStack> {
    let begin = |name: &str, key: &PKey<Private>| -> Result<X509Builder, ErrorStack> {
        let mut subject = X509NameBuilder::new()?;
        subject.append_entry_by_text("CN", name)?;
        let subject = subject.build();
        let mut certificate = X509::builder()?;
        certificate.set_version(2)?;
        let serial = BigNum::from_slice(&rand()?)?.to_asn1_integer()?;
        certificate.set_serial_number(&serial)?;
        certificate.set_subject_name(&subject)?;
        certificate.set_pubkey(key)?;
        let (from, to) = (Asn1Time::from_unix(0)?, Asn1Time::days_from_now(30)?);
        certificate.set_not_before(&from)?;
        certificate.set_not_after(&to)?;
        Ok(certificate)
    };
    let root_key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut root = begin("TEST authority of the fake ESKM", &root_key)?;
    let ca = BasicConstraints::new().critical().ca().build()?;
    root.append_extension(ca)?;
    let mut itself = X509NameBuilder::new()?;
    itself.append_entry_by_text("CN", "TEST authority of the fake ESKM")?;
    root.set_issuer_name(&itself.build())?;
    root.sign(&root_key, MessageDigest::sha256())?;
    let root = root.build();

    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut leaf = begin("TEST fake ESKM", &key)?;
    leaf.set_issuer_name(root.subject_name())?;
    let names = SubjectAlternativeName::new()
        .ip("127.0.0.1")
        .build(&leaf.x509v3_context(Some(&root), None))?;
    leaf.append_extension(names)?;
    leaf.sign(&root_key, MessageDigest::sha256())?;
    Ok((root, leaf.build(), key))
}

fn rand() -> Result<[u8; 8], ErrorStack> {
    let mut bytes = [0; 8];
    openssl::rand::rand_bytes(&mut bytes)?;
    Ok(bytes)
}

/// The head of a request, and its body.
fn request(client: &mut SslStream<TcpStream>) -> std::io::Result<(String, Vec<u8>)> {
    let (mut read, mut byte) = (Vec::new(), [0]);
    while !read.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut byte)?;
        read.push(byte[0]);
    }
    let head = String::from_utf8(read).unwrap();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .map_or(0, |length| length.parse().unwrap());
    let mut body = vec![0; length];
    client.read_exact(&mut body)?;
    Ok((head, body))
}

impl State {
    /// One request, as the plugin asks.
    fn serve(&self, client: &mut SslStream<TcpStream>) -> std::io::Result<()> {
        let (head, body) = request(client)?;
        self.requests.fetch_add(1, Ordering::SeqCst);
        let mut line = head.lines().next().unwrap().split(' ');
        let (method, path) = (line.next().unwrap(), line.next().unwrap());
        let login = encode_block(format!("{USER}:{PASSWORD}").as_bytes());
        let is_known = head
            .lines()
            .any(|line| line == format!("Authorization: Basic {login}"));

        let fault = {
            let mut next = self.fault.lock().unwrap();
            next.take_if(|(of, within, _)| *of == method && path.contains(*within))
        };
        let fault = fault.map(|(.., fault)| fault);
        if fault == Some(Fault::CutBefore) {
            return Ok(());
        }
        let (status, body) = match () {
            () if fault == Some(Fault::Fails) => no(500, "it failed"),
            () if !is_known => no(401, "authentication failed"),
            () if self.is_off.load(Ordering::SeqCst) => no(500, "the operations are disabled"),
            () => self.answer(method, path, &body, fault),
        };
        match fault {
            Some(Fault::CutAfter) => Ok(()),
            Some(Fault::Silence) => {
                // Until the client is tired of it.
                let _ = client.read(&mut [0]);
                Ok(())
            }
            Some(Fault::NotJson) => respond(client, 200, "<html>hello</html>"),
            Some(Fault::TooLarge) => {
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
                while client.write_all(&[b' '; 4096]).is_ok() {}
                Ok(())
            }
            _ => respond(client, status, &body),
        }
    }

    fn answer(&self, method: &str, path: &str, body: &[u8], fault: Option<Fault>) -> Response {
        let Some(path) = path.strip_prefix("/api/v6/") else {
            return no(404, "unsupported operation");
        };
        let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
        match (method, parts.as_slice()) {
            ("GET", ["randgen", size]) => match size.parse() {
                Ok(size @ 1..=4096) => {
                    let mut bytes = vec![0; size];
                    openssl::rand::rand_bytes(&mut bytes).unwrap();
                    (
                        200,
                        json!({"randomNumber": encode_block(&bytes)}).to_string(),
                    )
                }
                _ => no(400, "invalid size"),
            },
            ("POST", ["key"]) => self.create(body, fault),
            ("DELETE", ["key", name]) => {
                let mut keys = self.keys.lock().unwrap();
                match keys.get(*name) {
                    None => no(412, "key not found"),
                    Some(key) if !key.deletable => no(403, "key is not deletable"),
                    Some(_) => {
                        keys.remove(*name);
                        (200, String::new())
                    }
                }
            }
            (_, ["key", name, call @ ..]) => match self.keys.lock().unwrap().get(*name) {
                None => no(412, "key not found"),
                Some(key) => self.about(name, key, (method, call), body, fault),
            },
            _ => no(404, "unsupported operation"),
        }
    }

    fn create(&self, body: &[u8], fault: Option<Fault>) -> Response {
        let Ok(Value::Object(fields)) = serde_json::from_slice(body) else {
            return no(400, "invalid JSON");
        };
        let field = |name: &str| fields.get(name).and_then(Value::as_str);
        let (Some(name), Some(algorithm)) = (field("keyName"), field("algorithm")) else {
            return no(412, "too few parameters");
        };
        let taken = |byte: u8| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte);
        if !name.starts_with(|first: char| first.is_ascii_alphabetic())
            || name.len() > 64
            || !name.bytes().all(taken)
        {
            return no(412, "invalid key name");
        }
        let bits = field("keyLength").and_then(|bits| bits.parse::<u32>().ok());
        let material = match (algorithm, bits, field("keyBytes")) {
            ("AES", Some(bits @ (128 | 192 | 256)), None) => {
                let mut bytes = vec![0; bits as usize / 8];
                openssl::rand::rand_bytes(&mut bytes).unwrap();
                Material::Aes(bytes)
            }
            ("AES", None, Some(hex)) => match BigNum::from_hex_str(hex) {
                Ok(bytes) if [32, 48, 64].contains(&hex.len()) => {
                    Material::Aes(bytes.to_vec_padded(hex.len() as i32 / 2).unwrap())
                }
                _ => return no(412, "invalid or missing key bytes"),
            },
            ("RSA", Some(bits @ (2048 | 3072 | 4096)), None) => {
                Material::Rsa(PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap())
            }
            _ => return no(412, "unsupported key size"),
        };
        let yes = |name| field(name) == Some("yes");
        let key = Key {
            material,
            exportable: yes("exportable") || fault == Some(Fault::MadeToLeave),
            deletable: yes("deletable"),
        };
        let mut keys = self.keys.lock().unwrap();
        if keys.contains_key(name) {
            return no(409, "key already exists");
        }
        keys.insert(name.to_owned(), key);
        match fault {
            Some(Fault::NotSaved) => (200, "done, but it failed to save something".to_owned()),
            _ => (200, "done".to_owned()),
        }
    }

    fn about(
        &self,
        name: &str,
        key: &Key,
        call: (&str, &[&str]),
        body: &[u8],
        fault: Option<Fault>,
    ) -> Response {
        let yes = |is: bool| if is { "Yes" } else { "No" };
        let (algorithm, bits) = match &key.material {
            Material::Aes(bytes) => ("AES", bytes.len() * 8),
            Material::Rsa(pair) => ("RSA", pair.bits() as usize),
        };
        let mut facts = json!({
            "keyName": name,
            "keyOwner": USER,
            "algorithm": algorithm,
            "keyLength": bits,
            "exportable": yes(key.exportable),
            "deletable": yes(key.deletable),
        });
        match (call, &key.material) {
            (("GET", ["info"]), _) => (200, facts.to_string()),
            (("GET", []), _) if !key.exportable => no(403, "key is not exportable"),
            (("GET", []), Material::Aes(bytes)) => {
                let hex: String = bytes.iter().map(|byte| format!("{byte:02X}")).collect();
                facts["keyBytes"] = hex.into();
                (200, facts.to_string())
            }
            (("GET", ["pub"]), Material::Rsa(pair)) => {
                if !key.exportable && !self.gives_public.load(Ordering::SeqCst) {
                    return no(412, "key is not exportable");
                }
                let pem = pair.rsa().unwrap().public_key_to_pem_pkcs1().unwrap();
                let pem = String::from_utf8(pem).unwrap();
                (200, json!({ "publicKey": pem }).to_string())
            }
            (("POST", ["sign"]), Material::Rsa(pair)) => sign(pair, body, fault),
            _ => no(412, "unsupported key for operation"),
        }
    }
}

fn sign(pair: &PKey<Private>, body: &[u8], fault: Option<Fault>) -> Response {
    let Ok(fields) = serde_json::from_slice::<Value>(body) else {
        return no(400, "invalid JSON");
    };
    let (Some(input), Some(algorithm)) = (fields["input"].as_str(), fields["algorithm"].as_str())
    else {
        return no(412, "too few parameters");
    };
    if input.len() > 2048 {
        return no(412, "input is too long");
    }
    let hash = match algorithm {
        "PKCS1_SHA256" | "PSS_SHA256" => MessageDigest::sha256(),
        "PKCS1_SHA512" | "PSS_SHA512" => MessageDigest::sha512(),
        _ => return no(412, "unsupported algorithm or padding"),
    };
    let mut signer = Signer::new(hash, pair).unwrap();
    if algorithm.starts_with("PSS") {
        signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
        signer
            .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
            .unwrap();
    }
    let mut signature = signer
        .sign_oneshot_to_vec(&decode_block(input).unwrap())
        .unwrap();
    if fault == Some(Fault::WrongSignature) {
        signature[7] ^= 1;
    }
    (200, json!({"output": encode_block(&signature)}).to_string())
}

fn respond(client: &mut SslStream<TcpStream>, status: u16, body: &str) -> std::io::Result<()> {
    let length = body.len();
    let head = format!("HTTP/1.1 {status} x\r\nContent-Length: {length}\r\n\r\n");
    client.write_all(&[head.as_bytes(), body.as_bytes()].concat())?;
    let _ = client.shutdown();
    Ok(())
}
