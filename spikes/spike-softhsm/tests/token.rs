//! The PKCS#11 plugin against a real library: the checker of the contract,
//! and what the checker cannot see.
//!
//! Every test here needs a PKCS#11 library with a token, and is ignored
//! without one. The settings of the plugin (the documentation of the
//! package lists them) come in the variable `KMIPKIT_PKCS11_SETTINGS`:
//!
//! ```bash
//! KMIPKIT_PKCS11_SETTINGS='{"library": "/usr/lib/softhsm/libsofthsm2.so",
//!     "token": "kmipkit", "pin": "1234"}' \
//!     cargo test -p spike-softhsm --test token -- --ignored --nocapture --test-threads=1
//! ```
//!
//! One test at a time: a process initializes a PKCS#11 library once. The
//! tests print what they find, in lines that start with `pkcs11:`. They
//! make tokens of their own in the library and do not remove them: run
//! them where the tokens can be thrown away, as the job of continuous
//! integration does.

use std::env;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::{Slot, TokenInfo};
use cryptoki::types::{AuthPin, Ulong};
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute as Kmip, CryptographicParameters};
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, PaddingMethod,
};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Config, Context, CreateKey, Crypt, Direction,
    ErrorKind, Health, KeyClass, KeySpec, ObjectId, Plugin, RequestId,
};
use kmipkit_plugin_check::check;
use spike_softhsm::SoftHsmPlugin;

fn settings() -> serde_json::Value {
    let text = env::var("KMIPKIT_PKCS11_SETTINGS")
        .expect("KMIPKIT_PKCS11_SETTINGS has the settings of the plugin");
    serde_json::from_str(&text).expect("KMIPKIT_PKCS11_SETTINGS is JSON")
}

fn config(settings: &serde_json::Value) -> Config {
    Config::new(settings.to_string())
}

fn open(settings: &serde_json::Value) -> Box<dyn Backend> {
    SoftHsmPlugin.open(&config(settings)).unwrap()
}

fn now() -> u128 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_nanos()
}

fn ctx() -> Context<'static> {
    let request = RequestId(now().to_be_bytes());
    Context::new(request, Instant::now() + Duration::from_secs(30))
}

/// An identifier nobody used.
fn id(what: &str) -> ObjectId {
    ObjectId(format!("spike-softhsm-test-{what}-{:x}", now()))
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

fn kind<T>(answer: Result<T, BackendError>) -> Option<ErrorKind> {
    answer.err().map(|error| error.kind)
}

/// What a call answered, in a line.
fn said<T>(answer: &Result<T, BackendError>) -> String {
    match answer {
        Ok(_) => "done".to_owned(),
        Err(error) => error.to_string(),
    }
}

// --- The library without the plugin -------------------------------------------

/// The library, used directly. A process initializes it once: no backend
/// is open while one of these lives, and a session of it is dropped before
/// it is.
struct Direct(Pkcs11);

impl Direct {
    fn new(settings: &serde_json::Value) -> Direct {
        let pkcs11 = Pkcs11::new(settings["library"].as_str().unwrap()).unwrap();
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .unwrap();
        Direct(pkcs11)
    }

    fn tokens(&self) -> Vec<(Slot, TokenInfo)> {
        let slots = self.0.get_slots_with_token().unwrap();
        slots
            .into_iter()
            .map(|slot| (slot, self.0.get_token_info(slot).unwrap()))
            .collect()
    }

    /// Where each token is, for a person to read.
    fn places(&self) -> Vec<String> {
        let place = |(slot, token): &(Slot, TokenInfo)| {
            let state = if token.token_initialized() {
                ""
            } else {
                ", not initialized"
            };
            format!(
                "slot {} has {:?}, serial {}{state}",
                slot.id(),
                token.label(),
                token.serial_number()
            )
        };
        self.tokens().iter().map(place).collect()
    }

    fn slot(&self, label: &str) -> Slot {
        let has = |(_, token): &(Slot, TokenInfo)| token.label() == label;
        self.tokens().into_iter().find(has).unwrap().0
    }

    /// A session of the user of the token of the settings.
    fn user(&self, settings: &serde_json::Value) -> Session {
        let slot = self.slot(settings["token"].as_str().unwrap());
        let session = self.0.open_rw_session(slot).unwrap();
        let pin = AuthPin::from(settings["pin"].as_str().unwrap().to_owned());
        session.login(UserType::User, Some(&pin)).unwrap();
        session
    }
}

impl Drop for Direct {
    fn drop(&mut self) {
        let _ = self.0.clone().finalize();
    }
}

/// An AES key made without the plugin, with these attributes besides.
fn make(session: &Session, label: &[u8], id: &[u8], more: &[Attribute]) -> ObjectHandle {
    let mut template = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Label(label.to_vec()),
        Attribute::Id(id.to_vec()),
        Attribute::ValueLen(Ulong::try_from(32_usize).unwrap()),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Encrypt(true),
        Attribute::Decrypt(true),
    ];
    template.extend_from_slice(more);
    session
        .generate_key(&Mechanism::AesKeyGen, &template)
        .unwrap()
}

/// A new token in the library, with this PIN for its user. Gives its label.
fn new_token(settings: &serde_json::Value, pin: &str) -> String {
    let label = format!("kmipkit-{:x}", now() & 0xFFFF_FFFF);
    let officer = AuthPin::from("the-officer-of-the-test".to_owned());
    let direct = Direct::new(settings);
    let free = direct
        .tokens()
        .into_iter()
        .find(|(_, token)| !token.token_initialized())
        .expect("the library shows no token that is not initialized")
        .0;
    direct.0.init_token(free, &officer, &label).unwrap();
    println!(
        "pkcs11: after C_InitToken, in the same C_Initialize: {:?}",
        direct.places()
    );
    drop(direct);

    // The library may move the token when it is initialized again.
    let direct = Direct::new(settings);
    let session = direct.0.open_rw_session(direct.slot(&label)).unwrap();
    session.login(UserType::So, Some(&officer)).unwrap();
    session.init_pin(&AuthPin::from(pin.to_owned())).unwrap();
    label
}

// --- The checker --------------------------------------------------------------

#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn the_token_passes_the_checker() {
    let report = check(&SoftHsmPlugin, &config(&settings()));
    println!("{report}");
    assert!(report.passed(), "{report}");
}

// --- What the checker cannot see ----------------------------------------------

/// A reference holds no slot. The library numbers its slots again when a
/// token is made: the key must still be found.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn a_reference_is_good_after_another_token_is_made() {
    let settings = settings();
    let backend = open(&settings);
    let name = id("second-token");
    let created = backend.create_key(&ctx(), &aes(&name, false)).unwrap();
    println!("pkcs11: a reference has {} bytes", created.key.0.len());
    drop(backend);

    let direct = Direct::new(&settings);
    println!("pkcs11: before another token: {:?}", direct.places());
    drop(direct);
    new_token(&settings, "1234");
    let direct = Direct::new(&settings);
    println!(
        "pkcs11: after another token, in a new C_Initialize: {:?}",
        direct.places()
    );
    drop(direct);

    let backend = open(&settings);
    let facts = backend.describe_key(&ctx(), &name, &created.key).unwrap();
    assert_eq!(facts, created.facts);
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

/// A key that never leaves: what the plugin says of it, and what the token
/// says.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn a_key_that_never_leaves_and_one_that_may() {
    let settings = settings();
    let backend = open(&settings);

    let stays = id("stays");
    let created = backend.create_key(&ctx(), &aes(&stays, false)).unwrap();
    println!(
        "pkcs11: a key asked for with extractable: false: {:?}",
        created.facts
    );
    assert!(!created.facts.extractable);
    assert!(created.facts.digests.is_empty());
    let export = backend.export_key(&ctx(), &stays, &created.key);
    println!("pkcs11:   export_key: {}", said(&export));
    assert_eq!(kind(export), Some(ErrorKind::NotExtractable));

    let leaves = id("leaves");
    let free = backend.create_key(&ctx(), &aes(&leaves, true)).unwrap();
    assert!(free.facts.extractable);
    let material = backend.export_key(&ctx(), &leaves, &free.key).unwrap();
    println!(
        "pkcs11: a key asked for with extractable: true gives {} bytes",
        material.bytes.len()
    );
    assert_eq!(material.bytes.len(), 32);
    backend.destroy_key(&ctx(), &leaves, &free.key).unwrap();
    drop(backend);

    // What the token itself says of the key that stays.
    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    let label = Attribute::Label(stays.0.clone().into_bytes());
    let [handle] = session.find_objects(&[label]).unwrap()[..] else {
        panic!("the key is not in the token once");
    };
    let read = [
        AttributeType::Sensitive,
        AttributeType::Extractable,
        AttributeType::AlwaysSensitive,
        AttributeType::NeverExtractable,
        AttributeType::Local,
        AttributeType::Private,
        AttributeType::Modifiable,
        AttributeType::Destroyable,
        AttributeType::Copyable,
        AttributeType::CheckValue,
        AttributeType::Id,
    ];
    for attribute in session.get_attributes(handle, &read).unwrap() {
        println!("pkcs11:   the token says {attribute:?}");
    }
    let value = session.get_attributes(handle, &[AttributeType::Value]);
    println!("pkcs11:   asked for CKA_VALUE, the token says {value:?}");
    let token = direct
        .0
        .get_token_info(direct.slot(settings["token"].as_str().unwrap()));
    let token = token.unwrap();
    println!(
        "pkcs11: the token takes {:?} sessions, {:?} of them to write",
        token.max_session_count(),
        token.max_rw_session_count()
    );
    session.destroy_object(handle).unwrap();
}

/// The identifier of an object is the label of its key, in clear text.
/// PKCS#11 keeps neither a label nor a `CKA_ID` unique.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn where_the_identifier_is_written() {
    let settings = settings();

    // How long an identifier may be.
    let backend = open(&settings);
    for length in [255, 4096, 70_000] {
        let long = ObjectId(format!("{:x}-{}", now(), "i".repeat(length)));
        let created = backend.create_key(&ctx(), &aes(&long, false));
        println!(
            "pkcs11: an identifier of {length} bytes and more: {}",
            said(&created)
        );
        if let Ok(created) = created {
            let found = backend.find_key(&ctx(), &long).unwrap();
            println!("pkcs11:   find_key finds {} keys by it", found.len());
            assert_eq!(found.len(), 1);
            assert_eq!(found[0].id.as_ref(), Some(&long));
            backend.destroy_key(&ctx(), &long, &created.key).unwrap();
        }
    }
    drop(backend);

    // Two keys with one label, two with one CKA_ID, and a label that is
    // not text: made without the plugin, as another program would.
    let (twice, same_id) = (id("twice"), id("same-id"));
    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    let stamp = now().to_be_bytes();
    let cka_id = |last: u8| [&stamp[..], &[last]].concat();
    let mut made = vec![
        make(&session, twice.0.as_bytes(), &cka_id(1), &[]),
        make(&session, twice.0.as_bytes(), &cka_id(2), &[]),
        make(&session, same_id.0.as_bytes(), &cka_id(3), &[]),
        make(&session, b"another label", &cka_id(3), &[]),
        make(&session, &[0xFF, 0xFE, 0xFD], &cka_id(4), &[]),
    ];
    println!("pkcs11: the token keeps two keys with one label, and two with one CKA_ID");
    drop(session);

    // What somebody with no PIN sees of the keys.
    let slot = direct.slot(settings["token"].as_str().unwrap());
    let public = direct.0.open_ro_session(slot).unwrap();
    let keys = [Attribute::Class(ObjectClass::SECRET_KEY)];
    println!(
        "pkcs11: a session that did not log in sees {} secret keys",
        public.find_objects(&keys).unwrap().len()
    );
    drop(public);
    drop(direct);

    let backend = open(&settings);
    let found = backend.find_key(&ctx(), &twice).unwrap();
    println!(
        "pkcs11: find_key by a label two keys have answers {} keys",
        found.len()
    );
    assert_eq!(found.len(), 2);
    let repeat = backend.create_key(&ctx(), &aes(&twice, false));
    assert_eq!(kind(repeat), Some(ErrorKind::AlreadyExists));

    let found = backend.find_key(&ctx(), &same_id).unwrap();
    assert_eq!(found.len(), 1);
    let described = backend.describe_key(&ctx(), &same_id, &found[0].key);
    println!(
        "pkcs11: describe_key by a reference whose CKA_ID two keys have: {}",
        said(&described)
    );
    assert!(described.is_err());

    let mut listed = Vec::new();
    let mut after = None;
    loop {
        let page = backend.list_keys(&ctx(), after.as_ref(), 100).unwrap();
        listed.extend(page.keys);
        match page.next {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    let of = |last: u8| {
        let name = format!("CKA_ID {}", hex(&cka_id(last)));
        let has = |found: &&kmipkit_plugin::Found| found.facts.backend_id.as_ref() == Some(&name);
        listed.iter().filter(has).collect::<Vec<_>>()
    };
    println!(
        "pkcs11: list_keys shows the two keys with one CKA_ID {} times, and the key whose \
         label is not text with the identifier {:?}",
        of(3).len(),
        of(4).first().map(|found| &found.id)
    );
    assert_eq!(of(4).len(), 1);
    assert_eq!(of(4)[0].id, None);
    drop(backend);

    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    // The handles are of another session: the keys are looked for again.
    made.clear();
    for last in 1..=4 {
        made.extend(
            session
                .find_objects(&[Attribute::Id(cka_id(last))])
                .unwrap(),
        );
    }
    assert_eq!(made.len(), 5);
    for handle in made {
        session.destroy_object(handle).unwrap();
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The uses of a key are attributes of the token, and the token applies
/// them. A key that cannot be changed, and one that cannot be destroyed.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn the_uses_of_a_key_and_a_token_that_says_no() {
    let settings = settings();
    let backend = open(&settings);
    let name = id("uses");
    let created = backend.create_key(&ctx(), &aes(&name, false)).unwrap();
    let key = &created.key;
    let gcm = CryptographicParameters::new()
        .cryptographic_algorithm(CryptographicAlgorithm::Aes)
        .block_cipher_mode(BlockCipherMode::Gcm);
    let encrypted = backend
        .crypt(
            &ctx(),
            &name,
            key,
            &Crypt::new(Direction::Encrypt, &gcm, b"the data"),
        )
        .unwrap();
    let mut decrypt = Crypt::new(Direction::Decrypt, &gcm, &encrypted.data);
    decrypt.iv = encrypted.iv.as_deref();
    decrypt.tag = encrypted.tag.as_deref();

    let set = |mask| {
        let change = AttributeChange::new(vec![Kmip::CryptographicUsageMask(mask)], Vec::new());
        backend.set_attributes(&ctx(), &name, key, &change)
    };
    set(CryptographicUsageMask::ENCRYPT).unwrap();
    let refused = backend.crypt(&ctx(), &name, key, &decrypt);
    println!(
        "pkcs11: decrypting with a key whose uses lost Decrypt: {}",
        said(&refused)
    );
    assert_eq!(kind(refused), Some(ErrorKind::Denied));

    let wider = set(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT);
    println!("pkcs11: giving Decrypt back to the key: {}", said(&wider));
    if wider.is_ok() {
        let decrypted = backend.crypt(&ctx(), &name, key, &decrypt).unwrap();
        assert_eq!(&decrypted.data[..], b"the data");
    }
    let no_place = set(CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::SIGN);
    assert_eq!(kind(no_place), Some(ErrorKind::UnsupportedParameters));
    let sign = aes(&id("sign"), false);
    let sign = CreateKey::new(sign.id, sign.spec, CryptographicUsageMask::SIGN, false);
    assert_eq!(
        kind(backend.create_key(&ctx(), &sign)),
        Some(ErrorKind::UnsupportedParameters)
    );
    backend.destroy_key(&ctx(), &name, key).unwrap();
    drop(backend);

    // Made without the plugin: a key that cannot be changed, and one that
    // cannot be destroyed.
    let (fixed, stays) = (id("fixed"), id("cannot-be-destroyed"));
    let direct = Direct::new(&settings);
    let session = direct.user(&settings);
    let stamp = now().to_be_bytes();
    make(
        &session,
        fixed.0.as_bytes(),
        &stamp,
        &[Attribute::Modifiable(false)],
    );
    let stamp = now().to_be_bytes();
    let template = [
        Attribute::Token(true),
        Attribute::Label(stays.0.clone().into_bytes()),
        Attribute::Id(stamp.to_vec()),
        Attribute::ValueLen(Ulong::try_from(32_usize).unwrap()),
        Attribute::Destroyable(false),
    ];
    let made = session.generate_key(&Mechanism::AesKeyGen, &template);
    println!(
        "pkcs11: making a key with CKA_DESTROYABLE false: {}",
        made.as_ref()
            .map_or_else(ToString::to_string, |_| "done".to_owned())
    );
    drop(session);
    drop(direct);

    let backend = open(&settings);
    let [found] = &backend.find_key(&ctx(), &fixed).unwrap()[..] else {
        panic!("the key that cannot be changed is not found once");
    };
    let change = AttributeChange::new(
        vec![Kmip::CryptographicUsageMask(
            CryptographicUsageMask::ENCRYPT,
        )],
        Vec::new(),
    );
    let refused = backend.set_attributes(&ctx(), &fixed, &found.key, &change);
    println!(
        "pkcs11: changing the uses of a key with CKA_MODIFIABLE false: {}",
        said(&refused)
    );
    assert_eq!(kind(refused), Some(ErrorKind::Denied));
    let facts = backend.describe_key(&ctx(), &fixed, &found.key).unwrap();
    assert_eq!(facts, found.facts);
    backend.destroy_key(&ctx(), &fixed, &found.key).unwrap();

    if made.is_ok() {
        let [found] = &backend.find_key(&ctx(), &stays).unwrap()[..] else {
            panic!("the key that cannot be destroyed is not found once");
        };
        let refused = backend.destroy_key(&ctx(), &stays, &found.key);
        println!(
            "pkcs11: destroying a key with CKA_DESTROYABLE false: {}",
            said(&refused)
        );
        let still = backend.describe_key(&ctx(), &stays, &found.key);
        println!("pkcs11:   and then describe_key: {}", said(&still));
        // What an error promises: nothing changed, or the key is gone.
        assert_eq!(refused.is_err(), still.is_ok());
    }
}

/// A login is of the whole process. Without it the token hides its keys and
/// gives no error: the plugin must not say that a key is gone.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn a_login_that_is_lost() {
    let settings = settings();
    let backend = open(&settings);
    let name = id("login");
    let created = backend.create_key(&ctx(), &aes(&name, false)).unwrap();

    // Another part of the process, with the same library: the plugin
    // initialized it already.
    let other = Pkcs11::new(settings["library"].as_str().unwrap()).unwrap();
    let has = |slot: &Slot| {
        let token = other.get_token_info(*slot).unwrap();
        token.label() == settings["token"].as_str().unwrap()
    };
    let slot = other.get_slots_with_token().unwrap().into_iter().find(has);
    let session = other.open_rw_session(slot.unwrap()).unwrap();
    let hidden = [Attribute::Label(name.0.clone().into_bytes())];
    println!(
        "pkcs11: logged in, another session of the process finds {} keys with the label",
        session.find_objects(&hidden).unwrap().len()
    );
    session.logout().unwrap();
    println!(
        "pkcs11: logged out, it finds {}, and the token gives no error",
        session.find_objects(&hidden).unwrap().len()
    );

    let described = backend.describe_key(&ctx(), &name, &created.key);
    println!(
        "pkcs11: describe_key after the login was lost: {}",
        said(&described)
    );
    assert_eq!(kind(described), Some(ErrorKind::Unavailable));
    assert_eq!(
        kind(backend.find_key(&ctx(), &name)),
        Some(ErrorKind::Unavailable)
    );
    let again = backend.create_key(&ctx(), &aes(&name, false));
    assert_eq!(kind(again), Some(ErrorKind::Unavailable));
    let health = backend.health(Instant::now() + Duration::from_secs(5));
    println!("pkcs11: health after the login was lost: {health:?}");
    assert!(matches!(health, Health::Down(_)));

    let pin = AuthPin::from(settings["pin"].as_str().unwrap().to_owned());
    session.login(UserType::User, Some(&pin)).unwrap();
    let facts = backend.describe_key(&ctx(), &name, &created.key).unwrap();
    assert_eq!(facts, created.facts);
    assert_eq!(backend.find_key(&ctx(), &name).unwrap().len(), 1);
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
    drop(session);
}

/// PKCS#11 2.40 takes the IV from the caller. And what the token says to a
/// tag that does not verify.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn who_makes_the_iv_and_a_tag_that_is_wrong() {
    let settings = settings();
    let backend = open(&settings);
    let name = id("iv");
    let created = backend.create_key(&ctx(), &aes(&name, false)).unwrap();
    let crypt = |request: &Crypt<'_>| backend.crypt(&ctx(), &name, &created.key, request);
    let plaintext = b"sixteen bytes, and then some more";

    let aes =
        || CryptographicParameters::new().cryptographic_algorithm(CryptographicAlgorithm::Aes);
    let gcm = aes().block_cipher_mode(BlockCipherMode::Gcm);
    let cbc = aes()
        .block_cipher_mode(BlockCipherMode::Cbc)
        .padding_method(PaddingMethod::Pkcs5);
    for (name, parameters, bytes) in [("AES-GCM", &gcm, 12), ("AES-CBC", &cbc, 16)] {
        let encrypted = crypt(&Crypt::new(Direction::Encrypt, parameters, plaintext)).unwrap();
        let iv = encrypted
            .iv
            .as_deref()
            .expect("the plugin says the IV it chose");
        println!(
            "pkcs11: {name} with no IV: the answer has an IV of {} bytes and a tag of {:?}",
            iv.len(),
            encrypted.tag.as_ref().map(Vec::len)
        );
        assert_eq!(iv.len(), bytes);
        let mut decrypt = Crypt::new(Direction::Decrypt, parameters, &encrypted.data);
        decrypt.iv = Some(iv);
        decrypt.tag = encrypted.tag.as_deref();
        assert_eq!(&crypt(&decrypt).unwrap().data[..], plaintext);

        let Some(tag) = &encrypted.tag else {
            // No tag: the padding is what can be wrong.
            let mut cut = Crypt::new(Direction::Decrypt, parameters, &encrypted.data[..16]);
            cut.iv = Some(iv);
            let refused = crypt(&cut);
            println!("pkcs11: {name}, a ciphertext cut short: {}", said(&refused));
            assert_eq!(kind(refused), Some(ErrorKind::CryptoFailure));
            continue;
        };
        let mut wrong = tag.clone();
        wrong[0] ^= 1;
        decrypt.tag = Some(&wrong);
        let refused = crypt(&decrypt);
        println!(
            "pkcs11: {name}, a tag that does not verify: {}",
            said(&refused)
        );
        assert_eq!(kind(refused), Some(ErrorKind::CryptoFailure));
    }
    backend.destroy_key(&ctx(), &name, &created.key).unwrap();
}

/// Settings the token refuses, and a wrong PIN tried many times: on a token
/// of the test, so that the one of the settings is not locked.
#[test]
#[ignore = "needs a PKCS#11 token: its settings in KMIPKIT_PKCS11_SETTINGS"]
fn settings_the_token_refuses() {
    let settings = settings();
    let refused = |settings: &serde_json::Value| {
        let error = SoftHsmPlugin.open(&config(settings)).err();
        error.expect("the plugin opened with settings that are wrong")
    };

    let mut nowhere = settings.clone();
    nowhere["token"] = "no token has this label".into();
    let error = refused(&nowhere);
    println!("pkcs11: a token that is not there: {error}");
    assert_eq!(error.kind, ErrorKind::BadSettings);

    let mut scratch = settings.clone();
    scratch["token"] = new_token(&settings, "the-right-pin").into();
    scratch["pin"] = "a-wrong-pin".into();
    for attempt in 1..=12 {
        let error = refused(&scratch);
        if attempt == 1 || attempt == 12 {
            println!("pkcs11: a wrong PIN, attempt {attempt}: {error}");
        }
        assert_eq!(error.kind, ErrorKind::BadSettings);
        assert!(!error.detail.contains("a-wrong-pin"), "{error}");
    }
    let direct = Direct::new(&settings);
    let slot = direct.slot(scratch["token"].as_str().unwrap());
    let token = direct.0.get_token_info(slot).unwrap();
    println!(
        "pkcs11: after 12 wrong PINs the token says: count low {}, final try {}, locked {}",
        token.user_pin_count_low(),
        token.user_pin_final_try(),
        token.user_pin_locked()
    );
    drop(direct);
    scratch["pin"] = "the-right-pin".into();
    match SoftHsmPlugin.open(&config(&scratch)) {
        Ok(_) => println!("pkcs11: and the right PIN still opens it"),
        Err(error) => println!("pkcs11: and the right PIN no longer opens it: {error}"),
    }

    // The token of the settings is as it was.
    drop(open(&settings));
}
