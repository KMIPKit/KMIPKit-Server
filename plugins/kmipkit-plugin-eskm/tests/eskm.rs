//! The plugin against a fake ESKM that fails on purpose: what the checker of
//! the contract (`tests/checker.rs`) cannot see. For a real one there is
//! `kmipkit-server check-plugin` (`docs/plugin-eskm.md`).

mod fake;

use std::net::TcpListener;
use std::time::{Duration, Instant};

use fake::{Fake, Fault, PASSWORD};
use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm as Algorithm, CryptographicUsageMask as Usage, HashingAlgorithm as Hash,
    MaskGenerator, PaddingMethod,
};
use kmipkit_plugin::{
    Backend, BackendError, Config, Context, CreateKey, Destroyed, ErrorKind, Health, ImportKey,
    KeyClass, KeySpec, Material, ObjectId, Plugin, RequestId, Sign, Step, ToSign, Verify,
};
use kmipkit_plugin_check::check;
use kmipkit_plugin_eskm::EskmPlugin;
use serde_json::Value;

fn config(settings: &Value) -> Config {
    Config::new(settings.to_string())
}

fn open(fake: &Fake) -> Box<dyn Backend> {
    EskmPlugin.open(&config(&fake.settings())).unwrap()
}

fn ctx() -> Context<'static> {
    within(Duration::from_secs(30))
}

fn within(limit: Duration) -> Context<'static> {
    Context::new(RequestId([7; 16]), Instant::now() + limit)
}

fn id(name: &str) -> ObjectId {
    ObjectId(name.to_owned())
}

fn aes(name: &str, extractable: bool) -> CreateKey {
    let spec = KeySpec::new(KeyClass::Symmetric, Some(Algorithm::Aes.into()), 256);
    CreateKey::new(id(name), spec, Usage::ENCRYPT, extractable)
}

fn pair(name: &str, bits: u32, extractable: bool) -> CreateKey {
    let spec = KeySpec::new(KeyClass::Private, Some(Algorithm::Rsa.into()), bits);
    CreateKey::new(id(name), spec, Usage::SIGN, extractable)
}

fn how(padding: PaddingMethod, hash: Hash, salt: i32) -> CryptographicParameters {
    let mut how = CryptographicParameters::new()
        .cryptographic_algorithm(Algorithm::Rsa)
        .hashing_algorithm(hash)
        .padding_method(padding);
    if padding == PaddingMethod::Pss {
        how.mask_generator = Some(MaskGenerator::Mgf1.into());
        how.mask_generator_hashing_algorithm = Some(hash.into());
        how.salt_length = Some(salt);
    }
    how
}

fn kind<T>(answer: Result<T, BackendError>) -> Option<ErrorKind> {
    answer.err().map(|error| error.kind)
}

// --- The checker ---------------------------------------------------------------

/// An ESKM that gives the public key of a pair that must not leave, against
/// its reference, makes the pair of the checker. The checker then asks to
/// sign a digest, which this interface cannot do. The rest is well.
#[test]
fn with_more_than_the_reference_only_the_digest_of_a_signature_is_missing() {
    let fake = Fake::start();
    fake.gives_public(true);
    let report = check(&EskmPlugin, &config(&fake.settings())).to_string();
    println!("{report}");
    assert!(report.contains(" 1 failed"), "{report}");
    assert!(report.contains("sign, a digest, with RSA PKCS#1 v1.5"));
}

// --- Keys ------------------------------------------------------------------------

#[test]
fn a_key_that_is_brought_leaves_the_same_or_does_not_leave() {
    let fake = Fake::start();
    let eskm = open(&fake);
    for (bits, extractable) in [(128, true), (192, true), (256, true), (256, false)] {
        let name = id(&format!("0-{bits}-{extractable}"));
        let spec = KeySpec::new(KeyClass::Symmetric, Some(Algorithm::Aes.into()), bits);
        let bytes: Vec<u8> = (0..bits / 8).map(|byte| byte as u8).collect();
        let material = Material::clear(KeyClass::Symmetric, bytes.clone());
        let request = ImportKey::new(name.clone(), spec, Usage::ENCRYPT, extractable, material);
        let made = eskm.import_key(&ctx(), &request).unwrap();
        assert_eq!(made.facts.extractable, extractable);
        assert_eq!(
            made.facts.backend_id,
            Some(format!("kmipkit-0-{bits}-{extractable}"))
        );
        let left = eskm.export_key(&ctx(), &name, &made.key);
        match extractable {
            true => assert_eq!(*left.unwrap().bytes, bytes),
            false => assert_eq!(kind(left), Some(ErrorKind::NotExtractable)),
        }
        // The reference is of this object and of no other.
        let other = eskm.destroy_key(&ctx(), &id("other"), &made.key);
        assert_eq!(kind(other), Some(ErrorKind::Denied));
    }
}

#[test]
fn a_pair_that_may_leave_signs_in_every_way_the_eskm_has() {
    let fake = Fake::start();
    let eskm = open(&fake);
    for bits in [2048, 3072, 4096] {
        let request = pair(&format!("pair-{bits}"), bits, true);
        let made = eskm.create_key_pair(&ctx(), &request).unwrap();
        let described = eskm.describe_key(&ctx(), &request.id, &made.key).unwrap();
        assert_eq!(described, made.facts);
        let public = made.facts.public_key.unwrap();
        let data = [0x5A; 1536];
        for (padding, hash, salt) in [
            (PaddingMethod::Pkcs1V1_5, Hash::Sha256, 0),
            (PaddingMethod::Pkcs1V1_5, Hash::Sha512, 0),
            (PaddingMethod::Pss, Hash::Sha256, 32),
            (PaddingMethod::Pss, Hash::Sha512, 64),
        ] {
            let how = how(padding, hash, salt);
            let request_to_sign = Sign::new(&how, ToSign::Data(&data));
            let signed = eskm.sign(&ctx(), &request.id, &made.key, &request_to_sign);
            let signature = signed.unwrap().signature.unwrap();
            let verify = |data| {
                let request = Verify::new(&public, &how, ToSign::Data(data), &signature);
                eskm.verify(&ctx(), &request).unwrap().valid
            };
            assert_eq!(verify(&data[..]), Some(true));
            assert_eq!(verify(&data[1..]), Some(false));
        }
        // It is one that may leave, and this plugin does not take it out.
        let left = eskm.export_key(&ctx(), &request.id, &made.key);
        assert!(left.is_err());
    }
}

#[test]
fn a_pair_that_must_not_leave_is_whole_or_is_not_left() {
    let fake = Fake::start();
    let eskm = open(&fake);
    let request = pair("stays", 2048, false);
    let refused = eskm.create_key_pair(&ctx(), &request).unwrap_err();
    assert_eq!(refused.kind, ErrorKind::UnsupportedParameters);
    assert!(refused.detail.contains("Extractable"), "{refused}");
    assert_eq!(fake.keys(), [""; 0]);

    // It could not be deleted: the server looks for it, finds it without its
    // public key, and destroys it.
    fake.fail("DELETE", "key", Fault::CutBefore);
    let unknown = eskm.create_key_pair(&ctx(), &request);
    assert_eq!(kind(unknown), Some(ErrorKind::OutcomeUnknown));
    let found = eskm.find_key(&ctx(), &request.id).unwrap();
    assert_eq!((found.len(), &found[0].facts.public_key), (1, &None));
    eskm.destroy_key(&ctx(), &request.id, &found[0].key)
        .unwrap();
    assert_eq!(fake.keys(), [""; 0]);

    fake.gives_public(true);
    let made = eskm.create_key_pair(&ctx(), &request).unwrap();
    assert!(!made.facts.extractable && made.facts.public_key.is_some());
}

#[test]
fn a_key_that_is_not_what_was_asked_for_is_not_left() {
    let fake = Fake::start();
    let eskm = open(&fake);
    for fault in [Fault::NotSaved, Fault::MadeToLeave] {
        fake.fail("POST", "key", fault);
        let refused = eskm.create_key(&ctx(), &aes("other", false));
        assert_eq!(
            kind(refused),
            Some(ErrorKind::UnsupportedParameters),
            "{fault:?}"
        );
        assert_eq!(fake.keys(), [""; 0], "{fault:?}");
    }
    eskm.create_key(&ctx(), &aes("one", false)).unwrap();
    let again = eskm.create_key(&ctx(), &aes("one", false));
    assert_eq!(kind(again), Some(ErrorKind::AlreadyExists));
    assert_eq!(fake.keys(), ["kmipkit-one"]);
}

#[test]
fn what_the_eskm_cannot_sign_is_not_asked_and_a_wrong_signature_is_not_given() {
    let fake = Fake::start();
    let eskm = open(&fake);
    let request = pair("signs", 2048, true);
    let key = eskm.create_key_pair(&ctx(), &request).unwrap().key;
    let sha256 = how(PaddingMethod::Pkcs1V1_5, Hash::Sha256, 0);
    let sign = |how: &CryptographicParameters, input: ToSign<'_>, step| {
        let mut to_sign = Sign::new(how, input);
        to_sign.step = step;
        kind(eskm.sign(&ctx(), &request.id, &key, &to_sign))
    };
    fake.requests();
    let sha384 = how(PaddingMethod::Pkcs1V1_5, Hash::Sha384, 0);
    let unsupported = Some(ErrorKind::UnsupportedParameters);
    let data = ToSign::Data(b"data");
    assert_eq!(sign(&sha384, data, Step::Whole), unsupported);
    assert_eq!(sign(&sha256, data, Step::Begin), unsupported);
    assert_eq!(
        sign(&sha256, ToSign::Digest(&[1; 32]), Step::Whole),
        unsupported
    );
    let short = sign(&sha256, ToSign::Digest(&[1; 20]), Step::Whole);
    assert_eq!(short, Some(ErrorKind::BadParameters));
    let long = sign(&sha256, ToSign::Data(&[1; 1537]), Step::Whole);
    assert_eq!(long, Some(ErrorKind::NoSpace));
    assert_eq!(fake.requests(), 0);

    // The salt is the ESKM's to choose: that of another length is not given.
    let salt = how(PaddingMethod::Pss, Hash::Sha256, 20);
    assert_eq!(sign(&salt, data, Step::Whole), unsupported);
    assert_eq!(sign(&sha256, data, Step::Whole), None);
    fake.fail("POST", "sign", Fault::WrongSignature);
    assert_eq!(sign(&sha256, data, Step::Whole), unsupported);
}

// --- When something goes wrong ------------------------------------------------------

#[test]
fn it_does_not_open_with_an_eskm_it_does_not_trust_or_that_does_not_know_it() {
    let (fake, other) = (Fake::start(), Fake::start());
    let refused = |settings: &Value| {
        let refused = EskmPlugin.open(&config(settings)).err().unwrap();
        assert!(!refused.detail.contains(PASSWORD), "{refused}");
        (refused.kind, refused.detail)
    };
    let with = |name: &str, value: Value| {
        let mut settings = fake.settings();
        settings[name] = value;
        settings
    };
    // An authority that did not sign its certificate, and a name that is
    // not in it: nothing was sent.
    let authority = refused(&with(
        "server_ca_file",
        other.settings()["server_ca_file"].clone(),
    ));
    assert_eq!(authority.0, ErrorKind::BadSettings, "{}", authority.1);
    let name = refused(&with("server_name", "eskm.example.com".into()));
    assert_eq!(name.0, ErrorKind::BadSettings, "{}", name.1);
    assert_eq!(fake.requests(), 0);

    let user = refused(&with("user", "somebody".into()));
    assert_eq!(user.0, ErrorKind::BadSettings, "{}", user.1);
    // Asked once: an ESKM may lock the user after some.
    assert_eq!(fake.requests(), 1);

    fake.is_off(true);
    let off = refused(&fake.settings());
    assert_eq!(off.0, ErrorKind::BadSettings, "{}", off.1);
    fake.is_off(false);
    fake.fail("GET", "randgen", Fault::NotJson);
    assert_eq!(refused(&fake.settings()).0, ErrorKind::BadSettings);

    // A matter of time, and not of the settings.
    fake.switch()(false);
    let away = refused(&fake.settings());
    assert_eq!(away.0, ErrorKind::Unavailable, "{}", away.1);
    let nobody = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = nobody.local_addr().unwrap().port();
    drop(nobody);
    let away = refused(&with("port", port.into()));
    assert_eq!(away.0, ErrorKind::Unavailable, "{}", away.1);
}

#[test]
fn a_change_whose_answer_is_lost_is_an_outcome_nobody_knows() {
    let fake = Fake::start();
    let eskm = open(&fake);
    let unknown = Some(ErrorKind::OutcomeUnknown);
    for (number, (fault, is_made)) in [
        (Fault::CutBefore, false),
        (Fault::CutAfter, true),
        (Fault::TooLarge, true),
        (Fault::Fails, false),
    ]
    .into_iter()
    .enumerate()
    {
        let request = aes(&format!("lost-{number}"), false);
        fake.fail("POST", "key", fault);
        let created = eskm.create_key(&ctx(), &request);
        assert_eq!(kind(created), unknown, "{fault:?}");
        let found = eskm.find_key(&ctx(), &request.id).unwrap();
        assert_eq!(found.len(), usize::from(is_made), "{fault:?}");
        for found in found {
            fake.fail("DELETE", "key", fault);
            let destroyed = eskm.destroy_key(&ctx(), &request.id, &found.key);
            assert_eq!(kind(destroyed), unknown, "{fault:?}");
            // As the server does: again, and it is no error.
            let again = eskm.destroy_key(&ctx(), &request.id, &found.key);
            assert_eq!(again, Ok(Destroyed::Now));
        }
    }
    // Made, and then nobody could look at it.
    for fault in [Fault::CutBefore, Fault::NotJson] {
        let request = aes(&format!("not-seen-{fault:?}"), false);
        fake.fail("GET", "info", fault);
        assert_eq!(kind(eskm.create_key(&ctx(), &request)), unknown);
        assert_eq!(eskm.find_key(&ctx(), &request.id).unwrap().len(), 1);
    }

    // With nobody there nothing was sent.
    let switch = fake.switch();
    switch(false);
    let away = eskm.create_key(&ctx(), &aes("away", false));
    assert_eq!(kind(away), Some(ErrorKind::Unavailable));
    let down = eskm.health(Instant::now() + Duration::from_secs(5));
    assert!(matches!(down, Health::Down(_)));
    switch(true);
    assert_eq!(eskm.find_key(&ctx(), &id("away")), Ok(vec![]));
    let well = eskm.health(Instant::now() + Duration::from_secs(5));
    assert_eq!(well, Health::Ok);
}

#[test]
fn what_only_reads_changed_nothing_and_an_answer_that_is_not_one_is_an_error() {
    let fake = Fake::start();
    let eskm = open(&fake);
    let request = aes("read", true);
    let key = eskm.create_key(&ctx(), &request).unwrap().key;
    for (fault, expected) in [
        (Fault::CutBefore, ErrorKind::Unavailable),
        (Fault::CutAfter, ErrorKind::Unavailable),
        (Fault::NotJson, ErrorKind::Internal),
        (Fault::TooLarge, ErrorKind::Internal),
        (Fault::Fails, ErrorKind::Internal),
    ] {
        for call in ["info", "key", "randgen"] {
            fake.fail("GET", call, fault);
            let answer = match call {
                "info" => kind(eskm.describe_key(&ctx(), &request.id, &key)),
                "key" => kind(eskm.export_key(&ctx(), &request.id, &key)),
                _ => kind(eskm.random(&ctx(), 4096)),
            };
            assert_eq!(answer, Some(expected), "{fault:?}, {call}");
        }
    }
    assert_eq!(eskm.random(&ctx(), 4096).unwrap().len(), 4096);
}

#[test]
fn a_silent_eskm_does_not_keep_a_call() {
    let fake = Fake::start();
    let eskm = open(&fake);
    let start = Instant::now();
    fake.fail("POST", "key", Fault::Silence);
    let limit = Duration::from_millis(500);
    let created = eskm.create_key(&within(limit), &aes("silent", false));
    assert_eq!(kind(created), Some(ErrorKind::OutcomeUnknown));
    fake.fail("GET", "randgen", Fault::Silence);
    let random = eskm.random(&within(limit), 1);
    assert_eq!(kind(random), Some(ErrorKind::Unavailable));
    assert!(start.elapsed() < Duration::from_secs(3));
}
