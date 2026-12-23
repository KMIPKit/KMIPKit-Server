//! MACs: the known answers of RFC 4231, those OpenSSL makes without the
//! plugin, and what is refused.

mod common;

use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
use kmipkit_plugin::kmipkit::spec::CryptographicAlgorithm;
use kmipkit_plugin::{
    BackendError, CreateKey, ErrorKind, ImportKey, KeyClass, KeySpec, Mac, Material, Step,
    StreamRef, VerifyMac,
};
use openssl::hash::MessageDigest;
use openssl::pkey::PKey;
use openssl::sign::Signer;

use common::{ctx, id, import, symmetric, usage};

use CryptographicAlgorithm::{Aes, HmacSha1, HmacSha224, HmacSha256, HmacSha384, HmacSha512};

const DATA: &[u8] = b"what is authenticated";

fn told(mac: CryptographicAlgorithm) -> CryptographicParameters {
    CryptographicParameters::new().cryptographic_algorithm(mac)
}

fn kind<T>(answer: Result<T, BackendError>) -> ErrorKind {
    answer.err().expect("it was not refused").kind
}

fn bytes(hex: &str) -> Vec<u8> {
    let digit = |at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap();
    (0..hex.len()).step_by(2).map(digit).collect()
}

/// RFC 4231, section 4.2.
#[test]
fn the_known_answers() {
    let backend = common::backend("known", "");
    for (mac, expected) in [
        (
            HmacSha224,
            "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
        ),
        (
            HmacSha256,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        ),
        (
            HmacSha384,
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
             faea9ea9076ede7f4af152e8b2fa9cb6",
        ),
        (
            HmacSha512,
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
             daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
        ),
    ] {
        let name = id("known");
        let key = import(&*backend, &name, mac, 160, &[0x0b; 20]).key;
        let parameters = told(mac);
        let made = backend.mac(&ctx(), &name, &key, &Mac::new(&parameters, b"Hi There"));
        assert_eq!(*made.unwrap().mac.unwrap(), bytes(expected), "{mac:?}");
    }
}

/// The keys that make a MAC: those made for it, of any size the plugin has,
/// and those of a cipher.
#[test]
fn a_mac_is_the_one_openssl_makes_and_no_other_verifies() {
    let backend = common::backend("macs", "");
    let name = id("object");
    for (mac, digest) in [
        (HmacSha224, MessageDigest::sha224()),
        (HmacSha256, MessageDigest::sha256()),
        (HmacSha384, MessageDigest::sha384()),
        (HmacSha512, MessageDigest::sha512()),
    ] {
        for spec in [
            symmetric(mac, 112),
            symmetric(mac, 256),
            symmetric(mac, 4096),
            symmetric(Aes, 128),
        ] {
            let request = CreateKey::new(name.clone(), spec.clone(), usage(), true);
            let created = backend.create_key(&ctx(), &request).unwrap();
            assert_eq!(created.facts.spec, spec);
            let key = created.key;
            let secret = backend.export_key(&ctx(), &name, &key).unwrap().bytes;
            assert_eq!(secret.len(), spec.length_bits as usize / 8);

            let parameters = told(mac);
            let made = backend.mac(&ctx(), &name, &key, &Mac::new(&parameters, DATA));
            let made = made.unwrap().mac.unwrap().to_vec();
            let apart = PKey::hmac(&secret).unwrap();
            let mut signer = Signer::new(digest, &apart).unwrap();
            assert_eq!(made, signer.sign_oneshot_to_vec(DATA).unwrap());

            let right = |data: &[u8], given: &[u8]| {
                let request = VerifyMac::new(&parameters, data, given);
                let answer = backend.verify_mac(&ctx(), &name, &key, &request);
                answer.unwrap().valid.unwrap()
            };
            assert!(right(DATA, &made));
            assert!(!right(b"other data", &made));
            // Wrong at each end, cut short, with more, and nothing at all.
            for at in [0, made.len() - 1] {
                let mut wrong = made.clone();
                wrong[at] ^= 1;
                assert!(!right(DATA, &wrong));
            }
            let longer = [&made[..], &[0]].concat();
            for wrong in [&made[..made.len() - 1], &made[..16], &longer, &[]] {
                assert!(!right(DATA, wrong));
            }
        }
    }
}

#[test]
fn long_data_has_the_mac_of_whole_data() {
    let backend = common::backend("mac-pieces", "");
    let (name, other) = (id("object"), id("other"));
    let key = import(&*backend, &name, HmacSha256, 256, &[7; 32]).key;
    let of_other = import(&*backend, &other, HmacSha256, 256, &[7; 32]).key;
    let parameters = told(HmacSha256);
    let whole = Mac::new(&parameters, DATA);
    let whole = backend.mac(&ctx(), &name, &key, &whole).unwrap().mac;
    let mac = |step: Step, data: &[u8]| {
        let mut request = Mac::new(&parameters, data);
        request.step = step;
        backend.mac(&ctx(), &name, &key, &request)
    };
    let verify = |step: Step, data: &[u8], given: Option<&[u8]>| {
        let mut request = VerifyMac::new(&parameters, data, &[]);
        (request.step, request.mac) = (step, given);
        backend.verify_mac(&ctx(), &name, &key, &request)
    };
    let begun = || mac(Step::Begin, &DATA[..5]).unwrap().stream.unwrap();

    let middle = mac(Step::Continue(begun()), &DATA[5..6]).unwrap();
    assert_eq!(middle.mac, None);
    let last = mac(Step::Finish(middle.stream.unwrap()), &DATA[6..]).unwrap();
    assert_eq!(last.mac, whole);
    let whole = whole.unwrap();
    for (last, right) in [(&DATA[5..], true), (&DATA[6..], false)] {
        let stream = verify(Step::Begin, &DATA[..5], None).unwrap();
        assert_eq!(stream.valid, None);
        let step = Step::Finish(stream.stream.unwrap());
        let answer = verify(step, last, Some(&whole)).unwrap();
        assert_eq!(answer.valid, Some(right));
    }

    // It is of one key and of one use, and it ends once. **What is being
    // verified is never given as a MAC that is made.**
    let bad = ErrorKind::BadParameters;
    let verifying = verify(Step::Begin, DATA, None).unwrap().stream.unwrap();
    assert_eq!(kind(mac(Step::Finish(verifying), &[])), bad);
    let making = verify(Step::Finish(begun()), &[], Some(&whole));
    assert_eq!(kind(making), bad);
    let mut request = Mac::new(&parameters, &[]);
    request.step = Step::Finish(begun());
    let answer = backend.mac(&ctx(), &other, &of_other, &request);
    assert_eq!(kind(answer), bad);
    let stream = begun();
    mac(Step::Finish(stream.clone()), &[]).unwrap();
    assert_eq!(kind(mac(Step::Finish(stream), &[])), bad);
    assert_eq!(kind(mac(Step::Finish(StreamRef(vec![1])), &[])), bad);
}

#[test]
fn what_makes_no_mac_is_refused() {
    let backend = common::backend("no-mac", "");
    let name = id("object");
    let key = import(&*backend, &name, HmacSha256, 256, &[7; 32]).key;
    let aes = import(&*backend, &name, Aes, 256, &[7; 32]).key;
    let unsupported = ErrorKind::UnsupportedParameters;
    for (key, parameters, reason) in [
        (&aes, told(HmacSha1), unsupported),
        (&aes, told(CryptographicAlgorithm::HmacMd5), unsupported),
        (
            &aes,
            told(CryptographicAlgorithm::HmacSha3_256),
            unsupported,
        ),
        // A CMAC, as some write it.
        (&aes, told(Aes), unsupported),
        (&aes, CryptographicParameters::new(), unsupported),
        // The key of one MAC makes no other.
        (&key, told(HmacSha512), ErrorKind::BadParameters),
    ] {
        let answer = backend.mac(&ctx(), &name, key, &Mac::new(&parameters, DATA));
        assert_eq!(kind(answer), reason, "{parameters:?}");
        let request = VerifyMac::new(&parameters, DATA, &[0; 32]);
        let answer = backend.verify_mac(&ctx(), &name, key, &request);
        assert_eq!(kind(answer), reason, "{parameters:?}");
    }

    // A secret datum is not a key.
    let material = Material::clear(KeyClass::SecretData, &[7; 32][..]);
    let spec = KeySpec::new(KeyClass::SecretData, None, 256);
    let request = ImportKey::new(name.clone(), spec, usage(), true, material);
    let datum = backend.import_key(&ctx(), &request).unwrap().key;
    let parameters = told(HmacSha256);
    let answer = backend.mac(&ctx(), &name, &datum, &Mac::new(&parameters, DATA));
    assert_eq!(kind(answer), unsupported);

    // The sizes of a key made for it.
    for bits in [0, 104, 113, 4104] {
        let request = CreateKey::new(name.clone(), symmetric(HmacSha256, bits), usage(), true);
        let answer = backend.create_key(&ctx(), &request);
        assert_eq!(kind(answer), unsupported, "{bits}");
    }
    let request = CreateKey::new(name, symmetric(HmacSha1, 256), usage(), true);
    assert_eq!(kind(backend.create_key(&ctx(), &request)), unsupported);
}
