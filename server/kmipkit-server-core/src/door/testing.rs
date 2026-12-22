//! Certificates for the tests of the door, made when a test runs: no key
//! is kept in the repository. And the door without a connection, for the
//! tests of what is behind it.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509NameBuilder};

/// A certificate authority of a test.
pub struct Authority(Identity);

/// A certificate and its private key.
pub struct Identity {
    certificate: X509,
    key: PKey<Private>,
}

impl Authority {
    /// A new authority, with a key of its own, whatever its name.
    pub fn new(name: &str) -> Authority {
        Authority(make(name, None, (-1, 30)).expect("OpenSSL makes a certificate"))
    }

    /// Its certificate, in PEM.
    pub fn pem(&self) -> Vec<u8> {
        self.0.certificate_pem()
    }

    /// A certificate with this name and a new key, valid for a month, for
    /// a client, or for a server at `localhost` or `127.0.0.1`.
    pub fn issue(&self, name: &str) -> Identity {
        self.issue_for(name, (-1, 30))
    }

    /// Like [`issue`](Authority::issue), valid from `days.0` to `days.1`
    /// days from now: `(-3, -2)` expired two days ago.
    pub fn issue_for(&self, name: &str, days: (i64, i64)) -> Identity {
        make(name, Some(&self.0), days).expect("OpenSSL makes a certificate")
    }
}

impl Identity {
    /// The certificate, in PEM.
    pub fn certificate_pem(&self) -> Vec<u8> {
        self.certificate
            .to_pem()
            .expect("a certificate has a PEM form")
    }

    /// The private key, in PEM.
    pub fn key_pem(&self) -> Vec<u8> {
        let key = self.key.private_key_to_pem_pkcs8();
        key.expect("a key has a PEM form")
    }

    /// The SHA-256 fingerprint of the certificate, in hexadecimal.
    pub fn fingerprint(&self) -> String {
        let digest = self.certificate.digest(MessageDigest::sha256());
        let digest = digest.expect("OpenSSL has SHA-256");
        digest.iter().map(|byte| format!("{byte:02X}")).collect()
    }

    /// Writes `<name>.pem` and `<name>.key` in `folder`, the key for its
    /// owner alone, and answers the two paths.
    pub fn write(&self, folder: &Path, name: &str) -> (PathBuf, PathBuf) {
        let certificate = folder.join(format!("{name}.pem"));
        let key = folder.join(format!("{name}.key"));
        std::fs::write(&certificate, self.certificate_pem()).expect("the folder can be written");
        let mut options = std::fs::OpenOptions::new();
        let file = options.write(true).create(true).truncate(true).mode(0o600);
        let mut file = file.open(&key).expect("the folder can be written");
        file.write_all(&self.key_pem())
            .expect("the file can be written");
        (certificate, key)
    }
}

fn make(name: &str, issuer: Option<&Identity>, days: (i64, i64)) -> Result<Identity, ErrorStack> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_text("CN", name)?;
    let subject = subject.build();
    let mut serial = BigNum::new()?;
    serial.rand(64, MsbOption::MAYBE_ZERO, false)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let now = now.map_or(0, |now| now.as_secs() as i64);
    let day = 24 * 60 * 60;

    let mut certificate = X509::builder()?;
    certificate.set_version(2)?;
    certificate.set_serial_number(&*serial.to_asn1_integer()?)?;
    certificate.set_subject_name(&subject)?;
    certificate.set_pubkey(&key)?;
    certificate.set_not_before(&*Asn1Time::from_unix(now + days.0 * day)?)?;
    certificate.set_not_after(&*Asn1Time::from_unix(now + days.1 * day)?)?;
    match issuer {
        None => {
            certificate.set_issuer_name(&subject)?;
            certificate.append_extension(BasicConstraints::new().critical().ca().build()?)?;
            certificate.append_extension(KeyUsage::new().key_cert_sign().build()?)?;
            // With the identifier of its key, and that of the issuer's in
            // what it signs, OpenSSL tells two authorities of one name
            // apart, as a real one may have to.
            let context = certificate.x509v3_context(None, None);
            let identifier = SubjectKeyIdentifier::new().build(&context)?;
            certificate.append_extension(identifier)?;
            certificate.sign(&key, MessageDigest::sha256())?;
        }
        Some(issuer) => {
            certificate.set_issuer_name(issuer.certificate.subject_name())?;
            let mut names = SubjectAlternativeName::new();
            let names = names.dns("localhost").ip("127.0.0.1");
            let context = certificate.x509v3_context(Some(&issuer.certificate), None);
            let names = names.build(&context)?;
            let issued_by = AuthorityKeyIdentifier::new().keyid(true).build(&context)?;
            certificate.append_extension(names)?;
            certificate.append_extension(issued_by)?;
            certificate.sign(&issuer.key, MessageDigest::sha256())?;
        }
    }
    Ok(Identity {
        certificate: certificate.build(),
        key,
    })
}

/// The door without a connection: what it answers a request of a client
/// it has let in, with the limits of [`Limits::default`](super::Limits).
pub struct Desk(super::request::Responder);

impl Desk {
    /// A door in front of these operations.
    pub fn new(
        permissions: Box<dyn super::Permissions>,
        operations: Box<dyn super::Operations>,
    ) -> Desk {
        let limits = super::Limits::default();
        let mut sizes = kmipkit::ttlv::Limits::default();
        sizes.max_message_size = limits.max_request_bytes;
        sizes.max_depth = limits.max_depth;
        Desk(super::request::Responder {
            limits: sizes,
            max_batch_items: limits.max_batch_items,
            permissions,
            operations,
            run: 0x7E57,
            answered: std::sync::atomic::AtomicU64::new(1),
        })
    }

    /// The response to a request of `client`, as its bytes in TTLV.
    pub fn answer(&self, client: &kmipkit_plugin::Client, request: &[u8]) -> Vec<u8> {
        self.0.respond(client, request)
    }
}
