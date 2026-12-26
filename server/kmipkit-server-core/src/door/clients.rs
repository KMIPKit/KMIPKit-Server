//! Who a client is, and what it may do.
//!
//! A client is a certificate that was enrolled. Nothing a certificate says
//! about itself in words is trusted: a certificate is compared by its
//! SHA-256 fingerprint, or by the bytes of its subject together with the
//! key of the authority that signed it
//! (`docs/decisions/0014-a-client-is-an-enrolled-certificate.md`).

use kmipkit::s2c::Refusal;
use kmipkit::spec::{Operation, ResultReason, State};
use kmipkit_plugin::Client;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Public};
use openssl::x509::{X509, X509NameRef};

/// What the audit trail says of a user the configuration does not have. The
/// text the client sent is not written: people type passwords where their name
/// goes.
pub const UNKNOWN_USER: &str = "(unknown)";

/// How a certificate was enrolled.
pub enum Enrolment {
    /// This certificate and no other: the SHA-256 of its DER encoding.
    Fingerprint([u8; 32]),
    /// Any certificate with this subject that this authority signed, so
    /// that a renewed certificate needs no new enrolment.
    IssuerAndSubject {
        /// The public key of the authority. Its name is not looked at:
        /// two authorities may be given the same one.
        issuer_key: PKey<Public>,
        /// The subject, as the bytes of its DER encoding. Never as text:
        /// two different names can be written as the same text.
        subject: Vec<u8>,
    },
}

impl Enrolment {
    /// The enrolment of the certificate with this SHA-256 fingerprint, in
    /// hexadecimal, with or without `:` between the bytes.
    pub fn fingerprint(hex: &str) -> Result<Enrolment, String> {
        let digits: Vec<u8> = hex.bytes().filter(|byte| *byte != b':').collect();
        let wrong = || "a SHA-256 fingerprint is 64 hexadecimal digits".to_owned();
        if digits.len() != 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(wrong());
        }
        let mut fingerprint = [0; 32];
        for (byte, pair) in fingerprint.iter_mut().zip(digits.chunks(2)) {
            let pair = std::str::from_utf8(pair).map_err(|_| wrong())?;
            *byte = u8::from_str_radix(pair, 16).map_err(|_| wrong())?;
        }
        Ok(Enrolment::Fingerprint(fingerprint))
    }

    /// The enrolment of every certificate with the subject of `like`, a
    /// certificate in PEM, signed by the authority that signed `like`.
    /// That authority must be one of `authorities`, certificates in PEM:
    /// the ones the listener accepts.
    pub fn issuer_and_subject_of(like: &[u8], authorities: &[u8]) -> Result<Enrolment, String> {
        let unreadable = |_| "it cannot be read as PEM certificates".to_owned();
        let like = X509::from_pem(like).map_err(unreadable)?;
        let issuer_key = X509::stack_from_pem(authorities)
            .map_err(unreadable)?
            .iter()
            .filter_map(|authority| authority.public_key().ok())
            .find(|key| like.verify(key).unwrap_or(false))
            .ok_or("no authority of the listener signed it: give the authority that did")?;
        if like.subject_name().entries().next().is_none() {
            // Every certificate without a subject would be this client.
            return Err("it has no subject: enrol it by its fingerprint".to_owned());
        }
        let subject = like.subject_name().to_der().map_err(unreadable)?;
        Ok(Enrolment::IssuerAndSubject {
            issuer_key,
            subject,
        })
    }

    fn is_of(&self, certificate: &X509, fingerprint: &[u8]) -> bool {
        match self {
            Enrolment::Fingerprint(enrolled) => enrolled == fingerprint,
            Enrolment::IssuerAndSubject {
                issuer_key,
                subject,
            } => {
                certificate.subject_name().to_der().ok().as_ref() == Some(subject)
                    && certificate.verify(issuer_key).unwrap_or(false)
            }
        }
    }
}

/// Whether two are of the same certificates: compared by what they hold, and
/// never by the file they came from.
impl PartialEq for Enrolment {
    fn eq(&self, other: &Enrolment) -> bool {
        match (self, other) {
            (Enrolment::Fingerprint(one), Enrolment::Fingerprint(other)) => one == other,
            (
                Enrolment::IssuerAndSubject {
                    issuer_key,
                    subject,
                },
                Enrolment::IssuerAndSubject {
                    issuer_key: other_key,
                    subject: other_subject,
                },
            ) => subject == other_subject && issuer_key.public_eq(other_key),
            _ => false,
        }
    }
}

/// The certificates that were enrolled, each with the name of its client.
#[derive(Default)]
pub struct Clients(Vec<(Enrolment, String)>);

impl Clients {
    /// Enrols a certificate as the client `name`. A client may have
    /// several: its name is what the permissions are about.
    pub fn enrol(&mut self, name: impl Into<String>, enrolment: Enrolment) {
        self.0.push((enrolment, name.into()));
    }

    /// Whether this name, or these certificates, are enrolled already.
    pub fn has(&self, name: &str, enrolment: &Enrolment) -> bool {
        let is = |(enrolled, client): &(Enrolment, String)| client == name || enrolled == enrolment;
        self.0.iter().any(is)
    }

    /// The client the certificate `der` is of, and the fingerprint of the
    /// certificate, for the log. A fingerprint wins over an issuer and
    /// subject: it is the more exact of the two.
    ///
    /// The client is as a plugin is told of it (`kmipkit_plugin::Client`).
    /// Its subject and its issuer are texts for the log of a backend: the
    /// server compares neither (decision 0014).
    pub(crate) fn of_certificate(&self, der: &[u8]) -> (Option<Client>, String) {
        let digest = openssl::hash::hash(MessageDigest::sha256(), der);
        let (Ok(certificate), Ok(digest)) = (X509::from_der(der), digest) else {
            return (None, "unreadable".to_owned());
        };
        let found = |exact: bool| {
            self.0.iter().find(|(enrolment, _)| {
                matches!(enrolment, Enrolment::Fingerprint(_)) == exact
                    && enrolment.is_of(&certificate, &digest)
            })
        };
        let hex = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let client = found(true).or_else(|| found(false)).map(|(_, name)| {
            let mut sha256 = [0; 32];
            sha256.copy_from_slice(&digest);
            let (subject, issuer) = (certificate.subject_name(), certificate.issuer_name());
            Client::new(name, sha256, text_of(subject), text_of(issuer))
        });
        (client, hex)
    }
}

/// A name of a certificate as a text for people: `CN=lab, O=Example`.
fn text_of(name: &X509NameRef) -> String {
    let parts = name.entries().map(|entry| {
        let key = entry.object().nid().short_name().unwrap_or("?");
        // What a certificate says cannot start a line of a log.
        let value = entry.data().to_string().unwrap_or_else(|_| "?".to_owned());
        format!("{key}={}", value.replace(char::is_control, " "))
    });
    parts.collect::<Vec<_>>().join(", ")
}

/// What each client may do. What it does not say is denied.
pub trait Permissions: Send + Sync {
    /// Whether the client may ask for the operation at all.
    fn may(&self, client: &str, operation: Operation) -> bool;

    /// Whether the client has the special permission to process, and never
    /// to protect, with its keys in this state (decision 0028). It is asked
    /// of *Deactivated* and *Compromised* alone: no answer opens another.
    fn processes_with(&self, client: &str, state: State) -> bool;

    /// Whether the client may know that an object of `owner` exists.
    fn sees(&self, client: &str, owner: &str) -> bool;

    /// Every owner whose objects the client may know of: those
    /// [`sees`](Permissions::sees) says yes to, and no other. A search is
    /// of the objects of these, so that the catalogue itself leaves out,
    /// and never counts, what the client may not see.
    fn owners_seen(&self, client: &str) -> Vec<String>;
}

/// The permissions written in the configuration file: for each client, the
/// operations it may ask for, and the states other than *Active* whose keys
/// it may process with. A client sees the objects it owns.
#[derive(Default)]
pub struct WrittenPermissions {
    operations: Vec<(String, Vec<Operation>)>,
    states: Vec<(String, Vec<State>)>,
}

impl WrittenPermissions {
    /// Lets the client ask for these operations.
    pub fn allow(&mut self, client: impl Into<String>, operations: Vec<Operation>) {
        self.operations.push((client.into(), operations));
    }

    /// Lets the client process with its keys in these states.
    pub fn allow_processing_with(&mut self, client: impl Into<String>, states: Vec<State>) {
        self.states.push((client.into(), states));
    }
}

impl Permissions for WrittenPermissions {
    fn may(&self, client: &str, operation: Operation) -> bool {
        let mut written = self.operations.iter().filter(|(name, _)| name == client);
        written.any(|(_, operations)| operations.contains(&operation))
    }

    fn processes_with(&self, client: &str, state: State) -> bool {
        let mut written = self.states.iter().filter(|(name, _)| name == client);
        written.any(|(_, states)| states.contains(&state))
    }

    fn sees(&self, client: &str, owner: &str) -> bool {
        client == owner
    }

    fn owners_seen(&self, client: &str) -> Vec<String> {
        vec![client.to_owned()]
    }
}

/// The object an operation was asked about, if the client may see it.
///
/// `found` is what the catalogue has under the identifier: the owner of the
/// object and the object. An operation looks the object up first and gives
/// the result here, whatever it is, so that an object the client may not
/// see and one that does not exist cost the same and answer the same:
/// the same reason, the same words.
pub fn seen<T>(
    permissions: &dyn Permissions,
    client: &str,
    found: Option<(&str, T)>,
) -> Result<T, Refusal> {
    match found {
        Some((owner, object)) if permissions.sees(client, owner) => Ok(object),
        _ => Err(Refusal::new(
            ResultReason::ObjectNotFound,
            "no object has this Unique Identifier",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fingerprint_is_64_hexadecimal_digits_and_nothing_else() {
        let digits = "0123456789abcdefABCDEF".repeat(3);
        let Ok(Enrolment::Fingerprint(bytes)) = Enrolment::fingerprint(&digits[..64]) else {
            panic!("it is a fingerprint");
        };
        assert_eq!(bytes[..3], [0x01, 0x23, 0x45]);
        let colons: Vec<_> = digits.as_bytes()[..64].chunks(2).collect();
        let colons = String::from_utf8(colons.join(&b':')).unwrap();
        assert!(Enrolment::fingerprint(&colons).is_ok());
        for wrong in ["", "ab", &digits[..62], &digits[..66], &"+f".repeat(32)] {
            assert!(Enrolment::fingerprint(wrong).is_err(), "{wrong}");
        }
        assert!(Enrolment::fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn what_is_not_written_is_denied() {
        let mut permissions = WrittenPermissions::default();
        permissions.allow("lab", vec![Operation::Query]);
        assert!(permissions.may("lab", Operation::Query));
        assert!(!permissions.may("lab", Operation::Log));
        assert!(!permissions.may("other", Operation::Query));
        assert!(!permissions.may("", Operation::Query));
        // An operation brings no state, and one state not the other.
        permissions.allow("lab", vec![Operation::Decrypt]);
        assert!(!permissions.processes_with("lab", State::Deactivated));
        permissions.allow_processing_with("lab", vec![State::Deactivated]);
        assert!(permissions.processes_with("lab", State::Deactivated));
        assert!(!permissions.processes_with("lab", State::Compromised));
        assert!(!permissions.processes_with("other", State::Deactivated));
        assert!(permissions.sees("lab", "lab"));
        assert!(!permissions.sees("lab", "other"));
        // A search is of the same owners: one answer, said two ways.
        let seen = permissions.owners_seen("lab");
        assert_eq!(seen, ["lab"]);
        assert!(seen.iter().all(|owner| permissions.sees("lab", owner)));
    }

    /// An object of another client answers as one that does not exist.
    #[test]
    fn an_object_the_client_may_not_see_answers_as_one_that_is_not_there() {
        let permissions = WrittenPermissions::default();
        assert_eq!(seen(&permissions, "lab", Some(("lab", 7))).ok(), Some(7));
        let hidden = seen(&permissions, "lab", Some(("other", 7))).unwrap_err();
        let missing = seen::<i32>(&permissions, "lab", None).unwrap_err();
        assert_eq!(format!("{hidden:?}"), format!("{missing:?}"));
        assert_eq!(hidden.reason, ResultReason::ObjectNotFound);
    }
}
