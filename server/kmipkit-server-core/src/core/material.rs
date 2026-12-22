//! What an object is made of: *Register* brings it and *Get* gives it back
//! (KMIP 2.1, sections 6.1.43 and 6.1.19).
//!
//! An object is kept in two parts.
//!
//! - **What is secret goes to the plugin**, in the one format of its
//!   class: the bytes of a symmetric key, of a secret datum, of an opaque
//!   object.
//! - **The rest stays in the catalogue**: the object as KMIP 2.1 writes
//!   it, without its secret. It is what [`Object::public`] holds, and here
//!   it is called the *shell*. A certificate and a public key have
//!   nothing secret, and their shell is the whole of them.
//!
//! *Get* opens the shell and pours the secret back in. So what a client
//! registered is what it gets, item by item: its *Key Format Type*, its
//! *Secret Data Type*, its *Opaque Data Type*.
//!
//! The server converts nothing yet. A key is given in the format it came
//! in; a symmetric key also as *Raw* or as *Transparent Symmetric Key*,
//! which are the same bytes.

use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::attributes::Digest;
use kmipkit::protocol::objects::{KeyBlock, KeyMaterial, KeyValue, ManagedObject};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CertificateType, DigitalSignatureAlgorithm, HashingAlgorithm, KeyFormatType, ObjectType,
    ResultReason, Tag,
};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit::{Secret, Version};
use kmipkit_plugin::{KeyClass, Material};
use openssl::nid::Nid;
use openssl::x509::{X509, X509NameRef};

use super::attributes::KEPT_AS;
use super::catalogue_refusal;
use super::operations::refusal;

/// What a *Register* brings, taken apart.
pub(super) struct Brought {
    /// What it is.
    pub object_type: ObjectType,
    /// The object without what is secret, as the catalogue keeps it.
    pub shell: Vec<u8>,
    /// What is secret, for the plugin. `None`: nothing of the object is,
    /// and the catalogue keeps it whole.
    pub secret: Option<Material>,
    /// The format it came in, if it is a key or a secret datum.
    pub format: Option<Enumerated<KeyFormatType>>,
    /// What the object says of itself: the attributes the server sets
    /// from it.
    pub said: Vec<Given>,
}

fn not_yet(why: impl Into<String>) -> Refusal {
    refusal(ResultReason::FeatureNotSupported, why)
}

/// The *Digest* of an object (KMIP 2.1, section 4.21): SHA-256 of its
/// material in the format it has, which a key and a secret datum name.
fn digest(material: &[u8], format: Option<Enumerated<KeyFormatType>>) -> Given {
    Given::Digest(Digest {
        hashing_algorithm: HashingAlgorithm::Sha256.into(),
        digest_value: Some(openssl::sha::sha256(material).to_vec()),
        key_format_type: format,
    })
}

/// An object as the catalogue keeps it: as KMIP 2.1 writes it, or as 3.0
/// does what 2.1 cannot write. The rule of the attributes
/// ([`KEPT_AS`]).
fn written(object: &ManagedObject) -> Result<Ttlv, Refusal> {
    object
        .encode(KEPT_AS)
        .or_else(|_| object.encode(Version::V3_0))
        .map_err(|error| refusal(ResultReason::InvalidField, error.to_string()))
}

fn shell_of(object: &ManagedObject) -> Result<Vec<u8>, Refusal> {
    ttlv::encode(&written(object)?).map_err(|_| catalogue_refusal("the server failed"))
}

/// The object a shell holds.
fn opened(shell: &[u8]) -> Option<ManagedObject> {
    let item = ttlv::decode(shell).ok()?;
    ManagedObject::decode(&item, KEPT_AS)
        .or_else(|_| ManagedObject::decode(&item, Version::V3_0))
        .ok()
}

/// The first item with this tag in an item and all it holds.
fn find(item: &Ttlv, tag: Tag) -> Option<&Ttlv> {
    if item.tag.known() == Some(tag) {
        return Some(item);
    }
    match &item.value {
        Value::Structure(items) => items.iter().find_map(|item| find(item, tag)),
        _ => None,
    }
}

/// The *Key Material* of an object as the *Digest* reads it (KMIP 2.1,
/// section 4.21): its bytes if it is a Byte String; if it is a structure,
/// the structure in TTLV. Erased when it is dropped: it may be a key.
fn hashed(object: &ManagedObject) -> Result<Secret<Vec<u8>>, Refusal> {
    let failed = || catalogue_refusal("the server failed");
    let whole = written(object)?;
    let material = find(&whole, Tag::KeyMaterial).ok_or_else(failed)?;
    match &material.value {
        Value::ByteString(bytes) => Ok(Secret::new(bytes.clone())),
        _ => ttlv::encode(material)
            .map(Secret::new)
            .map_err(|_| failed()),
    }
}

/// The material of a key block that came in the clear and alone.
fn plain(block: &KeyBlock) -> Result<&KeyMaterial, Refusal> {
    match &block.key_value {
        _ if block.key_wrapping_data.is_some() => {
            Err(not_yet("this server does not register a wrapped key yet"))
        }
        Some(KeyValue::Wrapped(_)) => {
            Err(not_yet("this server does not register a wrapped key yet"))
        }
        Some(KeyValue::Plain {
            key_material,
            attributes,
        }) if attributes.is_empty() => Ok(key_material),
        // shortcut: the attributes inside a Key Value are not read, so
        // they are not taken: a client gives them in the request. Read
        // them when a client that cannot is met.
        Some(KeyValue::Plain { .. }) => Err(not_yet(
            "this server does not read the attributes inside a Key Value: give them in the request",
        )),
        None => {
            let why = "the Key Block has no Key Value";
            Err(refusal(ResultReason::InvalidField, why))
        }
    }
}

fn format_not_taken(block: &KeyBlock, what: &str) -> Refusal {
    let format = block.key_format_type;
    not_yet(format!(
        "this server does not register {what} in the format {format}"
    ))
}

/// The secret bytes of a key block, for the plugin.
fn secret(block: &KeyBlock, what: &str) -> Result<Secret<Vec<u8>>, Refusal> {
    match (block.key_format_type.known(), plain(block)?) {
        (Some(KeyFormatType::Raw | KeyFormatType::Opaque), KeyMaterial::Bytes(bytes)) => {
            Ok(bytes.clone())
        }
        (
            Some(KeyFormatType::TransparentSymmetricKey),
            KeyMaterial::TransparentSymmetricKey { key },
        ) => Ok(key.clone()),
        _ => Err(format_not_taken(block, what)),
    }
}

/// What a key block says of its key.
fn said_by(block: &KeyBlock) -> Vec<Given> {
    let mut said = vec![Given::KeyFormatType(block.key_format_type)];
    said.extend(
        block
            .cryptographic_algorithm
            .map(Given::CryptographicAlgorithm),
    );
    said.extend(block.cryptographic_length.map(Given::CryptographicLength));
    said
}

/// The same key block, without its key.
fn emptied(block: &KeyBlock) -> KeyBlock {
    KeyBlock {
        key_value: None,
        ..block.clone()
    }
}

/// Takes apart the object of a *Register*: what is secret, for the
/// plugin; the rest, for the catalogue; and the attributes the object
/// itself gives.
pub(super) fn brought(object: &ManagedObject) -> Result<Brought, Refusal> {
    let mut said;
    let (secret, shell, format) = match object {
        ManagedObject::SymmetricKey(block) => {
            let format = block.key_format_type;
            if format.known() == Some(KeyFormatType::Opaque) {
                return Err(format_not_taken(block, "a symmetric key"));
            }
            let bytes = secret(block, "a symmetric key")?;
            said = said_by(block);
            // Section 4.21: always the one of the default format, which
            // for a symmetric key is Raw (section 4.26), and the one of
            // the format it has.
            said.push(digest(&bytes, Some(KeyFormatType::Raw.into())));
            if format.known() != Some(KeyFormatType::Raw) {
                said.push(digest(&hashed(object)?, Some(format)));
            }
            let shell = ManagedObject::SymmetricKey(emptied(block));
            let secret = Material::clear(KeyClass::Symmetric, bytes);
            (Some(secret), shell, Some(format))
        }
        ManagedObject::SecretData(datum) => {
            let block = &datum.key_block;
            let format = block.key_format_type;
            if format.known() == Some(KeyFormatType::TransparentSymmetricKey) {
                return Err(format_not_taken(block, "a secret datum"));
            }
            let bytes = secret(block, "a secret datum")?;
            // Its algorithm and its length are not attributes: section
            // 6.1.43, "does not apply to Secret Data".
            said = vec![Given::KeyFormatType(format), digest(&bytes, Some(format))];
            let mut shell = datum.clone();
            shell.key_block = emptied(block);
            let secret = Material::clear(KeyClass::SecretData, bytes);
            (Some(secret), ManagedObject::SecretData(shell), Some(format))
        }
        ManagedObject::OpaqueObject(opaque) => {
            let bytes = opaque.opaque_data_value.clone();
            said = vec![
                Given::OpaqueDataType(opaque.opaque_data_type),
                // Section 4.26: the format of an opaque object.
                Given::KeyFormatType(KeyFormatType::Opaque.into()),
                digest(&bytes, None),
            ];
            let mut shell = opaque.clone();
            shell.opaque_data_value = Secret::new(Vec::new());
            let secret = Material::clear(KeyClass::Opaque, bytes);
            (Some(secret), ManagedObject::OpaqueObject(shell), None)
        }
        ManagedObject::PublicKey(block) => {
            public(block)?;
            let format = block.key_format_type;
            said = said_by(block);
            said.push(digest(&hashed(object)?, Some(format)));
            (None, object.clone(), Some(format))
        }
        ManagedObject::Certificate(certificate) => {
            if certificate.certificate_type.known() != Some(CertificateType::X509) {
                return Err(not_yet("this server registers X.509 certificates alone"));
            }
            said = said_by_certificate(&certificate.certificate_value)?;
            said.push(Given::CertificateType(certificate.certificate_type));
            said.push(digest(&certificate.certificate_value, None));
            (None, object.clone(), None)
        }
        ManagedObject::PrivateKey(_) => {
            return Err(not_yet("this server does not register private keys yet"));
        }
        _ => return Err(not_yet("this server does not register this type of object")),
    };
    Ok(Brought {
        object_type: object.object_type(),
        shell: shell_of(&shell)?,
        secret,
        format,
        said,
    })
}

/// Whether a key block holds a public key and nothing else. The catalogue
/// keeps it in the clear, so what cannot be seen to be public is not
/// taken: PKCS#1 is also the format of a private key.
fn public(block: &KeyBlock) -> Result<(), Refusal> {
    let is_public = match (block.key_format_type.known(), plain(block)?) {
        (Some(KeyFormatType::Pkcs1), KeyMaterial::Bytes(der)) => {
            openssl::rsa::Rsa::public_key_from_der_pkcs1(der).is_ok()
        }
        (Some(KeyFormatType::X509), KeyMaterial::Bytes(der)) => {
            openssl::pkey::PKey::public_key_from_der(der).is_ok()
        }
        (
            _,
            KeyMaterial::TransparentRsaPublicKey { .. }
            | KeyMaterial::TransparentDsaPublicKey { .. }
            | KeyMaterial::TransparentDhPublicKey { .. }
            | KeyMaterial::TransparentEcPublicKey { .. },
        ) => true,
        _ => false,
    };
    match is_public {
        true => Ok(()),
        false => Err(format_not_taken(block, "a public key")),
    }
}

/// The parts of a name the certificate attributes have (KMIP 2.1,
/// section 4.6), for the subject and for the issuer.
type Part = (Nid, fn(String) -> Given, fn(String) -> Given);
const PARTS: [Part; 12] = [
    (
        Nid::COMMONNAME,
        Given::CertificateSubjectCn,
        Given::CertificateIssuerCn,
    ),
    (
        Nid::ORGANIZATIONNAME,
        Given::CertificateSubjectO,
        Given::CertificateIssuerO,
    ),
    (
        Nid::ORGANIZATIONALUNITNAME,
        Given::CertificateSubjectOu,
        Given::CertificateIssuerOu,
    ),
    (
        Nid::PKCS9_EMAILADDRESS,
        Given::CertificateSubjectEmail,
        Given::CertificateIssuerEmail,
    ),
    (
        Nid::COUNTRYNAME,
        Given::CertificateSubjectC,
        Given::CertificateIssuerC,
    ),
    (
        Nid::STATEORPROVINCENAME,
        Given::CertificateSubjectSt,
        Given::CertificateIssuerSt,
    ),
    (
        Nid::LOCALITYNAME,
        Given::CertificateSubjectL,
        Given::CertificateIssuerL,
    ),
    (
        Nid::USERID,
        Given::CertificateSubjectUid,
        Given::CertificateIssuerUid,
    ),
    (
        Nid::SERIALNUMBER,
        Given::CertificateSubjectSerialNumber,
        Given::CertificateIssuerSerialNumber,
    ),
    (
        Nid::TITLE,
        Given::CertificateSubjectTitle,
        Given::CertificateIssuerTitle,
    ),
    (
        Nid::DOMAINCOMPONENT,
        Given::CertificateSubjectDc,
        Given::CertificateIssuerDc,
    ),
    (
        Nid::DNQUALIFIER,
        Given::CertificateSubjectDnQualifier,
        Given::CertificateIssuerDnQualifier,
    ),
];

/// The algorithm a certificate is signed with (KMIP 2.1, section 4.22).
fn signed_with(nid: Nid) -> Option<DigitalSignatureAlgorithm> {
    use DigitalSignatureAlgorithm as Signed;
    Some(match nid {
        Nid::MD2WITHRSAENCRYPTION => Signed::Md2WithRsaEncryption,
        Nid::MD5WITHRSAENCRYPTION => Signed::Md5WithRsaEncryption,
        Nid::SHA1WITHRSAENCRYPTION => Signed::Sha1WithRsaEncryption,
        Nid::SHA224WITHRSAENCRYPTION => Signed::Sha224WithRsaEncryption,
        Nid::SHA256WITHRSAENCRYPTION => Signed::Sha256WithRsaEncryption,
        Nid::SHA384WITHRSAENCRYPTION => Signed::Sha384WithRsaEncryption,
        Nid::SHA512WITHRSAENCRYPTION => Signed::Sha512WithRsaEncryption,
        Nid::RSASSAPSS => Signed::RsassaPss,
        Nid::DSAWITHSHA1 => Signed::DsaWithSha1,
        Nid::DSA_WITH_SHA224 => Signed::DsaWithSha224,
        Nid::DSA_WITH_SHA256 => Signed::DsaWithSha256,
        Nid::ECDSA_WITH_SHA1 => Signed::EcdsaWithSha1,
        Nid::ECDSA_WITH_SHA224 => Signed::EcdsaWithSha224,
        Nid::ECDSA_WITH_SHA256 => Signed::EcdsaWithSha256,
        Nid::ECDSA_WITH_SHA384 => Signed::EcdsaWithSha384,
        Nid::ECDSA_WITH_SHA512 => Signed::EcdsaWithSha512,
        _ => return None,
    })
}

/// What an X.509 certificate says of itself: the attributes of sections
/// 4.6, 4.8, 4.22 and 4.26 of KMIP 2.1. A part of a name that is not text
/// is left out.
fn said_by_certificate(der: &[u8]) -> Result<Vec<Given>, Refusal> {
    let certificate = X509::from_der(der).map_err(|_| {
        let why = "the Certificate Value is not an X.509 certificate";
        refusal(ResultReason::InvalidField, why)
    })?;
    let mut said = vec![
        Given::KeyFormatType(KeyFormatType::X509.into()),
        Given::CertificateLength(i32::try_from(der.len()).unwrap_or(i32::MAX)),
    ];
    let signed = certificate.signature_algorithm().object().nid();
    said.extend(signed_with(signed).map(|signed| Given::DigitalSignatureAlgorithm(signed.into())));
    let mut name = |name: &X509NameRef, of_the_subject: bool| {
        for (nid, subject, issuer) in PARTS {
            let make = if of_the_subject { subject } else { issuer };
            let texts = name
                .entries_by_nid(nid)
                .filter_map(|entry| entry.data().to_string().ok());
            said.extend(texts.map(make));
        }
    };
    name(certificate.subject_name(), true);
    name(certificate.issuer_name(), false);
    Ok(said)
}

/// The shell of a symmetric key the server made: *Create* keeps what
/// *Register* would, so that *Get* reads one form.
pub(super) fn shell_of_a_new_key(
    algorithm: Enumerated<kmipkit::spec::CryptographicAlgorithm>,
    bits: i32,
) -> Option<Vec<u8>> {
    let block = KeyBlock {
        key_format_type: KeyFormatType::Raw.into(),
        key_compression_type: None,
        key_value: None,
        cryptographic_algorithm: Some(algorithm),
        cryptographic_length: Some(bits),
        key_wrapping_data: None,
    };
    shell_of(&ManagedObject::SymmetricKey(block)).ok()
}

/// The object a *Get* answers: the shell of the catalogue, with the
/// secret the plugin gave poured back in, in the format the client asks
/// for or else the one the object has.
///
/// `secret` is `None` for an object the catalogue keeps whole.
pub(super) fn whole(
    shell: &[u8],
    secret: Option<Material>,
    asked: Option<Enumerated<KeyFormatType>>,
) -> Result<ManagedObject, Refusal> {
    let failed = || catalogue_refusal("the catalogue does not have the form of this object");
    let mut object = opened(shell).ok_or_else(failed)?;
    let has = match &object {
        ManagedObject::OpaqueObject(_) => None,
        ManagedObject::Certificate(_) => None,
        other => other.key_block().map(|block| block.key_format_type),
    };
    // KMIP 2.1, section 6.1.19: a key is given in the format it was
    // registered in; "any other format conversion MAY be supported".
    let same_bytes = |format: Enumerated<KeyFormatType>| {
        matches!(
            format.known(),
            Some(KeyFormatType::Raw | KeyFormatType::TransparentSymmetricKey)
        )
    };
    let format = match (asked, has) {
        (None, has) => has,
        (Some(asked), Some(has)) if asked == has => Some(has),
        (Some(asked), Some(has))
            if matches!(object, ManagedObject::SymmetricKey(_))
                && same_bytes(asked)
                && same_bytes(has) =>
        {
            Some(asked)
        }
        (Some(asked), _) => {
            let why = format!("this server does not give this object in the format {asked}");
            return Err(refusal(ResultReason::KeyFormatTypeNotSupported, why));
        }
    };
    let class = match &object {
        ManagedObject::SymmetricKey(_) => Some(KeyClass::Symmetric),
        ManagedObject::SecretData(_) => Some(KeyClass::SecretData),
        ManagedObject::OpaqueObject(_) => Some(KeyClass::Opaque),
        _ => None,
    };
    let bytes = match (secret, class) {
        (Some(secret), Some(class)) if secret.class == class => secret.bytes,
        (None, None) => return Ok(object),
        // The backend gave a key of another class, or the catalogue has a
        // reference for an object that has no secret.
        _ => return Err(failed()),
    };
    let poured = |format: Option<Enumerated<KeyFormatType>>| {
        let key_material = match format.and_then(|format| format.known()) {
            Some(KeyFormatType::TransparentSymmetricKey) => {
                KeyMaterial::TransparentSymmetricKey { key: bytes.clone() }
            }
            _ => KeyMaterial::Bytes(bytes.clone()),
        };
        Some(KeyValue::Plain {
            key_material,
            attributes: Vec::new(),
        })
    };
    match &mut object {
        ManagedObject::SymmetricKey(block) => {
            block.key_format_type = format.unwrap_or(block.key_format_type);
            block.key_value = poured(format);
        }
        ManagedObject::SecretData(datum) => datum.key_block.key_value = poured(format),
        ManagedObject::OpaqueObject(opaque) => opaque.opaque_data_value = bytes,
        _ => return Err(failed()),
    }
    Ok(object)
}

#[cfg(test)]
mod tests {
    use kmipkit::protocol::objects::{Certificate, OpaqueObject, SecretData};
    use kmipkit::spec::{CryptographicAlgorithm, SecretDataType};

    use super::*;

    const KEY: [u8; 16] = *b"0123456789abcdef";

    fn key(format: KeyFormatType) -> ManagedObject {
        let mut block = KeyBlock::raw(KEY.to_vec(), CryptographicAlgorithm::Aes, 128);
        if format == KeyFormatType::TransparentSymmetricKey {
            block.key_format_type = format.into();
            block.key_value = Some(KeyValue::Plain {
                key_material: KeyMaterial::TransparentSymmetricKey {
                    key: KEY.to_vec().into(),
                },
                attributes: Vec::new(),
            });
        }
        ManagedObject::SymmetricKey(block)
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn digests(said: &[Given]) -> Vec<&Digest> {
        said.iter()
            .filter_map(|said| match said {
                Given::Digest(digest) => Some(digest),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_secret_of_an_object_is_not_in_what_the_catalogue_keeps() {
        let datum = SecretData::new(
            SecretDataType::Password,
            KeyBlock::new(KeyFormatType::Raw, KEY),
        );
        let opaque = OpaqueObject {
            opaque_data_type: 0x8012_3456,
            opaque_data_value: KEY.to_vec().into(),
        };
        let objects = [
            key(KeyFormatType::Raw),
            key(KeyFormatType::TransparentSymmetricKey),
            ManagedObject::SecretData(datum),
            ManagedObject::OpaqueObject(opaque),
        ];
        for object in objects {
            let brought = brought(&object).unwrap();
            assert!(!contains(&brought.shell, &KEY), "{object:?}");
            assert_eq!(*brought.secret.as_ref().unwrap().bytes, KEY.to_vec());
            // And it comes back as it came.
            let back = whole(&brought.shell, brought.secret, None).unwrap();
            assert_eq!(back, object);
        }
    }

    #[test]
    fn a_symmetric_key_is_given_as_raw_or_transparent_and_nothing_else() {
        let brought = brought(&key(KeyFormatType::Raw)).unwrap();
        let give = |format: KeyFormatType| {
            whole(&brought.shell, brought.secret.clone(), Some(format.into()))
        };
        let transparent = KeyFormatType::TransparentSymmetricKey;
        assert_eq!(give(transparent).unwrap(), key(transparent));
        assert_eq!(give(KeyFormatType::Raw).unwrap(), key(KeyFormatType::Raw));
        let refused = give(KeyFormatType::Pkcs8).unwrap_err();
        assert_eq!(refused.reason, ResultReason::KeyFormatTypeNotSupported);
    }

    #[test]
    fn the_digest_is_of_the_material_in_its_format_and_in_the_default_one() {
        // SHA-256 of the sixteen bytes; and of the structure Key Material
        // that holds them, in TTLV (section 4.21).
        let raw = openssl::sha::sha256(&KEY).to_vec();
        let said = brought(&key(KeyFormatType::Raw)).unwrap().said;
        let found = digests(&said);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].digest_value.as_ref(), Some(&raw));
        assert_eq!(found[0].key_format_type, Some(KeyFormatType::Raw.into()));

        let transparent = KeyFormatType::TransparentSymmetricKey;
        let said = brought(&key(transparent)).unwrap().said;
        let found = digests(&said);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].digest_value.as_ref(), Some(&raw));
        // 420043 (Key Material), 01 (Structure), 24 bytes; 42003F (Key),
        // 08 (Byte String), 16 bytes.
        let mut structure = vec![0x42, 0x00, 0x43, 0x01, 0, 0, 0, 24];
        structure.extend([0x42, 0x00, 0x3F, 0x08, 0, 0, 0, 16]);
        structure.extend(KEY);
        let of_the_structure = openssl::sha::sha256(&structure).to_vec();
        assert_eq!(found[1].digest_value.as_ref(), Some(&of_the_structure));
        assert_eq!(found[1].key_format_type, Some(transparent.into()));
    }

    #[test]
    fn what_is_not_seen_to_be_public_is_not_kept_as_a_public_key() {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let register = |format: KeyFormatType, der: Vec<u8>| {
            brought(&ManagedObject::PublicKey(KeyBlock::new(format, der)))
        };
        let pkcs1 = rsa.public_key_to_der_pkcs1().unwrap();
        let kept = register(KeyFormatType::Pkcs1, pkcs1.clone()).unwrap();
        assert!(kept.secret.is_none());
        assert!(contains(&kept.shell, &pkcs1));
        let x509 = rsa.public_key_to_der().unwrap();
        register(KeyFormatType::X509, x509).unwrap();

        // A private key that says it is a public one, and bytes that say
        // nothing.
        let private = rsa.private_key_to_der().unwrap();
        for (format, der) in [
            (KeyFormatType::Pkcs1, private.clone()),
            (KeyFormatType::X509, private),
            (KeyFormatType::Raw, pkcs1),
        ] {
            let refused = register(format, der).err().unwrap();
            assert_eq!(refused.reason, ResultReason::FeatureNotSupported);
        }
    }

    #[test]
    fn a_certificate_says_its_names_its_length_and_how_it_is_signed() {
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::x509::X509NameBuilder;

        let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "a test").unwrap();
        name.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, "one")
            .unwrap();
        name.append_entry_by_nid(Nid::ORGANIZATIONALUNITNAME, "two")
            .unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        let day = |after| openssl::asn1::Asn1Time::days_from_now(after).unwrap();
        builder.set_not_before(&day(0)).unwrap();
        builder.set_not_after(&day(1)).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let der = builder.build().to_der().unwrap();

        let certificate = Certificate::new(CertificateType::X509, der.clone());
        let brought = brought(&ManagedObject::Certificate(certificate)).unwrap();
        assert!(brought.secret.is_none());
        let said = &brought.said;
        let length = i32::try_from(der.len()).unwrap();
        let signed = DigitalSignatureAlgorithm::Sha256WithRsaEncryption.into();
        for expected in [
            Given::CertificateLength(length),
            Given::CertificateSubjectCn("a test".to_owned()),
            Given::CertificateIssuerCn("a test".to_owned()),
            Given::CertificateSubjectOu("one".to_owned()),
            Given::CertificateSubjectOu("two".to_owned()),
            Given::DigitalSignatureAlgorithm(signed),
            Given::CertificateType(CertificateType::X509.into()),
        ] {
            assert!(said.contains(&expected), "{expected:?}");
        }
        assert_eq!(digests(said)[0].key_format_type, None);

        let noise = Certificate::new(CertificateType::X509, b"not a certificate".to_vec());
        let refused = brought_err(&ManagedObject::Certificate(noise));
        assert_eq!(refused.reason, ResultReason::InvalidField);
    }

    fn brought_err(object: &ManagedObject) -> Refusal {
        brought(object).err().unwrap()
    }

    #[test]
    fn what_this_server_does_not_register_yet_is_said_so() {
        let wrapped = KeyBlock {
            key_value: Some(KeyValue::Wrapped(KEY.to_vec().into())),
            ..KeyBlock::raw(KEY.to_vec(), CryptographicAlgorithm::Aes, 128)
        };
        let private = KeyBlock::new(KeyFormatType::Pkcs8, KEY.to_vec());
        for object in [
            ManagedObject::SymmetricKey(wrapped),
            ManagedObject::PrivateKey(private),
        ] {
            let refused = brought_err(&object);
            assert_eq!(refused.reason, ResultReason::FeatureNotSupported);
        }
    }
}
