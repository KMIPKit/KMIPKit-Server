//! *Create* of a symmetric key, and *Destroy*: what a client asks, said to
//! the journal.
//!
//! The model of attributes arrives with the operations that read them.
//! Until then *Create* takes the three attributes a symmetric key cannot
//! be made without and refuses any other: an attribute that is accepted
//! and not kept would be a lie.

use kmipkit::Version;
use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::operations::{CreateRequest, DestroyRequest, Payload};
use kmipkit::protocol::{Error as Unreadable, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, Mask, ObjectType, ResultReason,
    State, Tag, UniqueIdentifier,
};
use kmipkit::ttlv::{self, Ttlv, Value};
use kmipkit_plugin::{CreateKey, Created, KeyClass, KeySpec, ObjectId};

use super::journal;
use super::{Core, catalogue_refusal};
use crate::door::{Call, seen};
use crate::store::{Attribute, JournalKind, Object, SearchKey, Stored};

/// The version every attribute is kept in: one form, whatever the version
/// of the request that brought it.
const KEPT_AS: Version = Version::V2_1;

fn refusal(reason: ResultReason, why: impl Into<String>) -> Refusal {
    Refusal::new(reason, why)
}

fn invalid(error: Unreadable) -> Refusal {
    refusal(ResultReason::InvalidMessage, error.to_string())
}

/// What *Create* needs of its request.
struct Wanted {
    algorithm: CryptographicAlgorithm,
    bits: u32,
    usage: CryptographicUsageMask,
}

/// Reads the attributes of a *Create*: the three that are needed, once
/// each, and no other.
fn wanted(attributes: &[Given]) -> Result<Wanted, Refusal> {
    let once = |already: bool, name: &str| match already {
        true => Err(refusal(
            ResultReason::AttributeSingleValued,
            format!("{name} is given more than once"),
        )),
        false => Ok(()),
    };
    let (mut algorithm, mut bits, mut usage) = (None, None, None);
    for attribute in attributes {
        match attribute {
            Given::CryptographicAlgorithm(value) => {
                once(algorithm.is_some(), "Cryptographic Algorithm")?;
                algorithm = Some(value.known().ok_or_else(|| {
                    let why = "unknown Cryptographic Algorithm";
                    refusal(ResultReason::InvalidAttributeValue, why)
                })?);
            }
            Given::CryptographicLength(value) => {
                once(bits.is_some(), "Cryptographic Length")?;
                bits = Some(
                    u32::try_from(*value)
                        .ok()
                        .filter(|bits| *bits > 0)
                        .ok_or_else(|| {
                            let why = "the Cryptographic Length is not a number of bits";
                            refusal(ResultReason::InvalidAttributeValue, why)
                        })?,
                );
            }
            Given::CryptographicUsageMask(value) => {
                once(usage.is_some(), "Cryptographic Usage Mask")?;
                usage = Some(*value);
            }
            other => {
                let name = other.tag().known().map_or("a vendor's", Enumeration::name);
                let why = format!("this server does not keep the attribute {name} yet");
                return Err(refusal(ResultReason::UnsupportedAttribute, why));
            }
        }
    }
    let missing = |name: &str| {
        let why = format!("a symmetric key needs the attribute {name}");
        refusal(ResultReason::InvalidField, why)
    };
    Ok(Wanted {
        algorithm: algorithm.ok_or_else(|| missing("Cryptographic Algorithm"))?,
        bits: bits.ok_or_else(|| missing("Cryptographic Length"))?,
        usage: usage.ok_or_else(|| missing("Cryptographic Usage Mask"))?,
    })
}

/// An attribute as the catalogue keeps it: named as the specification
/// names it, its value the whole item in TTLV, and a number to search by.
fn kept(attribute: &Given, number: i64) -> Result<Attribute, Refusal> {
    let failed = |_| catalogue_refusal("the server failed");
    let item = attribute.encode(KEPT_AS).map_err(failed)?;
    let name = attribute.tag().known().map_or("?", Enumeration::name);
    Ok(Attribute {
        name: name.to_owned(),
        value: ttlv::encode(&item).map_err(|_| catalogue_refusal("the server failed"))?,
        key: SearchKey::Number(number),
    })
}

/// A new *Unique Identifier*: a random UUID (RFC 9562, version 4).
fn new_id() -> Result<ObjectId, Refusal> {
    let mut bytes = [0_u8; 16];
    openssl::rand::rand_bytes(&mut bytes)
        .map_err(|_| catalogue_refusal("the server has no random numbers"))?;
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let (a, b, c, d, e) = (
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..],
    );
    Ok(ObjectId(format!("{a}-{b}-{c}-{d}-{e}")))
}

/// The *Unique Identifier* of a response.
fn identifier(id: &ObjectId, version: Version) -> Result<Ttlv, Refusal> {
    Identifier::Id(id.0.clone())
        .encode(Tag::UniqueIdentifier, version)
        .map_err(|_| catalogue_refusal("the server failed"))
}

impl Core {
    /// *Create*: a new symmetric key in the backend, and its object.
    pub(super) fn create(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = CreateRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                if request.object_type.known() != Some(ObjectType::SymmetricKey) {
                    let why = "Create makes symmetric keys";
                    return Err(refusal(ResultReason::InvalidObjectType, why));
                }
                if request.protection_storage_masks.is_some() {
                    let why = "this server does not choose where a key is protected";
                    return Err(refusal(ResultReason::FeatureNotSupported, why));
                }
                wanted(&request.attributes)
            });
        let wanted = match read {
            Ok(wanted) => wanted,
            Err(refused) => return self.refuse(call, refused),
        };

        let id = match new_id() {
            Ok(id) => id,
            Err(refused) => return self.refuse(call, refused),
        };
        let object_type = Value::Enumeration(ObjectType::SymmetricKey.value());
        let payload = identifier(&id, call.version)
            .map(|identifier| vec![Ttlv::new(Tag::ObjectType, object_type), identifier]);
        let payload = match payload {
            // Asked before anything changes (decision 0013, point 8).
            Ok(payload) if call.fits(&payload) => payload,
            Ok(_) => {
                let why = "the response does not fit in the Maximum Response Size";
                return self.refuse(call, refusal(ResultReason::ResponseTooLarge, why));
            }
            Err(refused) => return self.refuse(call, refused),
        };

        let spec = KeySpec::new(
            KeyClass::Symmetric,
            Some(wanted.algorithm.into()),
            wanted.bits,
        );
        // *Extractable* is true unless the client says otherwise, and it
        // cannot say it yet (KMIP 2.1, section 4.20).
        let request = CreateKey::new(id.clone(), spec, wanted.usage, true);
        let owner = call.client.to_owned();
        let object = |created: &Created| {
            // What the backend made, which is what it was asked for
            // (`checked` sees to it).
            let spec = &created.facts.spec;
            let algorithm = spec.algorithm.unwrap_or(wanted.algorithm.into());
            let attributes = [
                kept(
                    &Given::CryptographicAlgorithm(algorithm),
                    algorithm.value().into(),
                ),
                kept(
                    &Given::CryptographicLength(i32::try_from(spec.length_bits).unwrap_or(0)),
                    spec.length_bits.into(),
                ),
                kept(
                    &Given::CryptographicUsageMask(wanted.usage),
                    wanted.usage.bits().into(),
                ),
            ];
            Object {
                id: id.clone(),
                object_type: ObjectType::SymmetricKey.into(),
                state: State::PreActive.into(),
                owner: owner.clone(),
                key: Some(created.key.clone()),
                class: Some(KeyClass::Symmetric),
                format: None,
                public: None,
                // Three attributes of fixed types: writing them cannot fail.
                attributes: attributes.into_iter().flatten().collect(),
            }
        };
        self.journal_create(
            &journal::Asked::of(call),
            &id,
            JournalKind::Create,
            |backend, context| backend.create_key(context, &request),
            object,
        )?;
        *call.placeholder = Some(id.0);
        Ok(payload)
    }

    /// *Destroy*: the key of an object is gone from the backend, and the
    /// object says so.
    pub(super) fn destroy(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let id = DestroyRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                match request.unique_identifier {
                    Some(Identifier::Id(id)) => Ok(id),
                    // Without one, in KMIP 2.x; said so, in KMIP 3.0.
                    None => call.placeholder.clone().ok_or(None),
                    Some(Identifier::Placeholder(which))
                        if which.known() == Some(UniqueIdentifier::IdPlaceholder) =>
                    {
                        call.placeholder.clone().ok_or(None)
                    }
                    Some(_) => Err(Some("this server finds an object by its Unique Identifier")),
                }
                .map_err(|why| {
                    let why = why.unwrap_or("no operation of this batch has left an object");
                    refusal(ResultReason::InvalidField, why)
                })
            });
        let id = match id {
            Ok(id) => ObjectId(id),
            Err(refused) => return self.refuse(call, refused),
        };
        let payload = match identifier(&id, call.version) {
            Ok(identifier) if call.fits(std::slice::from_ref(&identifier)) => vec![identifier],
            Ok(_) => {
                let why = "the response does not fit in the Maximum Response Size";
                return self.refuse(call, refusal(ResultReason::ResponseTooLarge, why));
            }
            Err(refused) => return self.refuse(call, refused),
        };

        let (permissions, client) = (call.permissions, call.client);
        let allowed = |stored: Option<&Stored>| {
            let found = stored.map(|stored| (stored.object.owner.as_str(), &stored.object));
            let object = seen(permissions, client, found)?;
            // KMIP 2.1, section 6.1.15: only a key that is not in use.
            match object.state.known() {
                Some(State::PreActive | State::Deactivated | State::Compromised) => {}
                Some(State::Destroyed | State::DestroyedCompromised) => {
                    let why = "the object is destroyed already";
                    return Err(refusal(ResultReason::ObjectDestroyed, why));
                }
                _ => {
                    let why = "an object in use is deactivated before it is destroyed";
                    return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
                }
            }
            // An object the catalogue keeps whole: no operation makes one
            // yet, and nothing of it is in the backend.
            let why = "this server cannot destroy this kind of object yet";
            let no_key = || refusal(ResultReason::FeatureNotSupported, why);
            object.key.clone().ok_or_else(no_key)
        };
        self.journal_destroy(&journal::Asked::of(call), &id, allowed)?;
        *call.placeholder = Some(id.0);
        Ok(payload)
    }
}
