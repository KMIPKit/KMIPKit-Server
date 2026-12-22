//! *Create* of a symmetric key, *Get Attributes* and *Destroy*: what a
//! client asks, said to the catalogue and to the journal.

use std::time::Instant;

use kmipkit::Version;
use kmipkit::protocol::attributes::Attribute as Given;
use kmipkit::protocol::operations::{CreateRequest, DestroyRequest, GetAttributesRequest, Payload};
use kmipkit::protocol::{Error as Unreadable, Identifier};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, KeyFormatType, ObjectType,
    ResultReason, State, Tag, UniqueIdentifier,
};
use kmipkit::ttlv::{Ttlv, Value};
use kmipkit_plugin::{CreateKey, Created, KeyClass, KeySpec, ObjectId};

use super::journal;
use super::{Core, TENANT, attributes, catalogue_refusal, outcome};
use crate::door::{Call, seen};
use crate::store::{Attribute, AuditLine, JournalKind, Object, StoreError, Stored};

pub(super) fn refusal(reason: ResultReason, why: impl Into<String>) -> Refusal {
    Refusal::new(reason, why)
}

pub(super) fn invalid(error: Unreadable) -> Refusal {
    refusal(ResultReason::InvalidMessage, error.to_string())
}

/// What *Create* needs of its request.
struct Wanted {
    algorithm: CryptographicAlgorithm,
    bits: u32,
    usage: CryptographicUsageMask,
    extractable: bool,
    sensitive: bool,
    fresh: bool,
    /// The other attributes the client gives, as the catalogue keeps them.
    rows: Vec<Attribute>,
    /// Whether one of them is a date that moves the state by itself.
    dated: bool,
}

/// The first value of an attribute among those a client gave.
macro_rules! first {
    ($given:expr, $attribute:ident) => {
        $given.iter().find_map(|attribute| match attribute {
            Given::$attribute(value) => Some(value.clone()),
            _ => None,
        })
    };
}

/// Reads the attributes of a *Create*: those a symmetric key cannot be
/// made without, and any other this server keeps
/// ([`attributes::given`]).
fn wanted(attributes: &[Given]) -> Result<Wanted, Refusal> {
    let given = attributes::given(attributes)?;
    let missing = |name: &str| {
        let why = format!("a symmetric key needs the attribute {name}");
        refusal(ResultReason::InvalidField, why)
    };
    let algorithm = first!(given, CryptographicAlgorithm)
        .ok_or_else(|| missing("Cryptographic Algorithm"))?
        .known()
        .ok_or_else(|| {
            let why = "unknown Cryptographic Algorithm";
            refusal(ResultReason::InvalidAttributeValue, why)
        })?;
    let bits = first!(given, CryptographicLength)
        .ok_or_else(|| missing("Cryptographic Length"))
        .and_then(|bits| {
            let bits = u32::try_from(bits).ok().filter(|bits| *bits > 0);
            bits.ok_or_else(|| {
                let why = "the Cryptographic Length is not a number of bits";
                refusal(ResultReason::InvalidAttributeValue, why)
            })
        })?;
    let usage =
        first!(given, CryptographicUsageMask).ok_or_else(|| missing("Cryptographic Usage Mask"))?;
    // These the server writes itself, with what the backend made.
    let written = |attribute: &&Given| {
        matches!(
            attribute,
            Given::CryptographicAlgorithm(_)
                | Given::CryptographicLength(_)
                | Given::Extractable(_)
                | Given::Sensitive(_)
                | Given::Fresh(_)
        )
    };
    let rows = given.iter().filter(|attribute| !written(attribute));
    Ok(Wanted {
        algorithm,
        bits,
        usage,
        // KMIP 2.1, sections 4.23, 4.55 and 4.24: true, false and true
        // "if not provided by the client".
        extractable: first!(given, Extractable).unwrap_or(true),
        sensitive: first!(given, Sensitive).unwrap_or(false),
        fresh: first!(given, Fresh).unwrap_or(true),
        rows: rows.map(attributes::kept).collect::<Result<_, _>>()?,
        dated: given.iter().any(|attribute| {
            matches!(
                attribute,
                Given::ActivationDate(_) | Given::DeactivationDate(_) | Given::ProtectStopDate(_)
            )
        }),
    })
}

/// The object a request names: by its *Unique Identifier* or, in KMIP
/// 2.x, by giving none, which is the *ID Placeholder* (KMIP 2.1, section
/// 6.1: the object an earlier item of the batch left).
pub(super) fn named(call: &Call<'_>, id: Option<Identifier>) -> Result<ObjectId, Refusal> {
    match id {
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
    .map(ObjectId)
    .map_err(|why| {
        let why = why.unwrap_or("no operation of this batch has left an object");
        refusal(ResultReason::InvalidField, why)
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
pub(super) fn identifier(id: &ObjectId, version: Version) -> Result<Ttlv, Refusal> {
    Identifier::Id(id.0.clone())
        .encode(Tag::UniqueIdentifier, version)
        .map_err(|_| catalogue_refusal("the server failed"))
}

/// The answer when a response would not fit (decision 0013, point 8).
pub(super) fn too_large() -> Refusal {
    let why = "the response does not fit in the Maximum Response Size";
    refusal(ResultReason::ResponseTooLarge, why)
}

impl Core {
    /// Whether the backend has a state of its own for each key, which the
    /// server takes every change of state to (the contract, `set_state`).
    pub(super) fn keeps_state(&self) -> bool {
        self.gate.capabilities().keeps.contains(&Tag::State)
    }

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
                let wanted = wanted(&request.attributes)?;
                // shortcut: a backend with states of its own is told of a
                // change when an operation makes it, and nothing tells it
                // that a date has come. It gets no such date until a task
                // of the server does that: with the first plugin that
                // keeps State.
                if wanted.dated && self.keeps_state() {
                    let why = "the backend keeps the state of its keys, and this server does \
                               not move it by a date yet";
                    return Err(refusal(ResultReason::FeatureNotSupported, why));
                }
                Ok(wanted)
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
            Ok(_) => return self.refuse(call, too_large()),
            Err(refused) => return self.refuse(call, refused),
        };

        let spec = KeySpec::new(
            KeyClass::Symmetric,
            Some(wanted.algorithm.into()),
            wanted.bits,
        );
        let request = CreateKey::new(id.clone(), spec, wanted.usage, wanted.extractable);
        let owner = call.client.to_owned();
        let now = attributes::now();
        let object = |created: &Created| {
            // What the backend made, which is what it was asked for
            // (`checked` sees to it).
            let facts = &created.facts;
            let algorithm = facts.spec.algorithm.unwrap_or(wanted.algorithm.into());
            let mut made = vec![
                Given::CryptographicAlgorithm(algorithm),
                Given::CryptographicLength(i32::try_from(facts.spec.length_bits).unwrap_or(0)),
                // KMIP 2.1, section 4.26: the default of a symmetric key.
                Given::KeyFormatType(KeyFormatType::Raw.into()),
                // Section 4.38: the server made it, so it is when the
                // object was first created.
                Given::OriginalCreationDate(now),
            ];
            // Section 4.21: the server has a Digest if the backend gives
            // it one (the contract, `KeyFacts::digests`).
            made.extend(facts.digests.iter().cloned().map(Given::Digest));
            made.extend(attributes::born(&attributes::Born {
                id: &id,
                now,
                // A key the backend would not give is not extractable,
                // whatever was asked.
                extractable: wanted.extractable && facts.extractable,
                sensitive: wanted.sensitive,
                fresh: wanted.fresh,
            }));
            // Values of fixed types, and a Digest of the plugin: a row
            // that cannot be written is an attribute less, not a key lost.
            let made = made.iter().filter_map(|made| attributes::kept(made).ok());
            Object {
                id: id.clone(),
                object_type: ObjectType::SymmetricKey.into(),
                state: State::PreActive.into(),
                owner: owner.clone(),
                key: Some(created.key.clone()),
                class: Some(KeyClass::Symmetric),
                format: None,
                public: None,
                attributes: made.chain(wanted.rows.iter().cloned()).collect(),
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

    /// The object a client names, for an operation that only reads: as
    /// the catalogue has it, if the client may see it.
    pub(super) fn look(&self, call: &Call<'_>, id: &ObjectId) -> Result<Stored, Refusal> {
        let stored = self.transact(|tx| tx.object(TENANT, id)).map_err(|error| {
            log::error!("request {}: the catalogue: {error}", call.correlation);
            catalogue_refusal("the catalogue is not available")
        })?;
        let owner = stored.as_ref().map(|stored| stored.object.owner.clone());
        seen(call.permissions, call.client, owner.as_deref().zip(stored))
    }

    /// Answers what an operation that changes nothing in the backend
    /// found, after its line of the audit trail, which names the object.
    pub(super) fn answer<T>(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        found: Result<T, Refusal>,
    ) -> Result<T, Refusal> {
        self.audit_line(&AuditLine {
            request: call.request,
            client: Some(call.client.to_owned()),
            operation: call.item.operation.to_string(),
            object: Some(id.clone()),
            outcome: Some(outcome(found.as_ref().err())),
        })?;
        found
    }

    /// Changes an object in the catalogue alone: one transaction, with its
    /// line of the audit trail, and nothing for the backend.
    ///
    /// `change` is given what the catalogue has under `id`, which may be
    /// nothing, and answers the object as it is to be, or why the client
    /// is refused. While an operation of the journal has the object, the
    /// request waits, until its deadline: that operation looked at the
    /// object when it began, and ends with what it saw.
    pub(super) fn alter(
        &self,
        call: &Call<'_>,
        id: &ObjectId,
        change: impl Fn(Option<&Stored>) -> Result<Object, Refusal>,
    ) -> Result<(), Refusal> {
        let deadline = Instant::now() + self.settings.call_timeout;
        let line = |refused: Option<&Refusal>| AuditLine {
            request: call.request,
            client: Some(call.client.to_owned()),
            operation: call.item.operation.to_string(),
            object: Some(id.clone()),
            outcome: Some(outcome(refused)),
        };
        loop {
            let done = self.transact(|tx| {
                let stored = tx.object(TENANT, id)?;
                let changed = change(stored.as_ref());
                let (Ok(object), Some(stored)) = (&changed, &stored) else {
                    let refused = changed
                        .err()
                        .unwrap_or_else(|| catalogue_refusal("the object is not in the catalogue"));
                    tx.audit(TENANT, &[line(Some(&refused))])?;
                    return Ok(Err(refused));
                };
                if tx.journal_open_on(TENANT, id)?.is_some() {
                    return Err(StoreError::Busy);
                }
                tx.replace_object(TENANT, stored.version, object)?;
                tx.audit(TENANT, &[line(None)])?;
                Ok(Ok(()))
            });
            match done {
                Ok(answer) => return answer,
                Err(StoreError::Busy) if Instant::now() < deadline => {
                    std::thread::sleep(journal::BUSY_EVERY);
                }
                Err(StoreError::Busy) => {
                    let why = "another operation on this object is not finished";
                    return Err(catalogue_refusal(why));
                }
                Err(error) => {
                    // The change and its line are saved together or not at
                    // all, and a commit that is cut does not say which.
                    log::error!("request {}: the catalogue: {error}", call.correlation);
                    let why = "the catalogue failed: read the object to see whether it changed";
                    return Err(catalogue_refusal(why));
                }
            }
        }
    }

    /// *Get Attributes* (KMIP 2.1, section 6.1.20; 3.0, section 6.1.26):
    /// the attributes a client names, or all of them when it names none,
    /// as the version of its request writes them. One the object does not
    /// have is not in the answer.
    pub(super) fn get_attributes(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let read = GetAttributesRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| {
                let id = named(call, request.unique_identifier)?;
                Ok((id, request.attribute_references))
            });
        let (id, references) = match read {
            Ok(read) => read,
            Err(refused) => return self.refuse(call, refused),
        };
        let found = self.look(call, &id).and_then(|stored| {
            let mut said = attributes::all(&stored.object, call.version, attributes::now())?;
            if !references.is_empty() {
                let named = |attribute: &Given| {
                    let names = |reference| attributes::names(reference, attribute);
                    references.iter().any(names)
                };
                said.retain(named);
            }
            let failed = |_| catalogue_refusal("the server failed");
            let said = Given::encode_all(Tag::Attributes, &said, call.version).map_err(failed)?;
            let payload = vec![identifier(&id, call.version)?, said];
            match call.fits(&payload) {
                true => Ok(payload),
                false => Err(too_large()),
            }
        });
        let payload = self.answer(call, &id, found)?;
        *call.placeholder = Some(id.0);
        Ok(payload)
    }

    /// *Destroy*: the key of an object is gone from the backend, and the
    /// object says so.
    pub(super) fn destroy(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        let id = DestroyRequest::decode(&call.item.payload, call.version)
            .map_err(invalid)
            .and_then(|request| named(call, request.unique_identifier));
        let id = match id {
            Ok(id) => id,
            Err(refused) => return self.refuse(call, refused),
        };
        let payload = match identifier(&id, call.version) {
            Ok(identifier) if call.fits(std::slice::from_ref(&identifier)) => vec![identifier],
            Ok(_) => return self.refuse(call, too_large()),
            Err(refused) => return self.refuse(call, refused),
        };

        let (permissions, client, version) = (call.permissions, call.client, call.version);
        let allowed = |stored: Option<&Stored>| {
            let found = stored.map(|stored| (stored.object.owner.as_str(), &stored.object));
            let object = seen(permissions, client, found)?;
            // KMIP 2.1, section 6.1.15: only a key that is not in use,
            // which the dates may have made it since the last operation.
            match attributes::state_of(object, version, attributes::now())? {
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
