//! *Encrypt* and *Decrypt* (KMIP 2.0 and 2.1, sections 6.1.17 and 6.1.11;
//! 3.0, sections 6.1.23 and 6.1.16) with a symmetric key the backend
//! keeps (decisions 0026 and 0028).
//!
//! The backend computes, with the key it holds: the key never comes here.
//! The core says whether the key may be used, and keeps what KMIP asks
//! between the requests of long data.
//!
//! Nothing here writes what is encrypted or decrypted, an IV, additional
//! data or a tag anywhere but in the call to the backend and in the
//! answer: `Asked`, `Stream` and the types of the contract that carry
//! them are never formatted. The buffers of the data are `Secret`, which
//! erases them however they are dropped.

use std::collections::HashMap;
use std::sync::{MutexGuard, PoisonError};
use std::time::Instant;

use kmipkit::Secret;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::{Attribute as Given, CryptographicParameters, UsageLimits};
use kmipkit::protocol::operations::{
    Data, DecryptRequest, DecryptResponse, EncryptRequest, EncryptResponse, Payload,
};
use kmipkit::s2c::Refusal;
use kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, Mask, ObjectType,
    ResultReason, State, UsageLimitsUnit,
};
use kmipkit::ttlv::Ttlv;
use kmipkit_plugin::{Crypt, Crypted, Direction, ErrorKind, KeyRef, ObjectId, Step, StreamRef};

use super::operations::{first, invalid, named, refusal, too_large, visible};
use super::{Core, attributes, backend_refusal, catalogue_refusal, journal, outcome};
use crate::door::Call;
use crate::store::Object;

/// The *Correlation Value* of long data: bytes of the system's random
/// source, so that nobody guesses that of another.
type Correlation = [u8; 16];

/// The long data between two of their requests.
pub(super) type Streams = HashMap<Correlation, Stream>;

/// Long data between two of its requests.
pub(super) struct Stream {
    /// Whose it is: no other client goes on with it.
    client: String,
    /// The object whose key it began with, and what is done with it.
    object: ObjectId,
    direction: Direction,
    /// The parameters it began with, which are those of every piece.
    parameters: CryptographicParameters,
    /// Where the backend has it.
    backend: StreamRef,
    /// The tag to verify at the end. KMIP gives it with the first request
    /// (2.1, table 196: "this data MUST be supplied on the initial Decrypt
    /// request"), and the contract with the last piece.
    tag: Option<Vec<u8>>,
    /// The clear data the client is not given until the tag verifies, one
    /// buffer for each piece: one that grew would leave copies behind.
    /// `None` when there is no tag to wait for.
    held: Option<Vec<Secret<Vec<u8>>>>,
    /// How much data has come, in all its requests.
    bytes: usize,
    /// When its last request came.
    touched: Instant,
}

/// The long data a request leaves half way, if it does, and its name.
type GoesOn = Option<(Correlation, Stream)>;

/// Which part of the data a request brings.
#[derive(Debug, PartialEq, Eq)]
enum Part {
    Whole,
    First,
    Next(Vec<u8>),
    Last(Vec<u8>),
}

impl Part {
    /// As the three fields of the request say it.
    fn of(
        correlation: Option<Vec<u8>>,
        init: Option<bool>,
        last: Option<bool>,
    ) -> Result<Part, Refusal> {
        let why = match (correlation, init == Some(true), last == Some(true)) {
            (None, false, false) | (None, true, true) => return Ok(Part::Whole),
            (None, true, false) => return Ok(Part::First),
            (Some(value), false, false) => return Ok(Part::Next(value)),
            (Some(value), false, true) => return Ok(Part::Last(value)),
            // Never taken for whole data: it would be the end of some
            // other, encrypted as if it were all.
            (None, false, true) => "the Final Indicator needs the Correlation Value of the data",
            (Some(_), true, _) => "data that has a Correlation Value has begun already",
        };
        Err(refusal(ResultReason::InvalidField, why))
    }

    fn begins(&self) -> bool {
        matches!(self, Part::Whole | Part::First)
    }
}

/// What a request asks. It has no `Debug`: it holds the data.
struct Asked {
    id: ObjectId,
    parameters: Option<CryptographicParameters>,
    data: Secret<Vec<u8>>,
    iv: Option<Vec<u8>>,
    aad: Option<Vec<u8>>,
    tag: Option<Vec<u8>>,
    part: Part,
}

impl Asked {
    fn encrypt(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request = EncryptRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            data: given(request.data, &part)?,
            iv: request.iv_counter_nonce,
            aad: request.authenticated_encryption_additional_data,
            tag: None,
            part,
        })
    }

    fn decrypt(call: &Call<'_>) -> Result<Asked, Refusal> {
        let request = DecryptRequest::decode(&call.item.payload, call.version).map_err(invalid)?;
        let part = Part::of(
            request.correlation_value,
            request.init_indicator,
            request.final_indicator,
        )?;
        Ok(Asked {
            id: named(call, request.unique_identifier)?,
            parameters: request.cryptographic_parameters,
            data: given(request.data, &part)?,
            iv: request.iv_counter_nonce,
            aad: request.authenticated_encryption_additional_data,
            tag: request.authenticated_encryption_tag,
            part,
        })
    }
}

/// The data of a request: "Yes for single-part. No for multi-part" (KMIP
/// 2.1, tables 196 and 214).
fn given(data: Option<Data>, part: &Part) -> Result<Secret<Vec<u8>>, Refusal> {
    match data {
        Some(Data::Bytes(bytes)) => Ok(bytes),
        None if *part == Part::Whole => Err(refusal(
            ResultReason::InvalidMessage,
            "the request has no Data",
        )),
        None => Ok(Secret::new(Vec::new())),
        Some(_) => {
            let why = "this server does not take the output of another item as the Data of one";
            Err(refusal(ResultReason::FeatureNotSupported, why))
        }
    }
}

/// What the core must know of a cipher: whether it takes an IV, and
/// whether it is known to have no tag. What is not known is treated as
/// having one, so that its clear data waits for it.
fn takes_iv_and_no_tag(
    parameters: &CryptographicParameters,
    of_the_key: Option<CryptographicAlgorithm>,
) -> (bool, bool) {
    use BlockCipherMode as M;
    match parameters.block_cipher_mode.map(|mode| mode.known()) {
        Some(Some(M::Ecb)) => (false, true),
        Some(Some(M::Cbc | M::Pcbc | M::Cfb | M::Ofb | M::Ctr | M::Xts)) => (true, true),
        Some(Some(M::Gcm | M::Ccm | M::Aead)) => (true, false),
        Some(_) => (false, false),
        None => match of_the_key {
            Some(CryptographicAlgorithm::ChaCha20) => (true, true),
            Some(CryptographicAlgorithm::ChaCha20Poly1305) => (true, false),
            // A block cipher with no mode: the backend refuses it.
            _ => (false, false),
        },
    }
}

/// The *Tag Length*s the server takes, in bytes: those NIST SP 800-38D
/// allows for any use, which are those of the test cases CS-BC-M-GCM.
const TAGS: std::ops::RangeInclusive<i32> = 12..=16;

/// What a request that begins must bring, or must not, for the parameters
/// it is done with. The rest of the parameters is the backend's to judge.
fn begins_well(
    direction: Direction,
    asked: &Asked,
    parameters: &CryptographicParameters,
    of_the_key: Option<CryptographicAlgorithm>,
) -> Result<(), Refusal> {
    let (takes_iv, no_tag) = takes_iv_and_no_tag(parameters, of_the_key);
    if parameters
        .tag_length
        .is_some_and(|bytes| !TAGS.contains(&bytes))
    {
        // The specification lists *Bad Cryptographic Parameters*, and the
        // test cases of the three versions expect this one of a tag of 1
        // and of 32 bytes (CS-BC-M-GCM-1 and 2, CHACHA20POLY1305-1).
        let why = "the Tag Length is not from 12 to 16 bytes";
        return Err(refusal(ResultReason::GeneralFailure, why));
    }
    let missing = |what: &str| {
        // The test cases CS-BC-M-11, 12 and 13 of the three versions
        // expect *Invalid Message* of a Decrypt with no IV, where the
        // specification has *Missing Initialization Vector*.
        let why = format!("to decrypt so, the request must have the {what}");
        Err(refusal(ResultReason::InvalidMessage, why))
    };
    match direction {
        Direction::Decrypt if takes_iv && asked.iv.is_none() => missing("IV/Counter/Nonce"),
        Direction::Decrypt if takes_iv && !no_tag && asked.tag.is_none() => {
            missing("Authenticated Encryption Tag")
        }
        Direction::Decrypt if no_tag && asked.tag.is_some() => {
            let why = "a tag is given, and nothing here verifies it";
            Err(refusal(ResultReason::BadCryptographicParameters, why))
        }
        // KMIP 2.1, section 6.1.17: the IV may be omitted if the
        // parameters say that the server makes it. Where they do not say
        // it, the server makes it all the same and answers it; where they
        // say that it does not, the request lacks it.
        Direction::Encrypt
            if takes_iv && asked.iv.is_none() && parameters.random_iv == Some(false) =>
        {
            let why = "the request has no IV/Counter/Nonce, and Random IV is false";
            Err(refusal(ResultReason::MissingInitializationVector, why))
        }
        _ => Ok(()),
    }
}

/// Whether a key in `state` may be used, which is decision 0028: the rule
/// is of protecting (*Encrypt*) and of processing what is protected
/// (*Decrypt*), and not of each operation. Answers the state if the use
/// needs the special permission of the client, for its audit line.
///
/// NIST SP 800-57 Part 1 Rev. 5, sections 7.1 to 7.6, and KMIP 2.1, section
/// 4.57. Only an Active key protects, and no permission changes that. A
/// Deactivated key processes "when special permission is granted", and a
/// Compromised one "in a client that is trusted to use managed objects that
/// have been compromised".
fn state_allows(
    call: &Call<'_>,
    state: Option<State>,
    kept: &[Given],
    protects: bool,
) -> Result<Option<State>, Refusal> {
    let special = match state {
        Some(State::Active) => return Ok(None),
        Some(state @ (State::Deactivated | State::Compromised)) if !protects => state,
        _ => {
            let state = state.map_or("of an unknown state".to_owned(), |state| {
                format!("{state:?}")
            });
            let what = if protects {
                "protects nothing"
            } else {
                "is not used"
            };
            let why = format!("a key that is {state} {what}");
            return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
        }
    };
    // "The object SHALL be transitioned to the Active state prior to being
    // used for any cryptographic purpose": a key can be compromised before.
    let compromised = first!(kept, CompromiseDate).unwrap_or(i64::MAX);
    if !first!(kept, ActivationDate).is_some_and(|date| date <= compromised) {
        let why = format!("a key that is {special:?} and never was Active is not used");
        return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
    }
    if !call.permissions.processes_with(call.client, special) {
        let why = format!("the client has no permission to use a key that is {special:?}");
        return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
    }
    Ok(Some(special))
}

/// What the use of a key needs of its object.
struct Usable {
    /// The key in the backend.
    key: KeyRef,
    kept: Vec<Given>,
    /// The state whose special permission the use needed, if it did.
    special: Option<State>,
}

/// Whether the key of an object may be used now, by the client that asks.
fn usable(call: &Call<'_>, object: &Object, direction: Direction) -> Result<Usable, Refusal> {
    match object.object_type.known() {
        Some(ObjectType::SymmetricKey) => {}
        Some(ObjectType::PublicKey | ObjectType::PrivateKey) => {
            let why = "this server encrypts and decrypts with symmetric keys";
            return Err(refusal(ResultReason::FeatureNotSupported, why));
        }
        _ => {
            let why = "the object is not a key to encrypt or decrypt with";
            return Err(refusal(ResultReason::InvalidObjectType, why));
        }
    }
    let (kept, now) = (attributes::read_all(object)?, attributes::now());
    let state = attributes::state_at(object.state.known(), &kept, call.version, now);
    // What is not known to process is held to the rule of what protects.
    let special = state_allows(call, state, &kept, direction != Direction::Decrypt)?;
    // Section 4.40: before the Process Start Date nothing is processed.
    // Section 4.41: from the Protect Stop Date nothing is protected.
    let (needed, out_of_time) = match direction {
        Direction::Encrypt => (
            CryptographicUsageMask::ENCRYPT,
            first!(kept, ProtectStopDate)
                .is_some_and(|date| date <= now)
                .then_some("the Protect Stop Date of the key has been reached"),
        ),
        Direction::Decrypt => (
            CryptographicUsageMask::DECRYPT,
            first!(kept, ProcessStartDate)
                .is_some_and(|date| date > now)
                .then_some("the Process Start Date of the key has not been reached"),
        ),
    };
    if let Some(why) = out_of_time {
        return Err(refusal(ResultReason::WrongKeyLifecycleState, why));
    }
    if !first!(kept, CryptographicUsageMask).is_some_and(|mask| mask.contains(needed)) {
        let why = "the Cryptographic Usage Mask of the key does not allow it";
        let reason = ResultReason::IncompatibleCryptographicUsageMask;
        return Err(refusal(reason, why));
    }
    let key = object.key.clone().ok_or_else(|| {
        let why = "the backend has no key of this object";
        refusal(ResultReason::KeyValueNotPresent, why)
    })?;
    Ok(Usable { key, kept, special })
}

/// How many units of its *Usage Limits* an encryption takes (KMIP 2.1,
/// section 4.59): its bytes, or one for the whole of the data, however
/// many requests it comes in.
fn units(limits: &UsageLimits, asked: &Asked) -> Result<i64, Refusal> {
    match limits.unit.known() {
        Some(UsageLimitsUnit::Byte) => Ok(i64::try_from(asked.data.len()).unwrap_or(i64::MAX)),
        Some(UsageLimitsUnit::Object) => Ok(asked.part.begins().into()),
        _ => {
            let why = "this server does not count the unit of the Usage Limits of the key";
            Err(refusal(ResultReason::FeatureNotSupported, why))
        }
    }
}

/// The one answer to a *Correlation Value* that is not good, which does
/// not say why: it was never given, it is of another client, of another
/// key or of the other operation, its data ended, it waited too long, or
/// another request is using it.
fn no_such_stream() -> Refusal {
    let why = "no data of this client and this key goes on with this Correlation Value";
    refusal(ResultReason::InvalidCorrelationValue, why)
}

fn server_limit(why: &str) -> Refusal {
    refusal(ResultReason::ServerLimitExceeded, why)
}

impl Core {
    /// *Encrypt*.
    pub(super) fn encrypt(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.crypt(call, Direction::Encrypt, Asked::encrypt(call))
    }

    /// *Decrypt*.
    pub(super) fn decrypt(&self, call: &mut Call<'_>) -> Result<Vec<Ttlv>, Refusal> {
        self.crypt(call, Direction::Decrypt, Asked::decrypt(call))
    }

    fn crypt(
        &self,
        call: &Call<'_>,
        direction: Direction,
        read: Result<Asked, Refusal>,
    ) -> Result<Vec<Ttlv>, Refusal> {
        let asked = match read {
            Ok(asked) => asked,
            Err(refused) => return self.refuse(call, refused),
        };
        // Read again for each request of long data: a key that was
        // revoked in between is not used for the rest of it, unless the
        // client has the permission its new state asks for.
        let ready = self.look(call, &asked.id).and_then(|stored| {
            let key = usable(call, &stored.object, direction)?;
            let work = self.work(call, direction, &asked, &key.kept)?;
            // Only what protects is limited (section 4.59).
            let units = match first!(key.kept, UsageLimits) {
                Some(limits) if direction == Direction::Encrypt => units(&limits, &asked)?,
                _ => 0,
            };
            Ok((key, work, units))
        });
        let (Usable { key, special, .. }, work, units) = match ready {
            Ok(ready) => ready,
            Err(refused) => return self.answer(call, &asked.id, Err(refused)),
        };
        if units > 0 {
            self.allocate(call, &asked, units)?;
        }
        let done = self.run_part(call, direction, &asked, &key, work);
        let (done, goes_on) = match done {
            Ok((payload, goes_on)) => (Ok(payload), goes_on),
            Err(refused) => (Err(refused), None),
        };
        // The audit trail tells a use that needed a special permission from
        // an ordinary one, also when the backend then failed.
        let mut said = outcome(done.as_ref().err());
        if let Some(state) = special {
            said.push_str(&format!(" ({state:?} key)"));
        }
        let payload = self.answer_said(call, &asked.id, said, done)?;
        // Only now: a client that is refused, because its answer does not
        // fit or its line was not written, may send the piece again, and
        // the backend has had it once.
        if let Some((name, stream)) = goes_on {
            self.streams().insert(name, stream);
        }
        Ok(payload)
    }

    /// What a request goes on with: the parameters of new data, or the
    /// long data it names, which it takes out of the table. It is put back
    /// if the request ends well: a request that fails from here on ends
    /// the long data, and two at once do not both use it.
    fn work(
        &self,
        call: &Call<'_>,
        direction: Direction,
        asked: &Asked,
        kept: &[Given],
    ) -> Result<Work, Refusal> {
        let most = self.settings.stream_max_bytes;
        let (Part::Next(value) | Part::Last(value)) = &asked.part else {
            // Those of the request, whole, or else those of the key: "if
            // there are no Cryptographic Parameters associated with the
            // Managed Cryptographic Object and the algorithm requires
            // parameters then the operation SHALL return with a Result
            // Status of Operation Failed", which the backend says.
            let parameters = asked.parameters.clone();
            let parameters = parameters.or_else(|| first!(kept, CryptographicParameters));
            let parameters = parameters.unwrap_or_default();
            let algorithm = first!(kept, CryptographicAlgorithm).and_then(|known| known.known());
            begins_well(direction, asked, &parameters, algorithm)?;
            if asked.part == Part::First {
                if asked.data.len() > most {
                    return Err(server_limit(
                        "the data is more than the server takes in parts",
                    ));
                }
                let streams = self.streams();
                let of_the_client = |stream: &&Stream| stream.client == call.client;
                if streams.values().filter(of_the_client).count()
                    >= self.settings.streams_per_client
                {
                    let why = "the client has as much data half way as the server allows";
                    return Err(server_limit(why));
                }
            }
            let (_, no_tag) = takes_iv_and_no_tag(&parameters, algorithm);
            return Ok(Work::New { parameters, no_tag });
        };
        let mut streams = self.streams();
        let name = Correlation::try_from(value.as_slice()).map_err(|_| no_such_stream())?;
        let good = streams.get(&name).is_some_and(|stream| {
            stream.client == call.client
                && stream.object == asked.id
                && stream.direction == direction
        });
        let stream = good.then(|| streams.remove(&name)).flatten();
        let stream = stream.ok_or_else(no_such_stream)?;
        drop(streams);
        // A client may say the parameters again (CS-BC-M-GCM-3 does), and
        // not others.
        if asked
            .parameters
            .as_ref()
            .is_some_and(|said| *said != stream.parameters)
            || asked.iv.is_some()
            || asked.aad.is_some()
            || asked.tag.is_some()
        {
            let why = "the parameters, the IV, the additional data and the tag are those of the \
                       request that began";
            return Err(refusal(ResultReason::InvalidField, why));
        }
        if asked.data.len() > most.saturating_sub(stream.bytes) {
            return Err(server_limit(
                "the data is more than the server takes in parts",
            ));
        }
        Ok(Work::Begun(name, stream))
    }

    /// Takes from the *Usage Limits* of a key what an encryption is going
    /// to use: "the server SHALL obtain an allocation from the current
    /// Usage Limits value prior to performing the encryption operation"
    /// (KMIP 2.1, section 6.1.17). What was taken is not given back if the
    /// encryption then fails. It is a change of the object, so its
    /// transaction has the line of the intention, as the journal's do; the
    /// line of the result comes after.
    fn allocate(&self, call: &Call<'_>, asked: &Asked, units: i64) -> Result<(), Refusal> {
        self.alter_said(call, &asked.id, None, |stored| {
            let mut object = visible(call, stored)?.clone();
            let kept = usable(call, &object, Direction::Encrypt)?.kept;
            let Some(mut limits) = first!(kept, UsageLimits) else {
                return Ok(Some(object));
            };
            let left = limits.count.unwrap_or(limits.total);
            let left = left.checked_sub(units).filter(|left| *left >= 0);
            limits.count = Some(left.ok_or_else(|| {
                // Not *Usage Limit Exceeded*: "If the allocation is unable
                // to be obtained the operation SHALL return with a ...
                // result reason of Permission Denied".
                let why = "the Usage Limits of the key do not allow that much";
                refusal(ResultReason::PermissionDenied, why)
            })?);
            let changed = Given::LastChangeDate(attributes::now());
            for changed in [Given::UsageLimits(limits), changed] {
                attributes::set(&mut object.attributes, &changed)?;
            }
            Ok(Some(object))
        })
    }

    /// The call to the backend, and the answer. No lock is held and no
    /// transaction is open while the backend computes: uses of one key run
    /// at the same time. With the answer, the long data that goes on.
    fn run_part(
        &self,
        call: &Call<'_>,
        direction: Direction,
        asked: &Asked,
        key: &KeyRef,
        work: Work,
    ) -> Result<(Vec<Ttlv>, GoesOn), Refusal> {
        let (parameters, name, stream, no_tag) = match work {
            Work::New { parameters, no_tag } => (parameters, None, None, no_tag),
            Work::Begun(name, stream) => {
                let no_tag = stream.held.is_none();
                (stream.parameters.clone(), Some(name), Some(stream), no_tag)
            }
        };
        let mut request = Crypt::new(direction, &parameters, &asked.data);
        (request.iv, request.aad) = (asked.iv.as_deref(), asked.aad.as_deref());
        match (&asked.part, &stream) {
            (Part::First, _) => request.step = Step::Begin,
            (Part::Next(_), Some(stream)) => request.step = Step::Continue(stream.backend.clone()),
            (Part::Last(_), Some(stream)) => {
                request.step = Step::Finish(stream.backend.clone());
                request.tag = stream.tag.as_deref();
            }
            _ => request.tag = asked.tag.as_deref(),
        }

        let deadline = Instant::now() + self.settings.call_timeout;
        let asker = journal::Asked::of(call);
        let context = asker.context(deadline);
        let crypted = self.gate.call(deadline, |backend| {
            backend.crypt(&context, &asked.id, key, &request)
        });
        let crypted = crypted.map_err(|error| {
            // The kind, and not the detail: a plugin that quoted the data
            // in it would write the data in the log.
            log::debug!(
                "request {}: the backend did not {direction:?} with {}: {:?}",
                call.correlation,
                asked.id.0,
                error.kind
            );
            // The parameters were good when the data began, so what is not
            // is the reference: the backend forgot the data before us.
            match (name, error.kind) {
                (Some(_), ErrorKind::BadParameters) => no_such_stream(),
                _ => backend_refusal(&error, false),
            }
        })?;
        let Crypted {
            data,
            iv,
            tag,
            stream: backend,
            ..
        } = crypted;

        let (data, goes_on) = match &asked.part {
            Part::Whole => (Some(data), None),
            Part::First | Part::Next(_) => {
                let lost = || catalogue_refusal("the server failed");
                let mut stream = match stream {
                    Some(stream) => stream,
                    None => Stream {
                        client: call.client.to_owned(),
                        object: asked.id.clone(),
                        direction,
                        parameters: parameters.clone(),
                        backend: StreamRef(Vec::new()),
                        tag: asked.tag.clone(),
                        held: (direction == Direction::Decrypt && !no_tag).then(Vec::new),
                        bytes: 0,
                        touched: Instant::now(),
                    },
                };
                stream.backend = backend.ok_or_else(lost)?;
                stream.bytes += asked.data.len();
                stream.touched = Instant::now();
                let data = match &mut stream.held {
                    None => Some(data),
                    Some(held) => {
                        if !data.is_empty() {
                            held.push(data);
                        }
                        None
                    }
                };
                let name = match name {
                    Some(name) => name,
                    None => {
                        let mut name = Correlation::default();
                        openssl::rand::rand_bytes(&mut name).map_err(|_| lost())?;
                        name
                    }
                };
                (data, Some((name, stream)))
            }
            Part::Last(_) => match stream.and_then(|stream| stream.held) {
                None => (Some(data), None),
                // The tag has verified: the backend answered.
                Some(mut held) => {
                    held.push(data);
                    // All its room at once: it never moves, and leaves no
                    // copy behind.
                    let room = held.iter().map(|piece| piece.len()).sum();
                    let mut whole = Vec::with_capacity(room);
                    held.iter().for_each(|piece| whole.extend_from_slice(piece));
                    (Some(Secret::new(whole)), None)
                }
            },
        };
        // A part that gives nothing yet has no Data (TC-STREAM-ENC-1).
        let data = data.filter(|data| asked.part == Part::Whole || !data.is_empty());

        let correlation = goes_on.as_ref().map(|(name, _)| name.to_vec());
        let unique_identifier = Some(Identifier::Id(asked.id.0.clone()));
        let payload = match direction {
            Direction::Encrypt => EncryptResponse {
                unique_identifier,
                data,
                // Only one the backend chose.
                iv_counter_nonce: iv,
                correlation_value: correlation,
                authenticated_encryption_tag: tag,
                ..EncryptResponse::default()
            }
            .encode(call.version),
            Direction::Decrypt => DecryptResponse {
                unique_identifier,
                data,
                correlation_value: correlation,
                ..DecryptResponse::default()
            }
            .encode(call.version),
        };
        let payload = payload.map_err(|_| catalogue_refusal("the server failed"))?;
        match call.fits(&payload) {
            true => Ok((payload, goes_on)),
            false => Err(too_large()),
        }
    }

    /// The long data half way, with what waited too long forgotten: its
    /// buffers are erased as it is dropped. A panic elsewhere must not
    /// take the table with it.
    pub(super) fn streams(&self) -> MutexGuard<'_, Streams> {
        let streams = self.streams.lock();
        let mut streams = streams.unwrap_or_else(PoisonError::into_inner);
        let idle = self.settings.stream_idle;
        streams.retain(|_, stream| stream.touched.elapsed() < idle);
        streams
    }
}

/// What a request goes on with ([`Core::work`]).
enum Work {
    /// New data, with these parameters.
    New {
        parameters: CryptographicParameters,
        no_tag: bool,
    },
    /// Long data that has begun, out of the table.
    Begun(Correlation, Stream),
}
