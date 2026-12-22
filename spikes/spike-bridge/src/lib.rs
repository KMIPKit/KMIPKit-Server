//! A throwaway plugin of KMIPKit-Server: a bridge to another KMIP server.
//!
//! **It is not a plugin to use.** It exists to try the plugin contract
//! (`kmipkit-plugin`, version 0.1, a draft) against a real backend before
//! the contract is closed. What it taught is in `docs/contract-notes.md`.
//! The bridge plugin of the project will be written later, with what was
//! learnt here, and this package will be deleted.
//!
//! It keeps symmetric keys in the other server and does what the plan asks
//! of it: create, describe, encrypt and decrypt, activate, deactivate and
//! revoke, destroy, list, and find by label. It speaks KMIP 2.0 or 2.1 with
//! the other server, in TTLV over TLS, with the client of `kmipkit`.
//!
//! | Contract | In the other server |
//! |---|---|
//! | The reference | A byte 1 and the *Unique Identifier* of the key there |
//! | `create_key` | *Locate* by the label, *Create*, *Get Attributes* |
//! | `describe_key` | *Get Attributes*. A key whose state is Destroyed is `KeyNotFound` |
//! | `destroy_key` | *Destroy* |
//! | `set_state` | *Activate*; *Revoke* with the reason given; to deactivate, *Revoke* with the reason *Unspecified* |
//! | `crypt` | *Encrypt* and *Decrypt*, whole data only. With no IV, it asks for a *Random IV* |
//! | `list_keys` | *Locate* of symmetric keys, with *Maximum Items* and *Offset Items*, and a *Get Attributes* of each |
//! | `find_key` | *Locate* by the label, and a *Get Attributes* of each to see that it has it |
//! | The label | The *Name* of the key, or a vendor attribute `kmipkit`/`object-id` |
//!
//! # Settings
//!
//! The `plugin` block of the server, a JSON object:
//!
//! | Name | Default | What it is |
//! |---|---|---|
//! | `host` | required | The name or address of the other server |
//! | `port` | 5696 | Its port |
//! | `server_name` | `host` | The name its certificate must be for |
//! | `ca` | the system's | A file with the authority that signed its certificate |
//! | `cert`, `key` | none | The files of the client certificate and its key |
//! | `profile` | none | The profile of `kmipkit` for the product, as `name/version`: `cosmian_kms/5.30.0` |
//! | `label` | `name` | Where the identifier of an object is written: `name` (the *Name*), `vendor` (a vendor attribute) or `none` (no labels) |
//! | `connections` | 4 | How many calls at the same time: a connection each |
//! | `connect_seconds` | 5 | How long opening a connection may take. The deadline of a call bounds each exchange, not this |

use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::client::{
    CallOptions, Pool, PooledClient, Retry, UnreadableAttributes, WithAttributes,
};
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::{
    Attribute, Name, RevocationReason, VendorAttribute,
};
use kmipkit_plugin::kmipkit::protocol::operations::Operation;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, ObjectType, ProtectionStorageMask, QueryFunction, ResultReason,
    RevocationReasonCode, State, Tag,
};
use kmipkit_plugin::kmipkit::transport::tls::TlsConfig;
use kmipkit_plugin::kmipkit::ttlv::Value;
use kmipkit_plugin::kmipkit::{self, Client, Version, profiles};
use kmipkit_plugin::{
    Backend, BackendError, Call, Capabilities, Config, Context, CreateKey, Created, Crypt, Crypted,
    Cursor, Destroyed, Direction, ErrorKind, Found, Health, KeyClass, KeyFacts, KeyPage, KeyRef,
    KeySpec, Listing, ObjectId, Plugin, PluginInfo, StateChange, Step, Storage, Support, checked,
};

/// The first byte of a reference: the version of its format.
const REFERENCE: u8 = 1;
/// The vendor attribute that holds the label, with `label: vendor`.
const VENDOR: (&str, &str) = ("kmipkit", "object-id");

/// The bridge plugin.
#[derive(Debug, Default)]
pub struct BridgePlugin;

impl Plugin for BridgePlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("spike-bridge", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }

    /// Reads the settings. No connection is opened yet: the first call
    /// opens one, and `health` says whether the other server answers.
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let settings = Settings::read(&config.settings)?;
        let aes = Some(CryptographicAlgorithm::Aes.into());
        let sizes = [128, 192, 256];
        let mut capabilities = Capabilities::new(
            Storage::Resident,
            // The other server knows, key by key; the bridge does not.
            ProtectionStorageMask::default(),
            settings.connections,
            1 << 20,
        );
        capabilities.labels = settings.label != Label::None;
        capabilities.listing = Listing::Full;
        capabilities.keeps = vec![Tag::State];
        capabilities.supports = vec![
            Support::keys(Call::CreateKey, KeyClass::Symmetric, aes, &sizes),
            Support::keys(Call::Crypt, KeyClass::Symmetric, aes, &sizes),
            Support::new(Call::ListKeys),
        ];
        if capabilities.labels {
            capabilities.supports.push(Support::new(Call::FindKey));
        }
        Ok(checked(Box::new(Bridge {
            pool: settings.builder.pool(settings.connections as usize),
            label: settings.label,
            capabilities,
        })))
    }
}

/// For the tests of the spike, which look at the other server without the
/// bridge: a client made from the same settings, and the attribute that
/// labels a key with `id` there (`None` with `label: none`).
#[doc(hidden)]
pub fn direct(config: &Config, id: &ObjectId) -> Result<(Client, Option<Attribute>), BackendError> {
    let settings = Settings::read(&config.settings)?;
    let client = settings.builder.connect();
    Ok((
        client.map_err(|failed| failure(&failed, false, false, ErrorKind::Internal))?,
        settings.label.attribute(id),
    ))
}

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

// --- Settings -----------------------------------------------------------------

/// Where the identifier of an object is written in the other server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Label {
    Name,
    Vendor,
    None,
}

impl Label {
    /// The attribute that says a key has this label.
    fn attribute(self, id: &ObjectId) -> Option<Attribute> {
        match self {
            Label::Name => Some(Attribute::Name(Name::new(id.0.as_str()))),
            Label::Vendor => Some(Attribute::Vendor(VendorAttribute {
                vendor_identification: VENDOR.0.to_owned(),
                attribute_name: VENDOR.1.to_owned(),
                attribute_value: Some(Value::TextString(id.0.clone())),
            })),
            Label::None => None,
        }
    }

    /// The label a key has, among its attributes.
    fn of(self, attributes: &[Attribute]) -> Option<ObjectId> {
        attributes.iter().find_map(|attribute| match attribute {
            Attribute::Name(name) if self == Label::Name => Some(ObjectId(name.value.clone())),
            Attribute::Vendor(VendorAttribute {
                vendor_identification,
                attribute_name,
                attribute_value: Some(Value::TextString(value)),
            }) if self == Label::Vendor
                && (vendor_identification.as_str(), attribute_name.as_str()) == VENDOR =>
            {
                Some(ObjectId(value.clone()))
            }
            _ => None,
        })
    }
}

struct Settings {
    builder: kmipkit::client::ClientBuilder,
    label: Label,
    connections: u32,
}

impl Settings {
    fn read(text: &str) -> Result<Settings, BackendError> {
        const NAMES: [&str; 10] = [
            "host",
            "port",
            "server_name",
            "ca",
            "cert",
            "key",
            "profile",
            "label",
            "connections",
            "connect_seconds",
        ];
        let wrong = |why: String| {
            error(
                ErrorKind::BadSettings,
                format!("the settings of the bridge: {why}"),
            )
        };
        // The text of the settings is a secret: an error says where, never what.
        let json: serde_json::Value = serde_json::from_str(text)
            .map_err(|error| wrong(format!("not JSON, at column {}", error.column())))?;
        let Some(json) = json.as_object() else {
            return Err(wrong("not a JSON object".to_owned()));
        };
        if let Some(name) = json.keys().find(|name| !NAMES.contains(&name.as_str())) {
            return Err(wrong(format!("{name:?} is not a setting")));
        }
        let text = |name: &str| match json.get(name) {
            None => Ok(None),
            Some(value) => value
                .as_str()
                .map(Some)
                .ok_or_else(|| wrong(format!("{name:?} is not a text"))),
        };
        let number = |name: &str, default: u32, most: u32| match json.get(name) {
            None => Ok(default),
            Some(value) => value
                .as_u64()
                .filter(|number| (1..=u64::from(most)).contains(number))
                .map(|number| number as u32)
                .ok_or_else(|| wrong(format!("{name:?} is not a number from 1 to {most}"))),
        };

        let host = text("host")?.ok_or_else(|| wrong("\"host\" is missing".to_owned()))?;
        let mut tls = TlsConfig::new();
        if let Some(ca) = text("ca")? {
            tls = tls.ca_file(ca);
        }
        match (text("cert")?, text("key")?) {
            (Some(cert), Some(key)) => tls = tls.identity_files(cert, key),
            (None, None) => {}
            _ => return Err(wrong("\"cert\" and \"key\" go together".to_owned())),
        }
        if let Some(name) = text("server_name")? {
            tls = tls.server_name(name);
        }
        let mut builder = Client::builder(host)
            .port(number("port", 5696, 65535)? as u16)
            .tls(tls)
            .connect_timeout(Some(Duration::from_secs(
                number("connect_seconds", 5, 600)?.into(),
            )))
            // KMIP 3.0 changes the states: there, Revoke always compromises
            // and Deactivate is an operation. The spike does not have it.
            .versions([Version::V2_0, Version::V2_1])
            // Nothing is sent twice here: what to repeat is for the server
            // to decide, with its journal.
            .retry(Retry::never())
            // One attribute the other server writes its own way must not
            // hide the key that has it: the rest is read.
            .unreadable_attributes(UnreadableAttributes::Keep);
        if let Some(profile) = text("profile")? {
            let found = profile
                .rsplit_once('/')
                .ok_or_else(|| "it is written name/version".to_owned())
                .and_then(|(name, version)| {
                    profiles::find(name, version).map_err(|error| error.to_string())
                })
                .map_err(|why| wrong(format!("\"profile\": {why}")))?;
            builder = builder.profile(found);
        }
        let label = match text("label")? {
            None | Some("name") => Label::Name,
            Some("vendor") => Label::Vendor,
            Some("none") => Label::None,
            Some(_) => return Err(wrong("\"label\" is name, vendor or none".to_owned())),
        };
        Ok(Settings {
            builder,
            label,
            connections: number("connections", 4, 64)?,
        })
    }
}

// --- What the other server says, in the words of the contract -----------------

fn reference(uid: &str) -> KeyRef {
    KeyRef([&[REFERENCE], uid.as_bytes()].concat())
}

/// The *Unique Identifier* a reference holds.
fn uid_of(key: &KeyRef) -> Result<&str, BackendError> {
    match key.0.split_first() {
        Some((&REFERENCE, uid)) if !uid.is_empty() => std::str::from_utf8(uid).ok(),
        _ => None,
    }
    .ok_or_else(|| error(ErrorKind::KeyNotFound, "not a reference of the bridge"))
}

/// What a request that failed means for the call it was part of.
///
/// - `before`: an earlier request of the same call changed something in the
///   other server. Then nobody can promise that nothing changed.
/// - `changes`: this request asks for a change.
/// - `field`: what *Invalid Field* means in this call. The reason says that
///   a value of the request is wrong, and not which.
fn failure(failed: &kmipkit::Error, before: bool, changes: bool, field: ErrorKind) -> BackendError {
    use ResultReason as R;
    let kind = match failed {
        _ if before => ErrorKind::OutcomeUnknown,
        // The other server read the request and refused it: it did nothing.
        kmipkit::Error::Server { reason, .. } => match reason.and_then(Enumerated::known) {
            Some(
                R::PermissionDenied | R::NotAuthorised | R::IncompatibleCryptographicUsageMask,
            ) => ErrorKind::Denied,
            Some(R::InvalidField) => field,
            Some(R::WrongKeyLifecycleState) => ErrorKind::WrongState,
            Some(R::ItemNotFound | R::ObjectNotFound | R::ObjectDestroyed) => {
                ErrorKind::KeyNotFound
            }
            Some(R::NonUniqueNameAttribute | R::ObjectAlreadyExists) => ErrorKind::AlreadyExists,
            Some(R::OperationNotSupported) => ErrorKind::NotSupported,
            Some(R::UnsupportedCryptographicParameters | R::FeatureNotSupported) => {
                ErrorKind::UnsupportedParameters
            }
            Some(R::BadCryptographicParameters | R::MissingInitializationVector) => {
                ErrorKind::BadParameters
            }
            Some(R::CryptographicFailure) => ErrorKind::CryptoFailure,
            Some(R::NotExtractable) => ErrorKind::NotExtractable,
            Some(R::ServerLimitExceeded) => ErrorKind::NoSpace,
            _ => ErrorKind::Internal,
        },
        _ if failed.nothing_was_sent() => ErrorKind::Unavailable,
        // The request may have arrived, and the answer did not.
        _ if changes => ErrorKind::OutcomeUnknown,
        // A request that only reads changed nothing, arrived or not.
        kmipkit::Error::Transport(_) => ErrorKind::Unavailable,
        _ => ErrorKind::Internal,
    };
    error(kind, failed.to_string())
}

/// A key as the other server describes it.
struct Seen {
    label: Option<ObjectId>,
    facts: KeyFacts,
}

/// Reads the attributes of a key. A key the other server has destroyed is
/// gone for the contract, though a KMIP server keeps its record.
fn described(uid: &str, label: Label, attributes: Vec<Attribute>) -> Result<Seen, BackendError> {
    let (mut algorithm, mut bits, mut extractable) = (None, None, None);
    let mut digests = Vec::new();
    for attribute in &attributes {
        match attribute {
            Attribute::State(state)
                if matches!(
                    state.known(),
                    Some(State::Destroyed | State::DestroyedCompromised)
                ) =>
            {
                return Err(error(
                    ErrorKind::KeyNotFound,
                    format!("the key {uid} is destroyed in the other server"),
                ));
            }
            Attribute::CryptographicAlgorithm(found) => algorithm = Some(*found),
            Attribute::CryptographicLength(found) => bits = u32::try_from(*found).ok(),
            Attribute::Extractable(found) => extractable = Some(*found),
            Attribute::Digest(found) => digests.push(found.clone()),
            _ => {}
        }
    }
    let Some(bits) = bits else {
        return Err(error(
            ErrorKind::Internal,
            format!("the other server does not say the length of the key {uid}"),
        ));
    };
    // A server that does not say whether a key may leave: the bridge has no
    // export_key, so through it the key does not.
    let mut facts = KeyFacts::new(
        KeySpec::new(KeyClass::Symmetric, algorithm, bits),
        extractable.unwrap_or(false),
    );
    facts.digests = digests;
    facts.backend_id = Some(uid.to_owned());
    let label = label.of(&attributes);
    facts.kept = attributes;
    Ok(Seen { label, facts })
}

// --- The backend --------------------------------------------------------------

struct Bridge {
    pool: Pool,
    label: Label,
    capabilities: Capabilities,
}

/// One call of the contract: a connection, the deadline, and whether the
/// call has changed something in the other server yet.
struct Talk<'a> {
    client: PooledClient,
    ctx: &'a Context<'a>,
    label: Label,
    changed: bool,
    /// What an *Invalid Field* of the other server means in this call.
    field: ErrorKind,
}

impl Bridge {
    /// Starts a call. After its deadline a call does nothing.
    fn talk<'a>(&self, ctx: &'a Context<'a>) -> Result<Talk<'a>, BackendError> {
        if ctx.remaining().is_zero() {
            return Err(error(ErrorKind::Unavailable, "the deadline had passed"));
        }
        let client = self
            .pool
            .get()
            .map_err(|failed| failure(&failed, false, false, ErrorKind::Internal))?;
        Ok(Talk {
            client,
            ctx,
            label: self.label,
            changed: false,
            field: ErrorKind::Internal,
        })
    }
}

impl Talk<'_> {
    /// Sends a request, with what is left of the deadline as its limit.
    fn send<O: Operation>(
        &mut self,
        request: &O,
        changes: bool,
    ) -> Result<O::Response, BackendError> {
        let left = self.ctx.remaining();
        if left.is_zero() {
            let kind = if self.changed {
                ErrorKind::OutcomeUnknown
            } else {
                ErrorKind::Unavailable
            };
            return Err(error(kind, "the deadline passed during the call"));
        }
        let options = CallOptions::new().timeout(Some(left));
        match self.client.send_with(request, &options) {
            Ok(response) => {
                self.changed |= changes;
                Ok(response)
            }
            Err(failed) => Err(failure(&failed, self.changed, changes, self.field)),
        }
    }

    fn key(&mut self, uid: &str) -> Result<Seen, BackendError> {
        let request = self.client.get_attributes(uid).into_request();
        let answer = self.send(&request, false)?;
        described(uid, self.label, answer.attributes)
    }

    /// The keys of a *Locate* that are still there, each with what
    /// `keep` makes of it.
    fn located(
        &mut self,
        uids: impl IntoIterator<Item = String>,
        keep: impl Fn(&Seen) -> bool,
    ) -> Result<Vec<Found>, BackendError> {
        let mut found = Vec::new();
        for uid in uids {
            match self.key(&uid) {
                Ok(seen) if keep(&seen) => {
                    found.push(Found::new(reference(&uid), seen.label, seen.facts));
                }
                Ok(_) => {}
                // Destroyed, or gone since the Locate.
                Err(gone) if gone.kind == ErrorKind::KeyNotFound => {}
                Err(other) => return Err(other),
            }
        }
        Ok(found)
    }

    /// Every key that has this label.
    fn labelled(&mut self, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        let Some(label) = self.label.attribute(id) else {
            return Ok(Vec::new());
        };
        let request = self
            .client
            .locate()
            .object_type(ObjectType::SymmetricKey)
            .attribute(label)
            .into_request();
        let answer = self.send(&request, false)?;
        // INTEROP 2026-12-22, Cosmian KMS 5.30.0.
        // Change:   each key a Locate by the label returns is read, and kept
        //           only if it has the label.
        // Reason:   Locate there ignores the attributes it does not index, a
        //           vendor attribute among them, and returns keys that do not
        //           match (D12 of KMIPKit's report of that server). What
        //           find_key returns, the server destroys.
        // Standard: KMIP 2.1, 6.1.28 Locate: "Returned objects SHALL match
        //           all of the attributes in the request."
        let uids = answer.unique_identifiers.iter().map(ToString::to_string);
        self.located(uids, |seen| seen.label.as_ref() == Some(id))
    }
}

impl Backend for Bridge {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    fn health(&self, deadline: Instant) -> Health {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Health::Down("the deadline had passed".to_owned());
        }
        let asked = self.pool.get().and_then(|mut client| {
            client
                .query([QueryFunction::QueryOperations])
                .timeout(Some(left))
                .send()
        });
        match asked {
            Ok(_) => Health::Ok,
            Err(failed) => Health::Down(failed.to_string()),
        }
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        let uid = uid_of(key)?;
        Ok(self.talk(ctx)?.key(uid)?.facts)
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        let uid = uid_of(key)?;
        let mut talk = self.talk(ctx)?;
        let request = talk.client.destroy(uid).into_request();
        let refused = match talk.send(&request, true) {
            Ok(_) => return Ok(Destroyed::Now),
            Err(gone) if gone.kind == ErrorKind::KeyNotFound => return Ok(Destroyed::Now),
            Err(unknown)
                if matches!(
                    unknown.kind,
                    ErrorKind::OutcomeUnknown | ErrorKind::Unavailable
                ) =>
            {
                return Err(unknown);
            }
            Err(refused) => refused,
        };
        // A KMIP server keeps the record of a destroyed key, and may refuse
        // to destroy it again: that is a repeat, not an error.
        match talk.key(uid) {
            Err(gone) if gone.kind == ErrorKind::KeyNotFound => Ok(Destroyed::Now),
            _ => Err(refused),
        }
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        let bits = i32::try_from(req.spec.length_bits).ok();
        let (KeyClass::Symmetric, Some(algorithm), Some(bits)) =
            (req.spec.class, req.spec.algorithm, bits)
        else {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the bridge creates symmetric keys of an algorithm",
            ));
        };
        let mut talk = self.talk(ctx)?;
        // Not atomic: the other server may be creating a key with this
        // label right now, for a call whose answer was lost.
        if !talk.labelled(&req.id)?.is_empty() {
            return Err(error(
                ErrorKind::AlreadyExists,
                format!("the other server has a key with the label {:?}", req.id.0),
            ));
        }
        let mut create = talk
            .client
            .create(ObjectType::SymmetricKey)
            .cryptographic_algorithm(algorithm)
            .cryptographic_length(bits)
            .cryptographic_usage_mask(req.usage)
            .extractable(req.extractable);
        if let Some(label) = self.label.attribute(&req.id) {
            create = create.attribute(label);
        }
        let request = create.into_request();
        let uid = talk.send(&request, true)?.unique_identifier.to_string();
        // If this fails the key is there and the answer is OutcomeUnknown:
        // the server finds it by its label and destroys it.
        let seen = talk.key(&uid)?;
        Ok(Created::new(reference(&uid), seen.facts))
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        let uid = uid_of(key)?;
        let mut talk = self.talk(ctx)?;
        let revoke = |talk: &mut Talk<'_>, reason: RevocationReason, at: Option<i64>| {
            let request = talk
                .client
                .revoke(uid, reason)
                .with(|request| request.compromise_occurrence_date = at)
                .into_request();
            talk.send(&request, true).map(drop)
        };
        match change {
            StateChange::Activate => {
                let request = talk.client.activate(uid).into_request();
                talk.send(&request, true).map(drop)
            }
            // KMIP 2.0 and 2.1 have no operation to deactivate: a Revoke
            // whose reason is not a compromise does it.
            StateChange::Deactivate => {
                let reason = RevocationReason::new(RevocationReasonCode::Unspecified)
                    .message("deactivated by KMIPKit-Server");
                revoke(&mut talk, reason, None)
            }
            StateChange::Revoke {
                reason,
                compromised_at,
                message,
            } => {
                let mut revocation = RevocationReason::new(*reason);
                revocation.message.clone_from(message);
                revoke(&mut talk, revocation, *compromised_at)
            }
            _ => Err(error(
                ErrorKind::NotSupported,
                "the bridge does not know this change of state",
            )),
        }
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        let uid = uid_of(key)?;
        if req.step != Step::Whole {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the bridge does not take long data in pieces",
            ));
        }
        let mut talk = self.talk(ctx)?;
        // INTEROP 2026-12-22, Cosmian KMS 5.30.0.
        // Change:   in Encrypt and Decrypt, a refusal as Invalid Field is
        //           BadParameters.
        // Reason:   it refuses an IV of the wrong length with Invalid Field.
        // Standard: KMIP 2.1, Encrypt and Decrypt, Error Handling: Bad
        //           Cryptographic Parameters is in the list, Invalid Field
        //           is not.
        talk.field = ErrorKind::BadParameters;
        let mut parameters = req.parameters.clone();
        // With no IV the backend chooses it. KMIP asks a server for that
        // with Random IV; some servers refuse to encrypt without either.
        if req.direction == Direction::Encrypt && req.iv.is_none() {
            parameters.random_iv.get_or_insert(true);
        }
        let (parameters, iv, aad) = (
            Some(parameters),
            req.iv.map(<[u8]>::to_vec),
            req.aad.map(<[u8]>::to_vec),
        );
        let no_data = || error(ErrorKind::Internal, "the other server answered no data");
        // A use changes no key: an answer that is lost is not a change.
        match req.direction {
            Direction::Encrypt => {
                let request = talk
                    .client
                    .encrypt(uid, req.data.to_vec())
                    .with(|request| {
                        request.cryptographic_parameters = parameters;
                        request.iv_counter_nonce = iv;
                        request.authenticated_encryption_additional_data = aad;
                    })
                    .into_request();
                let answer = talk.send(&request, false)?;
                let mut crypted = Crypted::new(answer.data.ok_or_else(no_data)?);
                crypted.iv = answer.iv_counter_nonce;
                crypted.tag = answer.authenticated_encryption_tag;
                Ok(crypted)
            }
            Direction::Decrypt => {
                let tag = req.tag.map(<[u8]>::to_vec);
                let request = talk
                    .client
                    .decrypt(uid, req.data.to_vec())
                    .with(|request| {
                        request.cryptographic_parameters = parameters;
                        request.iv_counter_nonce = iv;
                        request.authenticated_encryption_additional_data = aad;
                        request.authenticated_encryption_tag = tag;
                    })
                    .into_request();
                let answer = talk.send(&request, false)?;
                Ok(Crypted::new(answer.data.ok_or_else(no_data)?))
            }
        }
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        // The cursor is how many keys the pages before asked for.
        // shortcut: KMIP has no cursor, only Offset Items: a key created or
        // destroyed between two pages moves the rest, and one may be shown
        // twice or not at all. The real plugin needs an order that holds.
        let offset = match after {
            None => 0,
            Some(cursor) => <[u8; 4]>::try_from(cursor.0.as_slice())
                .map(u32::from_be_bytes)
                .map_err(|_| error(ErrorKind::BadParameters, "not a cursor of the bridge"))?,
        };
        let page = i32::try_from(limit).unwrap_or(i32::MAX);
        let mut talk = self.talk(ctx)?;
        let request = talk
            .client
            .locate()
            .object_type(ObjectType::SymmetricKey)
            .with(|request| {
                request.maximum_items = Some(page);
                request.offset_items = i32::try_from(offset).ok();
            })
            .into_request();
        let answer = talk.send(&request, false)?;
        let more = answer.unique_identifiers.len() >= limit as usize;
        let uids = answer
            .unique_identifiers
            .iter()
            .take(limit as usize)
            .map(ToString::to_string);
        let keys = talk.located(uids, |_| true)?;
        let next = more.then(|| Cursor(offset.saturating_add(limit).to_be_bytes().to_vec()));
        Ok(KeyPage::new(keys, next))
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        self.talk(ctx)?.labelled(id)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use kmipkit_plugin::kmipkit::spec::ResultStatus;
    use kmipkit_plugin::kmipkit::transport;

    use super::*;

    fn refusal(reason: ResultReason) -> kmipkit::Error {
        kmipkit::Error::Server {
            status: ResultStatus::OperationFailed.into(),
            reason: Some(reason.into()),
            message: None,
            sent: None,
        }
    }

    fn lost(kind: io::ErrorKind) -> kmipkit::Error {
        kmipkit::Error::Transport(transport::Error::Io(kind.into()))
    }

    #[test]
    fn a_refusal_of_the_other_server_is_the_kind_of_its_reason() {
        use ErrorKind as K;
        use ResultReason as R;
        for (reason, kind) in [
            (R::PermissionDenied, K::Denied),
            (R::WrongKeyLifecycleState, K::WrongState),
            (R::ItemNotFound, K::KeyNotFound),
            (R::ObjectDestroyed, K::KeyNotFound),
            (R::NonUniqueNameAttribute, K::AlreadyExists),
            (R::BadCryptographicParameters, K::BadParameters),
            (R::CryptographicFailure, K::CryptoFailure),
            (R::GeneralFailure, K::Internal),
            (R::InvalidField, K::Internal),
        ] {
            assert_eq!(
                failure(&refusal(reason), false, true, K::Internal).kind,
                kind,
                "{reason:?}"
            );
        }
    }

    #[test]
    fn an_invalid_field_means_what_the_call_says() {
        let refused = refusal(ResultReason::InvalidField);
        let in_crypt = failure(&refused, false, false, ErrorKind::BadParameters);
        assert_eq!(in_crypt.kind, ErrorKind::BadParameters);
    }

    #[test]
    fn only_a_change_that_may_have_arrived_is_an_outcome_nobody_knows() {
        use ErrorKind as K;
        let refused = lost(io::ErrorKind::ConnectionRefused);
        let cut = lost(io::ErrorKind::UnexpectedEof);
        // Nothing listened: nothing was sent, whatever the request.
        assert_eq!(
            failure(&refused, false, true, K::Internal).kind,
            K::Unavailable
        );
        // The connection was lost with the request on its way.
        assert_eq!(
            failure(&cut, false, true, K::Internal).kind,
            K::OutcomeUnknown
        );
        assert_eq!(
            failure(&cut, false, false, K::Internal).kind,
            K::Unavailable
        );
        // After a change, no later failure promises that nothing changed.
        for later in [&refused, &cut, &refusal(ResultReason::PermissionDenied)] {
            assert_eq!(
                failure(later, true, false, K::Internal).kind,
                K::OutcomeUnknown
            );
        }
    }

    #[test]
    fn a_reference_is_a_version_and_the_identifier_there() {
        let key = reference("0b1c");
        assert_eq!(key.0[0], REFERENCE);
        assert_eq!(uid_of(&key).unwrap(), "0b1c");
        for not_ours in [
            vec![],
            vec![REFERENCE],
            vec![0, b'a'],
            vec![REFERENCE, 0xFF],
        ] {
            let refused = uid_of(&KeyRef(not_ours)).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::KeyNotFound);
        }
    }

    fn attributes(state: State) -> Vec<Attribute> {
        Vec::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .cryptographic_length(256)
            .state(state)
            .name("an-object")
            .attribute(
                Label::Vendor
                    .attribute(&ObjectId("other".to_owned()))
                    .unwrap(),
            )
    }

    #[test]
    fn the_facts_of_a_key_are_read_from_its_attributes() {
        let seen = described("7", Label::Name, attributes(State::PreActive)).unwrap();
        assert_eq!(seen.label, Some(ObjectId("an-object".to_owned())));
        assert_eq!(seen.facts.spec.length_bits, 256);
        assert_eq!(seen.facts.backend_id.as_deref(), Some("7"));
        // The server did not say, and the bridge exports nothing.
        assert!(!seen.facts.extractable);
        assert_eq!(seen.facts.kept.len(), 5);

        let by_vendor = described("7", Label::Vendor, attributes(State::Active)).unwrap();
        assert_eq!(by_vendor.label, Some(ObjectId("other".to_owned())));
        assert_eq!(
            described("7", Label::None, attributes(State::Active))
                .unwrap()
                .label,
            None
        );
    }

    #[test]
    fn a_key_the_other_server_destroyed_is_not_found() {
        for state in [State::Destroyed, State::DestroyedCompromised] {
            let gone = described("7", Label::Name, attributes(state))
                .err()
                .unwrap();
            assert_eq!(gone.kind, ErrorKind::KeyNotFound);
        }
    }

    fn settings(text: &str) -> Result<Settings, String> {
        Settings::read(text).map_err(|error| error.detail)
    }

    #[test]
    fn the_settings_are_read_with_their_defaults() {
        let read = settings(r#"{"host": "kms.example.com"}"#).unwrap();
        assert_eq!((read.label, read.connections), (Label::Name, 4));
        let read = settings(
            r#"{"host": "127.0.0.1", "port": 5697, "label": "vendor", "connections": 2,
                "profile": "cosmian_kms/5.30.0", "server_name": "localhost"}"#,
        )
        .unwrap();
        assert_eq!((read.label, read.connections), (Label::Vendor, 2));
    }

    #[test]
    fn settings_that_are_wrong_are_refused_without_showing_them() {
        for (text, why) in [
            ("{}", "\"host\" is missing"),
            ("[]", "not a JSON object"),
            (r#"{"host": "h", "pasword": "hunter2"}"#, "is not a setting"),
            (
                r#"{"host": "h", "port": 70000}"#,
                "\"port\" is not a number",
            ),
            (r#"{"host": "h", "cert": "c"}"#, "go together"),
            (r#"{"host": "h", "label": "tag"}"#, "\"label\" is name"),
            (r#"{"host": "h", "profile": "nobody/1.0"}"#, "\"profile\""),
            (r#"{"host": "hunter2"#, "not JSON"),
        ] {
            let refused = settings(text).err().unwrap();
            assert!(refused.contains(why), "{text}: {refused}");
            assert!(!refused.contains("hunter2"), "{refused}");
        }
    }

    #[test]
    fn the_bridge_declares_what_it_does_and_no_more() {
        let open = |text: &str| BridgePlugin.open(&Config::new(text.to_owned())).unwrap();
        let capabilities = open(r#"{"host": "kms.example.com"}"#).capabilities();
        assert!(capabilities.labels && capabilities.declares(Call::FindKey));
        assert_eq!(capabilities.keeps, [Tag::State]);
        assert!(!capabilities.declares(Call::ExportKey));

        let unlabelled = open(r#"{"host": "kms.example.com", "label": "none"}"#).capabilities();
        assert!(!unlabelled.labels && !unlabelled.declares(Call::FindKey));
    }
}
