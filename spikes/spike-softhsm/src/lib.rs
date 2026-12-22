//! A throwaway plugin of KMIPKit-Server: PKCS#11, tried with SoftHSM.
//!
//! **It is not a plugin to use.** It exists to try the plugin contract
//! (`kmipkit-plugin`, version 0.1) against a PKCS#11 library before the
//! contract is closed. What it taught is in `docs/contract-notes.md`. The
//! PKCS#11 plugin of the project will be written later, with what was
//! learnt here, and this package will be deleted.
//!
//! It keeps AES keys in one token and does what the plan asks of it:
//! create (to stay or to leave), describe, encrypt and decrypt, change the
//! uses, destroy, list, and find by label. It also exports a key that may
//! leave and gives random bytes. It speaks to the library with the package
//! `cryptoki` (decision 0008).
//!
//! | Contract | In the token |
//! |---|---|
//! | The reference | A byte 1, the class of the object, the serial number of the token and the `CKA_ID` of the key. No slot, no handle |
//! | The label | `CKA_LABEL` is the `ObjectId`, as text |
//! | `CKA_ID` | 16 random bytes the plugin asks the token for. PKCS#11 keeps neither it nor the label unique |
//! | `create_key` | `C_FindObjects` by the label, `C_GenerateRandom`, `C_GenerateKey`, `C_GetAttributeValue` |
//! | A key that stays | `CKA_SENSITIVE` true and `CKA_EXTRACTABLE` false. It has no digest |
//! | A key that may leave | `CKA_SENSITIVE` false and `CKA_EXTRACTABLE` true: `export_key` reads `CKA_VALUE` |
//! | The uses | `CKA_ENCRYPT`, `CKA_DECRYPT`, `CKA_WRAP`, `CKA_UNWRAP`, `CKA_SIGN`, `CKA_VERIFY` and `CKA_DERIVE`. A use with no attribute there is refused |
//! | `set_attributes` | `C_SetAttributeValue` of those seven |
//! | States | None: PKCS#11 has none, and the server keeps them |
//! | `destroy_key` | `C_DestroyObject`: the key is gone at once |
//! | `crypt` | `C_Encrypt` and `C_Decrypt`, whole data only: AES-GCM, and AES-CBC with PKCS5 padding or none. With no IV the plugin asks the token for random bytes |
//! | `list_keys` | `C_FindObjects` of every secret key of the token, in the order of their `CKA_ID` |
//! | Calls at the same time | A session each. All are opened in `open`, which logs in once |
//! | A login that is lost | Every call answers `Unavailable`, and `health` says the backend is down |
//!
//! # The library is in the process
//!
//! The library is C code, loaded into the process of the server. If it
//! crashes, the server crashes. If a call never returns, nothing can cut
//! it: the plugin looks at the deadline before a call, never during it, and
//! the session of that call is lost. The plugin of the project must think
//! about a process of its own.
//!
//! # Settings
//!
//! The `plugin` block of the server, a JSON object:
//!
//! | Name | Default | What it is |
//! |---|---|---|
//! | `library` | required | The file of the PKCS#11 library |
//! | `token` | required | The label of the token. Its slot is looked for in `open`, each time |
//! | `pin` | required | The PIN of the user of the token |
//! | `sessions` | 4 | How many calls at the same time: a session each |

use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, SessionState, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::{AuthPin, Ulong};
use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::Attribute as Kmip;
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, Mask, PaddingMethod,
    ProtectionStorageMask, Tag,
};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Call, Capabilities, Config, Context, CreateKey,
    Created, Crypt, Crypted, Cursor, Destroyed, Direction, ErrorKind, Found, Health, KeyClass,
    KeyFacts, KeyPage, KeyRef, KeySpec, Listing, LoadedLibrary, Material, ObjectId, Plugin,
    PluginInfo, Step, Storage, Support, checked,
};

/// The first byte of a reference: the version of its format.
const REFERENCE: u8 = 1;
/// The second byte of a reference: the object is a secret key.
const SECRET_KEY: u8 = 1;
/// The bytes of a `CKA_ID` the plugin makes.
const ID_BYTES: u32 = 16;

/// The PKCS#11 plugin.
#[derive(Debug, Default)]
pub struct SoftHsmPlugin;

impl Plugin for SoftHsmPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("spike-softhsm", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }

    /// Loads the library, finds the token by its label, opens the sessions
    /// and logs in. The PIN is tried once.
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let settings = Settings::read(&config.settings)?;
        let wrong = |why: String| error(ErrorKind::BadSettings, why);

        // The fingerprint is of the file as it was read here, just before
        // the library is loaded from the same path.
        let file = std::fs::read(&settings.library)
            .map_err(|failed| wrong(format!("the library cannot be read: {failed}")))?;
        let loaded = LoadedLibrary {
            path: settings.library.clone(),
            sha256: openssl::sha::sha256(&file),
        };
        let pkcs11 = Pkcs11::new(&settings.library)
            .map_err(|failed| wrong(format!("the library cannot be loaded: {failed}")))?;
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|failed| failure(&failed, false))?;
        // From here on, whatever fails, the library is finalized.
        let library = Library(pkcs11);

        let mut slots = Vec::new();
        for slot in library.0.get_slots_with_initialized_token().map_err(read)? {
            let token = library.0.get_token_info(slot).map_err(read)?;
            if token.label() == settings.token {
                slots.push((slot, token.serial_number().to_owned()));
            }
        }
        let (slot, serial) = match slots.as_slice() {
            [one] => one.clone(),
            [] => return Err(wrong("no token has the label of \"token\"".to_owned())),
            _ => {
                return Err(wrong(
                    "more than one token has the label of \"token\"".to_owned(),
                ));
            }
        };
        let hardware = library.0.get_slot_info(slot).map_err(read)?.hardware_slot();

        let mut sessions = Vec::new();
        for _ in 0..settings.sessions {
            sessions.push(library.0.open_rw_session(slot).map_err(read)?);
        }
        // One login is for every session of the process on this token.
        match sessions[0].login(UserType::User, Some(&settings.pin)) {
            Ok(()) | Err(Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
            Err(Error::Pkcs11(
                refused @ (RvError::PinIncorrect
                | RvError::PinInvalid
                | RvError::PinLenRange
                | RvError::PinExpired
                | RvError::PinLocked
                | RvError::UserPinNotInitialized),
                _,
            )) => return Err(wrong(format!("the token refuses the PIN: CKR {refused:?}"))),
            Err(failed) => return Err(read(failed)),
        }

        let aes = Some(CryptographicAlgorithm::Aes.into());
        let sizes = [128, 192, 256];
        let protection = if hardware {
            ProtectionStorageMask::HARDWARE
        } else {
            ProtectionStorageMask::SOFTWARE
        };
        let mut capabilities =
            Capabilities::new(Storage::Resident, protection, settings.sessions, 1 << 20);
        capabilities.labels = true;
        capabilities.listing = Listing::Full;
        capabilities.keeps = vec![Tag::CryptographicUsageMask];
        capabilities.supports = vec![
            Support::keys(Call::CreateKey, KeyClass::Symmetric, aes, &sizes),
            Support::keys(Call::ExportKey, KeyClass::Symmetric, aes, &sizes),
            Support::keys(Call::Crypt, KeyClass::Symmetric, aes, &sizes),
            Support::new(Call::Random),
            Support::new(Call::ListKeys),
            Support::new(Call::FindKey),
        ];
        capabilities.loaded = vec![loaded];
        Ok(checked(Box::new(Token {
            sessions: Mutex::new(sessions),
            library,
            slot,
            serial,
            capabilities,
        })))
    }
}

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

// --- Settings -----------------------------------------------------------------

struct Settings {
    library: String,
    token: String,
    pin: AuthPin,
    sessions: u32,
}

impl Settings {
    fn read(text: &str) -> Result<Settings, BackendError> {
        const NAMES: [&str; 4] = ["library", "token", "pin", "sessions"];
        let wrong = |why: String| {
            error(
                ErrorKind::BadSettings,
                format!("the settings of the PKCS#11 plugin: {why}"),
            )
        };
        // The text of the settings holds the PIN: an error says where,
        // never what.
        let json: serde_json::Value = serde_json::from_str(text)
            .map_err(|error| wrong(format!("not JSON, at column {}", error.column())))?;
        let Some(json) = json.as_object() else {
            return Err(wrong("not a JSON object".to_owned()));
        };
        if let Some(name) = json.keys().find(|name| !NAMES.contains(&name.as_str())) {
            return Err(wrong(format!("{name:?} is not a setting")));
        }
        let text = |name: &str| {
            json.get(name)
                .ok_or_else(|| wrong(format!("{name:?} is missing")))?
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| wrong(format!("{name:?} is not a text")))
        };
        let sessions = match json.get("sessions") {
            None => 4,
            Some(value) => value
                .as_u64()
                .filter(|number| (1..=64).contains(number))
                .ok_or_else(|| wrong("\"sessions\" is not a number from 1 to 64".to_owned()))?
                as u32,
        };
        Ok(Settings {
            library: text("library")?,
            token: text("token")?,
            pin: AuthPin::from(text("pin")?),
            sessions,
        })
    }
}

// --- Errors -------------------------------------------------------------------

/// What an error of the library is in the contract.
///
/// `changes`: the function that failed changes the token. PKCS#11 does not
/// say whether a function that failed half way did something, so a failure
/// of the device in one of those is an outcome nobody knows.
fn failure(failed: &Error, changes: bool) -> BackendError {
    use RvError as R;
    let Error::Pkcs11(reason, function) = failed else {
        return error(ErrorKind::Internal, failed.to_string());
    };
    let kind = match reason {
        R::DeviceMemory => ErrorKind::NoSpace,
        R::ActionProhibited
        | R::AttributeReadOnly
        | R::KeyFunctionNotPermitted
        | R::TokenWriteProtected
        | R::SessionReadOnly => ErrorKind::Denied,
        R::AttributeSensitive | R::KeyUnextractable => ErrorKind::NotExtractable,
        R::MechanismInvalid | R::KeySizeRange | R::KeyTypeInconsistent | R::CurveNotSupported => {
            ErrorKind::UnsupportedParameters
        }
        R::MechanismParamInvalid
        | R::DataLenRange
        | R::DataInvalid
        | R::AttributeValueInvalid
        | R::TemplateInconsistent
        | R::ArgumentsBad => ErrorKind::BadParameters,
        R::EncryptedDataInvalid | R::EncryptedDataLenRange => ErrorKind::CryptoFailure,
        R::ObjectHandleInvalid | R::KeyHandleInvalid => ErrorKind::KeyNotFound,
        // The function did not start.
        R::UserNotLoggedIn
        | R::SessionHandleInvalid
        | R::SessionClosed
        | R::TokenNotPresent
        | R::TokenNotRecognized
        | R::CryptokiNotInitialized => ErrorKind::Unavailable,
        R::DeviceError | R::DeviceRemoved | R::GeneralError | R::FunctionFailed | R::HostMemory
            if changes =>
        {
            ErrorKind::OutcomeUnknown
        }
        R::DeviceError | R::DeviceRemoved => ErrorKind::Unavailable,
        _ => ErrorKind::Internal,
    };
    // The names of PKCS#11, not the paragraph the crate has for each.
    error(kind, format!("C_{function:?} answered CKR {reason:?}"))
}

/// The failure of a function that changes nothing.
fn read(failed: Error) -> BackendError {
    failure(&failed, false)
}

/// The failure of `C_Decrypt`.
fn decrypting(failed: Error) -> BackendError {
    // INTEROP 2026-12-22, SoftHSM 2.6.1.
    // Change:   CKR_GENERAL_ERROR from C_Decrypt is CryptoFailure.
    // Reason:   it answers that to a GCM tag that does not verify.
    // Standard: PKCS#11 2.40 has CKR_ENCRYPTED_DATA_INVALID for it.
    //           C_DecryptInit took the key and the mechanism before, so
    //           what is left to be wrong is the data.
    match failed {
        Error::Pkcs11(RvError::GeneralError, function) => {
            let detail = format!("C_{function:?} answered CKR GeneralError");
            error(ErrorKind::CryptoFailure, detail)
        }
        other => read(other),
    }
}

/// The failure of a function that changes the token.
fn change(failed: Error) -> BackendError {
    failure(&failed, true)
}

// --- References and facts -----------------------------------------------------

/// A use of KMIP, and the attribute of PKCS#11 that says it.
type Use = (CryptographicUsageMask, fn(bool) -> Attribute);

/// The uses of a symmetric key that PKCS#11 has an attribute for.
fn uses() -> [Use; 7] {
    use CryptographicUsageMask as M;
    [
        (M::ENCRYPT, Attribute::Encrypt),
        (M::DECRYPT, Attribute::Decrypt),
        (M::WRAP_KEY, Attribute::Wrap),
        (M::UNWRAP_KEY, Attribute::Unwrap),
        (M::MAC_GENERATE, Attribute::Sign),
        (M::MAC_VERIFY, Attribute::Verify),
        (M::DERIVE_KEY, Attribute::Derive),
    ]
}

/// The seven attributes that say this usage mask. A use PKCS#11 has no
/// attribute for is refused: the token could not apply it.
fn usage_template(mask: CryptographicUsageMask) -> Result<Vec<Attribute>, BackendError> {
    let known = uses().iter().fold(0, |bits, (use_, _)| bits | use_.bits());
    if mask.bits() & !known != 0 {
        return Err(error(
            ErrorKind::UnsupportedParameters,
            format!(
                "PKCS#11 has no attribute for the uses {:#x} of a symmetric key",
                mask.bits() & !known
            ),
        ));
    }
    Ok(uses()
        .iter()
        .map(|(use_, attribute)| attribute(mask.contains(*use_)))
        .collect())
}

/// The usage mask the attributes of a key say.
fn usage_of(attributes: &[Attribute]) -> CryptographicUsageMask {
    let bits = uses()
        .iter()
        .filter(|(_, attribute)| attributes.contains(&attribute(true)))
        .fold(0, |bits, (use_, _)| bits | use_.bits());
    CryptographicUsageMask::from_bits(bits)
}

/// What is read of a key.
const READ: [AttributeType; 13] = [
    AttributeType::Id,
    AttributeType::Label,
    AttributeType::KeyType,
    AttributeType::ValueLen,
    AttributeType::Sensitive,
    AttributeType::Extractable,
    AttributeType::Encrypt,
    AttributeType::Decrypt,
    AttributeType::Wrap,
    AttributeType::Unwrap,
    AttributeType::Sign,
    AttributeType::Verify,
    AttributeType::Derive,
];

/// A key of the token, as the contract sees it.
struct Seen {
    id: Vec<u8>,
    label: Option<ObjectId>,
    facts: KeyFacts,
}

/// The key the attributes describe. `None`: not an AES key with a
/// `CKA_ID`, which is all this plugin can refer to.
fn seen(attributes: &[Attribute]) -> Option<Seen> {
    let (mut id, mut label, mut bytes) = (None, None, None);
    let (mut aes, mut sensitive, mut extractable) = (false, true, false);
    for attribute in attributes {
        match attribute {
            Attribute::Id(value) if !value.is_empty() => id = Some(value.clone()),
            // A label that is not text is not an identifier of the server.
            Attribute::Label(value) if !value.is_empty() => {
                label = String::from_utf8(value.clone()).ok().map(ObjectId);
            }
            Attribute::KeyType(kind) => aes = *kind == KeyType::AES,
            Attribute::ValueLen(length) => bytes = Some(usize::from(*length)),
            Attribute::Sensitive(value) => sensitive = *value,
            Attribute::Extractable(value) => extractable = *value,
            _ => {}
        }
    }
    let (id, bits) = (id?, u32::try_from(bytes? * 8).ok()?);
    if !aes {
        return None;
    }
    let spec = KeySpec::new(
        KeyClass::Symmetric,
        Some(CryptographicAlgorithm::Aes.into()),
        bits,
    );
    // The material is read from `CKA_VALUE`, which takes both.
    let mut facts = KeyFacts::new(spec, extractable && !sensitive);
    facts.backend_id = Some(format!("CKA_ID {}", hex(&id)));
    facts.kept = vec![Kmip::CryptographicUsageMask(usage_of(attributes))];
    Some(Seen { id, label, facts })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn not_found(why: impl Into<String>) -> BackendError {
    error(ErrorKind::KeyNotFound, why)
}

// --- The backend --------------------------------------------------------------

/// The library, initialized. Dropping it finalizes it: the next `open`
/// starts from nothing.
struct Library(Pkcs11);

impl Drop for Library {
    fn drop(&mut self) {
        let _ = self.0.clone().finalize();
    }
}

/// The open token.
struct Token {
    // Before the library: the sessions are closed, and then it is
    // finalized.
    sessions: Mutex<Vec<Session>>,
    library: Library,
    slot: Slot,
    serial: String,
    capabilities: Capabilities,
}

/// Whether a session is still logged in.
///
/// A login is of the whole process on the token, and can be lost behind
/// the plugin. Without it a token hides its private keys and gives no
/// error: every key would look destroyed. The spike does not log in again;
/// the plugin of the project must, once, and stop if the PIN is refused.
fn logged_in(session: &Session) -> Result<(), BackendError> {
    match session.get_session_info().map_err(read)?.session_state() {
        SessionState::RwUser => Ok(()),
        _ => Err(error(
            ErrorKind::Unavailable,
            "the login of the token was lost",
        )),
    }
}

impl Token {
    /// Does `work` with a session of its own. A call that arrives after
    /// its deadline does nothing.
    fn with<T>(
        &self,
        ctx: &Context<'_>,
        work: impl FnOnce(&Session) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        if ctx.remaining().is_zero() {
            return Err(error(ErrorKind::Unavailable, "the deadline has passed"));
        }
        let pool = || self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        // The server sends no more calls than sessions: nothing to wait for.
        let session = pool().pop().ok_or_else(|| {
            error(
                ErrorKind::Unavailable,
                "no session is free: more calls at once than max_concurrent",
            )
        })?;
        let answer = logged_in(&session).and_then(|()| work(&session));
        pool().push(session);
        answer
    }

    fn reference(&self, id: &[u8]) -> KeyRef {
        let serial = self.serial.as_bytes();
        // The serial number of a token has at most 16 bytes.
        let mut bytes = vec![REFERENCE, SECRET_KEY, serial.len() as u8];
        bytes.extend_from_slice(serial);
        bytes.extend_from_slice(id);
        KeyRef(bytes)
    }

    /// The `CKA_ID` a reference holds.
    fn id_of<'a>(&self, key: &'a KeyRef) -> Result<&'a [u8], BackendError> {
        let [REFERENCE, SECRET_KEY, length, rest @ ..] = key.0.as_slice() else {
            return Err(not_found("the reference is not one of this plugin"));
        };
        let (serial, id) = rest
            .split_at_checked(usize::from(*length))
            .filter(|(_, id)| !id.is_empty())
            .ok_or_else(|| not_found("the reference is cut short"))?;
        if serial != self.serial.as_bytes() {
            return Err(not_found("the reference is of a key in another token"));
        }
        Ok(id)
    }

    /// The handle a key has in this session. A handle is good while the
    /// session is: it is looked for in every call.
    fn handle(&self, session: &Session, key: &KeyRef) -> Result<ObjectHandle, BackendError> {
        let id = self.id_of(key)?;
        let found = session
            .find_objects(&[
                Attribute::Class(ObjectClass::SECRET_KEY),
                Attribute::Token(true),
                Attribute::Id(id.to_vec()),
            ])
            .map_err(read)?;
        match found.as_slice() {
            [one] => Ok(*one),
            [] => Err(not_found("the token has no key with this CKA_ID")),
            // Nothing in PKCS#11 keeps a CKA_ID unique.
            more => Err(error(
                ErrorKind::Internal,
                format!("{} keys of the token have this CKA_ID", more.len()),
            )),
        }
    }

    fn describe(&self, session: &Session, handle: ObjectHandle) -> Result<Seen, BackendError> {
        let attributes = session.get_attributes(handle, &READ).map_err(read)?;
        seen(&attributes).ok_or_else(|| not_found("the object is not an AES key with a CKA_ID"))
    }

    /// The keys a search finds, each as the contract sees it.
    fn found(&self, session: &Session, template: &[Attribute]) -> Result<Vec<Seen>, BackendError> {
        let mut keys = Vec::new();
        for handle in session.find_objects(template).map_err(read)? {
            match session.get_attributes(handle, &READ) {
                Ok(attributes) => keys.extend(seen(&attributes)),
                // Destroyed since the search.
                Err(Error::Pkcs11(RvError::ObjectHandleInvalid, _)) => {}
                Err(failed) => return Err(read(failed)),
            }
        }
        Ok(keys)
    }

    fn labelled(&self, session: &Session, id: &ObjectId) -> Result<Vec<Seen>, BackendError> {
        self.found(
            session,
            &[
                Attribute::Class(ObjectClass::SECRET_KEY),
                Attribute::Token(true),
                Attribute::Label(id.0.clone().into_bytes()),
            ],
        )
    }

    fn as_found(&self, seen: Seen) -> Found {
        Found::new(self.reference(&seen.id), seen.label, seen.facts)
    }
}

/// The mechanism of a request, and what to do around it.
enum Mode {
    Gcm { tag: usize },
    Cbc { padded: bool },
}

fn mode(req: &Crypt<'_>) -> Result<Mode, BackendError> {
    let unsupported = |why: &str| Err(error(ErrorKind::UnsupportedParameters, why));
    let bad = |why: &str| Err(error(ErrorKind::BadParameters, why));
    let parameters = req.parameters;
    if req.step != Step::Whole {
        return unsupported("the spike does not take long data in pieces");
    }
    let aes = Enumerated::Known(CryptographicAlgorithm::Aes);
    if parameters
        .cryptographic_algorithm
        .is_some_and(|algorithm| algorithm != aes)
    {
        return unsupported("the spike encrypts with AES only");
    }
    let is = |mode| parameters.block_cipher_mode == Some(Enumerated::Known(mode));
    if is(BlockCipherMode::Gcm) {
        let tag = parameters.tag_length.unwrap_or(16);
        return match usize::try_from(tag) {
            Ok(tag @ 1..=16) => Ok(Mode::Gcm { tag }),
            _ => bad("the tag of AES-GCM has from 1 to 16 bytes"),
        };
    }
    if is(BlockCipherMode::Cbc) {
        if req.aad.is_some() || req.tag.is_some() {
            return bad("AES-CBC has no additional data and no tag");
        }
        let padding = |method| parameters.padding_method == Some(Enumerated::Known(method));
        return if padding(PaddingMethod::Pkcs5) {
            Ok(Mode::Cbc { padded: true })
        } else if parameters.padding_method.is_none() || padding(PaddingMethod::None) {
            Ok(Mode::Cbc { padded: false })
        } else {
            unsupported("the spike pads AES-CBC with PKCS5 or not at all")
        };
    }
    unsupported("the spike encrypts in GCM and in CBC")
}

impl Backend for Token {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    /// Asks the library for the token. A call into the library cannot be
    /// cut: the deadline is looked at before, not during.
    fn health(&self, deadline: Instant) -> Health {
        if Instant::now() >= deadline {
            return Health::Down("the deadline has passed".to_owned());
        }
        let sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(Err(lost)) = sessions.first().map(logged_in) {
            return Health::Down(lost.detail);
        }
        drop(sessions);
        match self.library.0.get_token_info(self.slot) {
            Ok(token) if token.user_pin_locked() => {
                Health::Degraded("the PIN of the user is locked".to_owned())
            }
            Ok(_) => Health::Ok,
            Err(failed) => Health::Down(failed.to_string()),
        }
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        _: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.with(ctx, |session| {
            let handle = self.handle(session, key)?;
            Ok(self.describe(session, handle)?.facts)
        })
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        _: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.with(ctx, |session| {
            match self.handle(session, key) {
                Ok(handle) => session.destroy_object(handle).map_err(change)?,
                // Gone already: a repeat is not an error.
                Err(gone) if gone.kind == ErrorKind::KeyNotFound => {}
                Err(other) => return Err(other),
            }
            Ok(Destroyed::Now)
        })
    }

    /// Not one step: PKCS#11 does not keep a label unique, so the plugin
    /// looks first.
    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        let aes = Some(Enumerated::Known(CryptographicAlgorithm::Aes));
        if req.spec.class != KeyClass::Symmetric
            || req.spec.algorithm != aes
            || ![128, 192, 256].contains(&req.spec.length_bits)
        {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the spike creates AES keys of 128, 192 and 256 bits",
            ));
        }
        let uses = usage_template(req.usage)?;
        self.with(ctx, |session| {
            if !self.labelled(session, &req.id)?.is_empty() {
                return Err(error(
                    ErrorKind::AlreadyExists,
                    "a key of the token has this label",
                ));
            }
            let id = session.generate_random_vec(ID_BYTES).map_err(read)?;
            let bytes = Ulong::try_from(req.spec.length_bits as usize / 8).map_err(read)?;
            let mut template = vec![
                Attribute::Token(true),
                Attribute::Private(true),
                Attribute::Label(req.id.0.clone().into_bytes()),
                Attribute::Id(id),
                Attribute::ValueLen(bytes),
                Attribute::Sensitive(!req.extractable),
                Attribute::Extractable(req.extractable),
            ];
            template.extend(uses);
            let handle = session
                .generate_key(&Mechanism::AesKeyGen, &template)
                .map_err(change)?;
            // The key is there: a failure from here on is not "nothing
            // changed".
            let seen = self
                .describe(session, handle)
                .map_err(|failed| error(ErrorKind::OutcomeUnknown, failed.detail))?;
            Ok(Created::new(self.reference(&seen.id), seen.facts))
        })
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        _: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.with(ctx, |session| {
            let handle = self.handle(session, key)?;
            if !self.describe(session, handle)?.facts.extractable {
                return Err(error(
                    ErrorKind::NotExtractable,
                    "the key is sensitive, or not extractable",
                ));
            }
            let value = session
                .get_attributes(handle, &[AttributeType::Value])
                .map_err(read)?;
            match value.into_iter().next() {
                Some(Attribute::Value(bytes)) => Ok(Material::clear(KeyClass::Symmetric, bytes)),
                _ => Err(error(
                    ErrorKind::NotExtractable,
                    "the token does not give the value of the key",
                )),
            }
        })
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        _: &ObjectId,
        key: &KeyRef,
        change_: &AttributeChange,
    ) -> Result<(), BackendError> {
        let [Kmip::CryptographicUsageMask(mask)] = change_.set.as_slice() else {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the spike changes the usage mask, and nothing else",
            ));
        };
        if !change_.delete.is_empty() {
            return Err(error(
                ErrorKind::Denied,
                "a key of a token always has its uses",
            ));
        }
        let uses = usage_template(*mask)?;
        self.with(ctx, |session| {
            let handle = self.handle(session, key)?;
            session.update_attributes(handle, &uses).map_err(change)
        })
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        _: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        let mode = mode(req)?;
        let bad = |why: &str| error(ErrorKind::BadParameters, why.to_owned());
        let encrypting = req.direction == Direction::Encrypt;
        self.with(ctx, |session| {
            let handle = self.handle(session, key)?;
            // PKCS#11 2.40 has no way to ask the token for the IV of an
            // encryption: the plugin asks it for random bytes.
            let (mut iv, chosen) = match (req.iv, &mode) {
                (Some(iv), _) => (iv.to_vec(), false),
                (None, _) if !encrypting => return Err(bad("decrypting needs the IV")),
                (None, Mode::Gcm { .. }) => (session.generate_random_vec(12).map_err(read)?, true),
                (None, Mode::Cbc { .. }) => (session.generate_random_vec(16).map_err(read)?, true),
            };
            let answered = chosen.then(|| iv.clone());
            let mut crypted = match mode {
                Mode::Gcm { tag } => {
                    let bits = Ulong::try_from(tag * 8).map_err(read)?;
                    let parameters =
                        GcmParams::new(&mut iv, req.aad.unwrap_or_default(), bits).map_err(read)?;
                    let mechanism = Mechanism::AesGcm(parameters);
                    if encrypting {
                        // The tag comes at the end of the ciphertext.
                        let mut data = session
                            .encrypt(&mechanism, handle, req.data)
                            .map_err(read)?;
                        let cut = data.len().checked_sub(tag).ok_or_else(|| {
                            error(ErrorKind::Internal, "the token gave less than a tag")
                        })?;
                        let tag = data.split_off(cut);
                        let mut crypted = Crypted::new(data);
                        crypted.tag = Some(tag);
                        crypted
                    } else {
                        let tag = req.tag.ok_or_else(|| bad("decrypting needs the tag"))?;
                        let whole = [req.data, tag].concat();
                        let data = session.decrypt(&mechanism, handle, &whole);
                        Crypted::new(data.map_err(decrypting)?)
                    }
                }
                Mode::Cbc { padded } => {
                    let iv = <[u8; 16]>::try_from(iv.as_slice())
                        .map_err(|_| bad("the IV of AES-CBC has 16 bytes"))?;
                    let mechanism = if padded {
                        Mechanism::AesCbcPad(iv)
                    } else {
                        Mechanism::AesCbc(iv)
                    };
                    let data = if encrypting {
                        session.encrypt(&mechanism, handle, req.data).map_err(read)
                    } else {
                        let data = session.decrypt(&mechanism, handle, req.data);
                        data.map_err(decrypting)
                    };
                    Crypted::new(data?)
                }
            };
            crypted.iv = answered;
            Ok(crypted)
        })
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        self.with(ctx, |session| {
            let random = session.generate_random_vec(bytes).map_err(read)?;
            Ok(Secret::new(random))
        })
    }

    /// The keys in the order of their `CKA_ID`; the cursor is the last one
    /// of the page before.
    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        self.with(ctx, |session| {
            // shortcut: every page reads every key of the token; a token
            // with many keys needs the handles kept between pages.
            let mut keys = self.found(
                session,
                &[
                    Attribute::Class(ObjectClass::SECRET_KEY),
                    Attribute::Token(true),
                ],
            )?;
            keys.sort_by(|one, other| one.id.cmp(&other.id));
            // Two keys with one CKA_ID have one reference: one entry.
            keys.dedup_by(|one, other| one.id == other.id);
            keys.retain(|key| after.is_none_or(|after| key.id > after.0));
            let more = keys.len() > limit as usize;
            keys.truncate(limit as usize);
            let next = keys
                .last()
                .filter(|_| more)
                .map(|last| Cursor(last.id.clone()));
            let keys = keys.into_iter().map(|key| self.as_found(key)).collect();
            Ok(KeyPage::new(keys, next))
        })
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        self.with(ctx, |session| {
            let keys = self.labelled(session, id)?;
            Ok(keys.into_iter().map(|key| self.as_found(key)).collect())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(reason: RvError) -> Error {
        Error::Pkcs11(reason, cryptoki::context::Function::GenerateKey)
    }

    #[test]
    fn each_error_of_the_library_has_its_kind() {
        use ErrorKind as K;
        use RvError as R;
        for (reason, kind) in [
            (R::DeviceMemory, K::NoSpace),
            (R::ActionProhibited, K::Denied),
            (R::AttributeReadOnly, K::Denied),
            (R::KeyFunctionNotPermitted, K::Denied),
            (R::AttributeSensitive, K::NotExtractable),
            (R::MechanismInvalid, K::UnsupportedParameters),
            (R::MechanismParamInvalid, K::BadParameters),
            (R::EncryptedDataInvalid, K::CryptoFailure),
            (R::ObjectHandleInvalid, K::KeyNotFound),
            (R::UserNotLoggedIn, K::Unavailable),
            (R::SessionHandleInvalid, K::Unavailable),
            (R::FunctionNotSupported, K::Internal),
        ] {
            assert_eq!(failure(&refused(reason), false).kind, kind, "{reason:?}");
            assert_eq!(failure(&refused(reason), true).kind, kind, "{reason:?}");
        }
    }

    #[test]
    fn a_failure_of_the_device_in_a_change_is_an_outcome_nobody_knows() {
        use RvError as R;
        for reason in [R::DeviceError, R::GeneralError, R::FunctionFailed] {
            let changing = failure(&refused(reason), true);
            assert_eq!(changing.kind, ErrorKind::OutcomeUnknown, "{reason:?}");
            let reading = failure(&refused(reason), false);
            assert_ne!(reading.kind, ErrorKind::OutcomeUnknown, "{reason:?}");
        }
        // The session was not there: the function did not start.
        let not_started = failure(&refused(R::SessionClosed), true);
        assert_eq!(not_started.kind, ErrorKind::Unavailable);
        assert_eq!(
            not_started.detail,
            "C_GenerateKey answered CKR SessionClosed"
        );
    }

    #[test]
    fn a_general_error_of_decrypt_is_a_failure_of_the_cryptography() {
        use cryptoki::context::Function;
        let wrong_tag = Error::Pkcs11(RvError::GeneralError, Function::Decrypt);
        assert_eq!(decrypting(wrong_tag).kind, ErrorKind::CryptoFailure);
        let no_use = Error::Pkcs11(RvError::KeyFunctionNotPermitted, Function::DecryptInit);
        assert_eq!(decrypting(no_use).kind, ErrorKind::Denied);
    }

    #[test]
    fn the_usage_mask_goes_to_seven_attributes_and_back() {
        use CryptographicUsageMask as M;
        let mask = M::ENCRYPT | M::MAC_VERIFY | M::DERIVE_KEY;
        let template = usage_template(mask).unwrap();
        assert_eq!(template.len(), 7);
        assert!(template.contains(&Attribute::Encrypt(true)));
        assert!(template.contains(&Attribute::Decrypt(false)));
        assert!(template.contains(&Attribute::Verify(true)));
        assert_eq!(usage_of(&template), mask);
        assert_eq!(
            usage_of(&usage_template(M::default()).unwrap()),
            M::default()
        );

        // Signing with a private key: no attribute of a symmetric key.
        let refused = usage_template(M::ENCRYPT | M::SIGN).unwrap_err();
        assert_eq!(refused.kind, ErrorKind::UnsupportedParameters);
    }

    fn attributes(sensitive: bool, extractable: bool) -> Vec<Attribute> {
        vec![
            Attribute::Id(vec![0xAB, 0x01]),
            Attribute::Label(b"an-object".to_vec()),
            Attribute::KeyType(KeyType::AES),
            Attribute::ValueLen(Ulong::try_from(32_usize).unwrap()),
            Attribute::Sensitive(sensitive),
            Attribute::Extractable(extractable),
            Attribute::Encrypt(true),
            Attribute::Decrypt(false),
        ]
    }

    #[test]
    fn the_facts_of_a_key_are_read_from_its_attributes() {
        let seen = seen(&attributes(true, false)).unwrap();
        assert_eq!(seen.id, [0xAB, 0x01]);
        assert_eq!(seen.label, Some(ObjectId("an-object".to_owned())));
        assert_eq!(seen.facts.spec.length_bits, 256);
        assert!(!seen.facts.extractable);
        assert!(seen.facts.digests.is_empty());
        assert_eq!(seen.facts.backend_id.as_deref(), Some("CKA_ID ab01"));
        let mask = Kmip::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
        assert_eq!(seen.facts.kept, [mask]);
    }

    #[test]
    fn a_key_leaves_only_if_it_is_extractable_and_not_sensitive() {
        let leaves = |sensitive, extractable| {
            seen(&attributes(sensitive, extractable))
                .unwrap()
                .facts
                .extractable
        };
        assert!(leaves(false, true));
        assert!(!leaves(true, true));
        assert!(!leaves(false, false));
    }

    #[test]
    fn what_the_plugin_cannot_refer_to_is_not_a_key_of_its_own() {
        let mut no_id = attributes(true, false);
        no_id.remove(0);
        assert!(seen(&no_id).is_none());

        let mut not_aes = attributes(true, false);
        not_aes[2] = Attribute::KeyType(KeyType::GENERIC_SECRET);
        assert!(seen(&not_aes).is_none());

        // A label that is not text: the key is there, with no identifier.
        let mut not_text = attributes(true, false);
        not_text[1] = Attribute::Label(vec![0xFF, 0xFE]);
        assert_eq!(seen(&not_text).unwrap().label, None);
    }

    #[test]
    fn settings_that_are_wrong_are_refused_without_showing_them() {
        let read = |text: &str| Settings::read(text).map(|settings| settings.sessions);
        let right = r#"{"library": "/lib/p11.so", "token": "kmipkit", "pin": "s3cret-pin"}"#;
        assert_eq!(read(right).unwrap(), 4);
        for text in [
            "s3cret-pin, and not JSON",
            r#"["s3cret-pin"]"#,
            r#"{"library": "/lib/p11.so", "token": "kmipkit"}"#,
            r#"{"library": "/lib/p11.so", "token": "kmipkit", "pin": 1234}"#,
            r#"{"library": "/lib/p11.so", "token": "kmipkit", "pin": "s3cret-pin", "slot": 0}"#,
            r#"{"library": "/lib/p11.so", "token": "kmipkit", "pin": "s3cret-pin", "sessions": 0}"#,
        ] {
            let refused = read(text).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::BadSettings, "{text}");
            assert!(!refused.detail.contains("s3cret-pin"), "{refused}");
        }
    }

    #[test]
    fn open_with_no_library_is_a_wrong_setting_and_leaves_nothing_open() {
        let settings = r#"{"library": "/nowhere/p11.so", "token": "kmipkit", "pin": "1234"}"#;
        for _ in 0..2 {
            let Err(refused) = SoftHsmPlugin.open(&Config::new(settings)) else {
                panic!("a library that is not there was opened");
            };
            assert_eq!(refused.kind, ErrorKind::BadSettings, "{refused}");
        }
    }

    #[test]
    fn the_mode_of_a_request() {
        use kmipkit_plugin::kmipkit::protocol::attributes::CryptographicParameters;
        let parameters = |mode| CryptographicParameters::new().block_cipher_mode(mode);
        let kind = |parameters: &CryptographicParameters, tag: Option<&[u8]>| {
            let mut request = Crypt::new(Direction::Decrypt, parameters, &[]);
            request.tag = tag;
            mode(&request).err().map(|refused| refused.kind)
        };
        assert_eq!(
            kind(&parameters(BlockCipherMode::Gcm), Some(&[0; 16])),
            None
        );
        assert_eq!(kind(&parameters(BlockCipherMode::Cbc), None), None);
        assert_eq!(
            kind(&parameters(BlockCipherMode::Cbc), Some(&[0; 16])),
            Some(ErrorKind::BadParameters)
        );
        assert_eq!(
            kind(&parameters(BlockCipherMode::Gcm).tag_length(17), None),
            Some(ErrorKind::BadParameters)
        );
        assert_eq!(
            kind(&parameters(BlockCipherMode::Ecb), None),
            Some(ErrorKind::UnsupportedParameters)
        );
    }
}
