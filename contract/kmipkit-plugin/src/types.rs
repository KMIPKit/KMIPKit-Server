//! The types of the contract: what the server gives a backend and what a
//! backend answers.
//!
//! Most of them are `#[non_exhaustive]`, so that a later version of the
//! contract can add a field. Such a type is made with its `new`, and its
//! fields, which are public, are set afterwards.

use std::fmt;
use std::time::{Duration, Instant};

use kmipkit::Secret;
use kmipkit::protocol::Enumerated;
use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Digest};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, ProtectionStorageMask, RecommendedCurve,
    RevocationReasonCode, Tag,
};

/// The version of the contract that this package defines.
///
/// While the major number is 0, a new version may break a plugin written
/// for the one before. Each change takes a written decision of the
/// project.
pub const CONTRACT: ContractVersion = ContractVersion { major: 0, minor: 1 };

/// A version of the contract.
///
/// The minor number only adds: calls that answer
/// [`NotSupported`](crate::ErrorKind::NotSupported) until a plugin writes
/// them, fields and values. What is added and cannot be ignored safely has a
/// name, a [`Feature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContractVersion {
    /// Changes when a plugin written for the version before may stop working.
    pub major: u16,
    /// Changes when something is added.
    pub minor: u16,
}

impl fmt::Display for ContractVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// `Debug` for bytes that only their owner understands: it shows how many
/// there are, never which. A reference may hold a wrapped key.
macro_rules! opaque_debug {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "(<{} bytes>)"), self.0.len())
            }
        }
    };
}

// --- Who asks -----------------------------------------------------------------

/// Who asks, and until when the answer is useful. It comes with every call.
///
/// The server has already decided that the request is allowed. A backend
/// can use the context to apply a rule of its own and answer
/// [`Denied`](crate::ErrorKind::Denied), or to write the name in its own
/// log. It can only say no: nothing in the contract lets a backend allow
/// what the server refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Context<'a> {
    /// The number of the request, the same one the audit trail of the
    /// server shows.
    pub request: RequestId,
    /// The tenant. [`Context::DEFAULT_TENANT`] while the server has one.
    pub tenant: &'a str,
    /// The client that asks. `None` when the server itself asks: to finish
    /// or undo an operation that was cut, or to look at the backend.
    pub client: Option<&'a Client>,
    /// After this moment the answer is of no use. Inside the server nothing
    /// can cut a call short, so the backend must look at it: before it
    /// starts, and in whatever it waits for. See [`Context::remaining`].
    pub deadline: Instant,
    /// What the backend must understand to answer this call. A call with a
    /// feature that is not in [`Capabilities::understands`] is answered
    /// [`MustUnderstand`](crate::ErrorKind::MustUnderstand);
    /// [`checked`](crate::checked) does it.
    pub must: &'a [Feature],
}

impl<'a> Context<'a> {
    /// The name of the tenant while the server has only one.
    pub const DEFAULT_TENANT: &'static str = "default";

    /// A context for the server itself, in the default tenant, with nothing
    /// that must be understood.
    pub fn new(request: RequestId, deadline: Instant) -> Context<'a> {
        Context {
            request,
            tenant: Context::DEFAULT_TENANT,
            client: None,
            deadline,
            must: &[],
        }
    }

    /// The time left until the deadline; zero once it has passed. A backend
    /// uses it as the time limit of what it waits for (a socket, a session).
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

/// The number of a request. `Display` writes it as 32 hexadecimal digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestId(pub [u8; 16]);

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

/// The client of the server that asks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Client {
    /// Its name in the configuration of the server.
    pub name: String,
    /// The SHA-256 of its certificate.
    pub certificate_sha256: [u8; 32],
    /// The subject of its certificate.
    pub subject: String,
    /// The issuer of its certificate.
    pub issuer: String,
    /// Its user name, if it gave a user name and a password in KMIP.
    pub username: Option<String>,
}

impl Client {
    /// A client that gave no user name.
    pub fn new(
        name: impl Into<String>,
        certificate_sha256: [u8; 32],
        subject: impl Into<String>,
        issuer: impl Into<String>,
    ) -> Client {
        Client {
            name: name.into(),
            certificate_sha256,
            subject: subject.into(),
            issuer: issuer.into(),
            username: None,
        }
    }
}

// --- Keys ---------------------------------------------------------------------

/// The *Unique Identifier* of the object in KMIP. The server chooses it
/// before it calls the backend, and gives it in every call about a key.
///
/// A backend that can label its keys writes it as the label
/// ([`Capabilities::labels`]): that is how a key is found again after a call
/// whose outcome nobody knows.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId(pub String);

/// A reference: the bytes a backend gives the server to find a key again.
/// Only the plugin understands them.
///
/// The rules:
///
/// 1. The server stores a reference and gives it back as it is. It never
///    shows it to a client.
/// 2. It is good for ever: after the server, the plugin or the backend
///    restart.
/// 3. So it holds no slot number, no session number, nothing that changes
///    at a restart.
/// 4. Its first byte is the version of its format, which the plugin
///    chooses. A plugin accepts its old formats for ever.
/// 5. It is not empty and has at most [`KeyRef::MAX_BYTES`] bytes: a wrapped
///    key fits.
/// 6. A plugin that wants another reference for a key (a new master key, a
///    new format) says so in [`refresh_ref`](crate::Backend::refresh_ref).
///    The old one stays good.
///
/// `Debug` shows its length only.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KeyRef(pub Vec<u8>);
opaque_debug!(KeyRef);

impl KeyRef {
    /// The largest reference: 64 KiB.
    pub const MAX_BYTES: usize = 64 * 1024;
}

/// What kind of secret a key is. It fixes the format of its
/// [`Material`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyClass {
    /// A symmetric key. Material: the bytes of the key.
    Symmetric,
    /// A private key. Material: PKCS#8, in DER.
    Private,
    /// A KMIP *Secret Data* object, such as a password. Material: its bytes.
    SecretData,
    /// A KMIP *Opaque Object*. Material: its bytes.
    Opaque,
}

/// What a key is: its class, algorithm and size.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeySpec {
    /// The class.
    pub class: KeyClass,
    /// The algorithm. `None` for secret data and opaque objects.
    pub algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// The size, in bits.
    pub length_bits: u32,
    /// The curve, for a key on an elliptic curve.
    pub curve: Option<Enumerated<RecommendedCurve>>,
}

impl KeySpec {
    /// A specification with no curve.
    pub fn new(
        class: KeyClass,
        algorithm: Option<Enumerated<CryptographicAlgorithm>>,
        length_bits: u32,
    ) -> KeySpec {
        KeySpec {
            class,
            algorithm,
            length_bits,
            curve: None,
        }
    }
}

/// The secret bytes of a key, in the one format of its class.
///
/// A plugin does not know the many key formats of KMIP: the server
/// converts. Symmetric keys, secret data and opaque objects are their bytes
/// and nothing else; a private key is PKCS#8 in DER. A public key is not
/// material: it travels in [`KeyFacts::public_key`].
///
/// The bytes are erased from memory when the value is dropped, and `Debug`
/// does not show them.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Material {
    /// The class, which says the format of the bytes.
    pub class: KeyClass,
    /// Whether the bytes are in the clear.
    pub form: MaterialForm,
    /// The bytes.
    pub bytes: Secret<Vec<u8>>,
}

impl Material {
    /// Material in the clear.
    pub fn clear(class: KeyClass, bytes: impl Into<Secret<Vec<u8>>>) -> Material {
        Material {
            class,
            form: MaterialForm::Clear,
            bytes: bytes.into(),
        }
    }
}

/// How the bytes of a [`Material`] are protected. Wrapped material will be
/// added later, with its [`Feature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MaterialForm {
    /// Not protected: the bytes are the key.
    Clear,
}

/// The request of [`create_key`](crate::Backend::create_key).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CreateKey {
    /// The identifier of the new object. A backend with labels writes it as
    /// the label of the key.
    pub id: ObjectId,
    /// What to create.
    pub spec: KeySpec,
    /// What the key may be used for.
    pub usage: CryptographicUsageMask,
    /// `false`: the backend must never give the material of this key.
    pub extractable: bool,
}

impl CreateKey {
    /// A request to create a key.
    pub fn new(
        id: ObjectId,
        spec: KeySpec,
        usage: CryptographicUsageMask,
        extractable: bool,
    ) -> CreateKey {
        CreateKey {
            id,
            spec,
            usage,
            extractable,
        }
    }
}

/// The request of [`import_key`](crate::Backend::import_key).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ImportKey {
    /// The identifier of the new object. A backend with labels writes it as
    /// the label of the key.
    pub id: ObjectId,
    /// What the material is.
    pub spec: KeySpec,
    /// What the key may be used for.
    pub usage: CryptographicUsageMask,
    /// `false`: the backend must never give the material of this key.
    pub extractable: bool,
    /// The material to keep.
    pub material: Material,
}

impl ImportKey {
    /// A request to keep a key made elsewhere.
    pub fn new(
        id: ObjectId,
        spec: KeySpec,
        usage: CryptographicUsageMask,
        extractable: bool,
        material: Material,
    ) -> ImportKey {
        ImportKey {
            id,
            spec,
            usage,
            extractable,
            material,
        }
    }
}

/// A key the backend has just created or imported.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Created {
    /// The reference to find it again.
    pub key: KeyRef,
    /// What was really created.
    pub facts: KeyFacts,
}

impl Created {
    /// A new key and its facts.
    pub fn new(key: KeyRef, facts: KeyFacts) -> Created {
        Created { key, facts }
    }
}

/// The facts of a key, as the backend states them. The server stores them
/// in its catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyFacts {
    /// What the key really is, which may differ from what was asked.
    pub spec: KeySpec,
    /// Whether the backend would give its material.
    pub extractable: bool,
    /// The public key, as a DER *SubjectPublicKeyInfo*, if the key is
    /// private. The server answers a *Get* of the public key from its
    /// catalogue, even when the private key never leaves the backend.
    pub public_key: Option<Vec<u8>>,
    /// Digests of the material, if the backend can give them. A backend that
    /// cannot leaves this empty, and the object has no *Digest* attribute.
    pub digests: Vec<Digest>,
    /// The name of the key in the backend, for people to read.
    pub backend_id: Option<String>,
    /// The KMIP attributes the backend stores for this key, with their
    /// values: at least those of [`Capabilities::keeps`]. If somebody
    /// changed one behind the server's back, the server sees it here.
    ///
    /// A backend may give more than it keeps, and some of it moves with
    /// every change of the key: a KMIP server changes its *Last Change
    /// Date*. Two answers are equal only if nothing was done to the key
    /// between them.
    pub kept: Vec<Attribute>,
}

impl KeyFacts {
    /// Facts with no public key, no digest, no name and no kept attribute.
    pub fn new(spec: KeySpec, extractable: bool) -> KeyFacts {
        KeyFacts {
            spec,
            extractable,
            public_key: None,
            digests: Vec::new(),
            backend_id: None,
            kept: Vec::new(),
        }
    }
}

/// What [`destroy_key`](crate::Backend::destroy_key) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Destroyed {
    /// The key is gone, or was gone already.
    Now,
    /// The backend will erase the key later, as some clouds do. The server
    /// accepts this answer only if its configuration allows it.
    Scheduled {
        /// When the key will be gone, in seconds since 1970-01-01 UTC.
        at: i64,
    },
}

// --- State and attributes -----------------------------------------------------

/// A change of state, for a backend that has states of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StateChange {
    /// Pre-Active to Active.
    Activate,
    /// Active to Deactivated.
    Deactivate,
    /// The KMIP *Revoke*: to Compromised if the reason is a compromise, to
    /// Deactivated otherwise.
    Revoke {
        /// Why.
        reason: Enumerated<RevocationReasonCode>,
        /// When the key was compromised, in seconds since 1970-01-01 UTC.
        compromised_at: Option<i64>,
        /// A text for people.
        message: Option<String>,
    },
}

/// A change of the attributes a backend keeps itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AttributeChange {
    /// Attributes to set, each with its new value.
    pub set: Vec<Attribute>,
    /// Attributes to delete.
    pub delete: Vec<Tag>,
}

impl AttributeChange {
    /// A change of attributes.
    pub fn new(set: Vec<Attribute>, delete: Vec<Tag>) -> AttributeChange {
        AttributeChange { set, delete }
    }
}

// --- Use ----------------------------------------------------------------------

/// The request of [`crypt`](crate::Backend::crypt): data to encrypt or
/// decrypt.
///
/// `Debug` shows the length of the data, never the data.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Crypt<'a> {
    /// Encrypt or decrypt.
    pub direction: Direction,
    /// The whole data, or one piece of long data.
    pub step: Step,
    /// The KMIP *Cryptographic Parameters*, whole: mode, padding, tag
    /// length and the rest.
    pub parameters: &'a CryptographicParameters,
    /// The data: the plaintext to encrypt, or the ciphertext to decrypt.
    pub data: &'a [u8],
    /// The IV, counter or nonce. With long data, in the first piece. With
    /// none, a backend that encrypts chooses it and gives it in
    /// [`Crypted::iv`].
    pub iv: Option<&'a [u8]>,
    /// The additional authenticated data. With long data, in the first
    /// piece.
    pub aad: Option<&'a [u8]>,
    /// The authentication tag to verify, when decrypting. With long data,
    /// in the last piece.
    pub tag: Option<&'a [u8]>,
}

impl<'a> Crypt<'a> {
    /// The whole data in one call, with no IV, additional data nor tag.
    pub fn new(
        direction: Direction,
        parameters: &'a CryptographicParameters,
        data: &'a [u8],
    ) -> Crypt<'a> {
        Crypt {
            direction,
            step: Step::Whole,
            parameters,
            data,
            iv: None,
            aad: None,
            tag: None,
        }
    }
}

impl fmt::Debug for Crypt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Crypt")
            .field("direction", &self.direction)
            .field("step", &self.step)
            .field("parameters", &self.parameters)
            .field("data", &format_args!("<{} bytes>", self.data.len()))
            .field("iv", &self.iv)
            .field("aad", &self.aad.map(|aad| aad.len()))
            .field("tag", &self.tag)
            .finish()
    }
}

/// The direction of a [`Crypt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Plaintext in, ciphertext out.
    Encrypt,
    /// Ciphertext in, plaintext out.
    Decrypt,
}

/// Which piece of the data a [`Crypt`] carries. Long data comes in pieces:
/// `Begin`, any number of `Continue`, `Finish`. The state between pieces
/// lives in the plugin, which lets it expire by itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// All the data, in one call.
    Whole,
    /// The first piece. The answer carries the [`StreamRef`] of the rest.
    Begin,
    /// A piece in the middle. The answer carries the [`StreamRef`] to give
    /// with the next piece.
    Continue(StreamRef),
    /// The last piece.
    Finish(StreamRef),
}

/// The bytes a backend gives to recognise long data it is in the middle of.
/// Only the plugin understands them. `Debug` shows its length only.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct StreamRef(pub Vec<u8>);
opaque_debug!(StreamRef);

/// The answer of [`crypt`](crate::Backend::crypt).
///
/// The data is erased from memory when the value is dropped, and `Debug`
/// does not show it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Crypted {
    /// The ciphertext, or the plaintext.
    pub data: Secret<Vec<u8>>,
    /// The IV, counter or nonce, if the backend chose it.
    pub iv: Option<Vec<u8>>,
    /// The authentication tag, after encrypting with a mode that has one.
    pub tag: Option<Vec<u8>>,
    /// After [`Step::Begin`] and [`Step::Continue`], the reference to give
    /// with the next piece. `None` after [`Step::Whole`] and
    /// [`Step::Finish`].
    pub stream: Option<StreamRef>,
}

impl Crypted {
    /// An answer with data and nothing else.
    pub fn new(data: impl Into<Secret<Vec<u8>>>) -> Crypted {
        Crypted {
            data: data.into(),
            iv: None,
            tag: None,
            stream: None,
        }
    }
}

// --- Listing ------------------------------------------------------------------

/// Where a page of [`list_keys`](crate::Backend::list_keys) ended. Only the
/// plugin understands it. `Debug` shows its length only.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Cursor(pub Vec<u8>);
opaque_debug!(Cursor);

/// A page of the keys of a backend.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyPage {
    /// The keys of this page. It may be empty and not be the last.
    pub keys: Vec<Found>,
    /// Where to go on. `None`: this was the last page.
    pub next: Option<Cursor>,
}

impl KeyPage {
    /// A page.
    pub fn new(keys: Vec<Found>, next: Option<Cursor>) -> KeyPage {
        KeyPage { keys, next }
    }
}

/// A key found in the backend.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Found {
    /// Its reference.
    pub key: KeyRef,
    /// Its label, if it has one: the [`ObjectId`] it was created with.
    pub id: Option<ObjectId>,
    /// Its facts.
    pub facts: KeyFacts,
}

impl Found {
    /// A key found.
    pub fn new(key: KeyRef, id: Option<ObjectId>, facts: KeyFacts) -> Found {
        Found { key, id, facts }
    }
}

// --- Who the plugin is and what its backend can do ----------------------------

/// Who a plugin is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PluginInfo {
    /// The name of the plugin. The catalogue of a server remembers the
    /// plugin it was made with, and does not open with another.
    pub name: String,
    /// Who wrote it.
    pub vendor: String,
    /// Its own version.
    pub version: String,
    /// The versions of the contract it speaks.
    pub contract: Vec<ContractVersion>,
}

impl PluginInfo {
    /// A plugin that speaks [`CONTRACT`], the version of this package.
    pub fn new(
        name: impl Into<String>,
        vendor: impl Into<String>,
        version: impl Into<String>,
    ) -> PluginInfo {
        PluginInfo {
            name: name.into(),
            vendor: vendor.into(),
            version: version.into(),
            contract: vec![CONTRACT],
        }
    }
}

/// What [`open`](crate::Plugin::open) receives.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// The `plugin` block of the configuration of the server, as JSON text.
    /// The server does not read it: its content is the plugin's. It may
    /// hold a password, so it is erased from memory when dropped and `Debug`
    /// does not show it.
    pub settings: Secret<String>,
    /// The version of the contract the server speaks.
    pub core: ContractVersion,
    /// What the server understands in an answer. A backend answers nothing
    /// that needs a [`Feature`] missing here.
    pub core_understands: Vec<Feature>,
}

impl Config {
    /// The configuration a server of this version of the contract gives.
    pub fn new(settings: impl Into<Secret<String>>) -> Config {
        Config {
            settings: settings.into(),
            core: CONTRACT,
            core_understands: Vec::new(),
        }
    }
}

/// What a backend can do. The server reads it once, after
/// [`open`](crate::Plugin::open): it must not change while the backend is
/// open.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Capabilities {
    /// The features the backend understands ([`Context::must`]).
    pub understands: Vec<Feature>,
    /// Where the material lives.
    pub storage: Storage,
    /// How the material is protected, in the values of the KMIP *Protection
    /// Storage Mask*: software, hardware and the rest.
    pub protection: ProtectionStorageMask,
    /// How many calls the backend takes at the same time: at least one. The
    /// server never sends more; the others wait.
    pub max_concurrent: u32,
    /// The largest request or answer the backend takes, counted as the
    /// bytes of its data: at least one.
    pub max_message_bytes: u32,
    /// Whether the backend writes the [`ObjectId`] of a key as its label.
    /// With labels, repeating a creation creates nothing
    /// ([`AlreadyExists`](crate::ErrorKind::AlreadyExists)) and
    /// [`find_key`](crate::Backend::find_key) finds a key by its
    /// identifier. The backend need not keep a label unique: `find_key`
    /// answers every key that has it.
    pub labels: bool,
    /// Whether the backend can list its keys.
    pub listing: Listing,
    /// The KMIP attributes the backend keeps **and applies** itself. With
    /// [`Tag::State`] here, the server calls
    /// [`set_state`](crate::Backend::set_state) before it changes the state
    /// in its catalogue; with any other attribute,
    /// [`set_attributes`](crate::Backend::set_attributes).
    pub keeps: Vec<Tag>,
    /// What [`destroy_key`](crate::Backend::destroy_key) does.
    pub destroy: DestroyKind,
    /// The optional calls the backend answers, and for which keys. A call
    /// that is not here is not passed to the backend.
    pub supports: Vec<Support>,
    /// The libraries of others the plugin has loaded, such as the PKCS#11
    /// library of a vendor.
    pub loaded: Vec<LoadedLibrary>,
}

impl Capabilities {
    /// A backend that declares nothing optional: no feature, no label, no
    /// listing, no kept attribute, no optional call, no loaded library, and
    /// keys that are destroyed at once.
    pub fn new(
        storage: Storage,
        protection: ProtectionStorageMask,
        max_concurrent: u32,
        max_message_bytes: u32,
    ) -> Capabilities {
        Capabilities {
            understands: Vec::new(),
            storage,
            protection,
            max_concurrent,
            max_message_bytes,
            labels: false,
            listing: Listing::No,
            keeps: Vec::new(),
            destroy: DestroyKind::Immediate,
            supports: Vec::new(),
            loaded: Vec::new(),
        }
    }

    /// Whether `supports` has an entry for this call.
    pub fn declares(&self, call: Call) -> bool {
        self.supports.iter().any(|support| support.call == call)
    }
}

/// Where the material of the keys lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Storage {
    /// In the backend. The reference only points at it.
    Resident,
    /// Inside the reference, wrapped. The backend stores nothing: the
    /// catalogue of the server holds the key, and destroying it is the
    /// server forgetting the reference.
    InReference,
}

/// Whether a backend can list its keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Listing {
    /// It cannot.
    No,
    /// It can, from the first key to the last.
    Full,
    /// It can, and a [`Cursor`] stays good between passes: a later pass
    /// that starts from it gets what is new since then.
    Since,
}

/// What destroying a key means in a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DestroyKind {
    /// The key is gone when the call returns.
    Immediate,
    /// The backend erases the key later ([`Destroyed::Scheduled`]).
    Scheduled,
}

/// An optional call the backend answers, and for which keys.
///
/// It is a coarse filter, for the server to refuse early. The last word is
/// the error
/// [`UnsupportedParameters`](crate::ErrorKind::UnsupportedParameters).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Support {
    /// The call.
    pub call: Call,
    /// The class of key. `None`: any, or the call is not about a key.
    pub class: Option<KeyClass>,
    /// The algorithm. `None`: any.
    pub algorithm: Option<Enumerated<CryptographicAlgorithm>>,
    /// The sizes, in bits. Empty: any.
    pub lengths: Vec<u32>,
}

impl Support {
    /// The call, for any key; or a call that is not about a key, such as
    /// [`Call::Random`].
    pub fn new(call: Call) -> Support {
        Support {
            call,
            class: None,
            algorithm: None,
            lengths: Vec::new(),
        }
    }

    /// The call, for keys of one class and one algorithm, of these sizes.
    pub fn keys(
        call: Call,
        class: KeyClass,
        algorithm: Option<Enumerated<CryptographicAlgorithm>>,
        lengths: &[u32],
    ) -> Support {
        Support {
            call,
            class: Some(class),
            algorithm,
            lengths: lengths.to_vec(),
        }
    }
}

/// The optional calls of [`Backend`](crate::Backend), to declare in
/// [`Capabilities::supports`]. The two other optional calls are declared in
/// [`Capabilities::keeps`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Call {
    /// [`create_key`](crate::Backend::create_key).
    CreateKey,
    /// [`import_key`](crate::Backend::import_key).
    ImportKey,
    /// [`export_key`](crate::Backend::export_key).
    ExportKey,
    /// [`crypt`](crate::Backend::crypt).
    Crypt,
    /// [`random`](crate::Backend::random).
    Random,
    /// [`list_keys`](crate::Backend::list_keys).
    ListKeys,
    /// [`find_key`](crate::Backend::find_key).
    FindKey,
    /// [`refresh_ref`](crate::Backend::refresh_ref).
    RefreshRef,
}

/// A library of somebody else that a plugin has loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedLibrary {
    /// Where it was loaded from.
    pub path: String,
    /// The SHA-256 of the file.
    pub sha256: [u8; 32],
}

/// The name of something added to the contract that cannot be ignored
/// safely.
///
/// An old plugin does not see a new field, and ignores it in silence. If the
/// field meant "never extractable", it would create an extractable key. So
/// each such addition has a name: a backend lists the names it knows in
/// [`Capabilities::understands`], the server puts the ones a request uses in
/// [`Context::must`], and a call with a name the backend does not know is
/// refused before it reaches it. Contract 0.1 defines none.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Feature(pub String);

/// How a backend is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Health {
    /// It works.
    Ok,
    /// It works, with a problem worth telling the administrator.
    Degraded(String),
    /// It does not work.
    Down(String),
}
