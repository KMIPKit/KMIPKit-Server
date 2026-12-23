//! The software plugin of KMIPKit-Server: the server keeps the keys itself.
//!
//! **This plugin is not an HSM.** It is the plugin a person tries first,
//! and the one a laboratory uses. Read what it does not protect before a
//! key that matters goes into it:
//!
//! - **Who can read the master key file and a copy of the catalogue, of
//!   any date, has every key that copy holds.** The administrator of the
//!   machine is one such person, and so is any process of the user the
//!   server runs as.
//! - **A destroyed key is not erased from an old backup.** Destroying is
//!   the server forgetting the reference. A copy of the catalogue made
//!   before still holds the key, encrypted, and the master key still opens
//!   it.
//! - **The keys are in the memory of the server while it uses them.** They
//!   are erased when dropped, and not before; the memory is not locked, so
//!   swap and a core dump can hold them.
//! - **If the master key is lost, every key is lost.** There is no other
//!   copy and no way back.
//!
//! `docs/plugin-software.md` says the same at length, with what an attacker
//! gets in each case.
//!
//! # How it keeps a key
//!
//! The plugin stores nothing. The key is **inside its reference**
//! ([`Storage::InReference`]): its bytes, encrypted with AES-256-GCM under
//! a master key, which lives in a file. The catalogue of the server keeps
//! the reference. The seal is bound to the identifier of the object: a
//! reference copied onto another object does not open.
//!
//! The format of the reference, the life of the master key and the limits
//! of both are in decision record 0016
//! (`docs/decisions/0016-the-reference-and-the-master-key-of-the-software-plugin.md`).
//!
//! # What it does with a key
//!
//! It creates and imports symmetric keys (AES, 3DES, ChaCha20 and
//! ChaCha20-Poly1305), imports secret data and opaque objects, exports
//! what may leave, encrypts and decrypts, whole or in pieces, and gives
//! random bytes. It keeps RSA and DSA private keys that are imported, and
//! gives them back: it does not make one, and does nothing with one.
//! **All the cryptography is OpenSSL's**; none is written here.
//!
//! 3DES and ECB are here because the KMIP profiles ask for them. Neither
//! is a cipher to choose today: 3DES has a block of 64 bits, and ECB shows
//! which blocks of the data are equal. The plugin does both when asked and
//! never by itself.
//!
//! # For the server
//!
//! [`SoftwarePlugin`] is the plugin, for the contract. [`Settings`] are
//! its settings, [`open`] opens it with settings already read, and
//! [`create_master_key_file`] makes a master key: `open` never does.
//!
//! ```
//! use kmipkit_plugin::{Config, Plugin};
//! use kmipkit_plugin_software::{SoftwarePlugin, create_master_key_file};
//!
//! # let folder = std::env::temp_dir().join(format!("kmipkit-doc-{}", std::process::id()));
//! # std::fs::create_dir_all(&folder)?;
//! let file = folder.join("master-1.key");
//! # let _ = std::fs::remove_file(&file);
//! create_master_key_file(&file)?;
//!
//! let settings = format!(
//!     r#"{{"master_keys": [{{"number": 1, "file": {:?}}}], "seal_with": 1}}"#,
//!     file.to_str().unwrap()
//! );
//! let backend = SoftwarePlugin.open(&Config::new(settings))?;
//! assert_eq!(backend.capabilities().storage, kmipkit_plugin::Storage::InReference);
//! # std::fs::remove_dir_all(&folder)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod cipher;
mod master;
mod seal;
mod settings;

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::protocol::attributes::Digest;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm, HashingAlgorithm, KeyFormatType, ProtectionStorageMask,
};
use kmipkit_plugin::{
    Backend, BackendError, Call, Capabilities, Config, Context, CreateKey, Created, Crypt, Crypted,
    Destroyed, ErrorKind, Health, ImportKey, KeyClass, KeyFacts, KeyRef, KeySpec, Material,
    MaterialForm, ObjectId, Plugin, PluginInfo, Step, Storage, StreamRef, Support, checked,
};
use openssl::pkey::{Id, PKey};
use zeroize::Zeroizing;

use cipher::Work;
use master::MasterKeys;
use seal::Opened;

pub use master::create_master_key_file;
pub use settings::{MasterKeyFile, Settings};

/// The software plugin. Its name, for the catalogue of the server, is
/// `software`.
///
/// Its settings are those of [`Settings::from_json`]. Opening reads the
/// master keys from their files and never makes one.
#[derive(Debug, Clone, Copy, Default)]
pub struct SoftwarePlugin;

impl Plugin for SoftwarePlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("software", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }

    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        if !self.info().contract.contains(&config.core) {
            return Err(error(
                ErrorKind::NotSupported,
                format!(
                    "the software plugin does not speak contract {}",
                    config.core
                ),
            ));
        }
        open(&Settings::from_json(&config.settings)?)
    }
}

/// Opens the backend with settings that are read already.
///
/// It reads each master key from its file. A file that is missing, that
/// others than its owner can open, or that does not hold a master key is
/// [`BadSettings`](ErrorKind::BadSettings): nothing is made in its place.
/// The backend comes wrapped in [`checked`], as the contract asks.
pub fn open(settings: &Settings) -> Result<Box<dyn Backend>, BackendError> {
    Ok(checked(Box::new(SoftwareBackend {
        keys: MasterKeys::load(settings)?,
        settings: settings.clone(),
        streams: Mutex::new(HashMap::new()),
    })))
}

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

/// The bytes of the reference of a long data in pieces: random, so that
/// nobody continues the long data of another.
const STREAM_REF: usize = 16;

/// The private keys the plugin keeps: those the server converts to and
/// from the formats of KMIP.
const PRIVATE: [(CryptographicAlgorithm, Id); 2] = [
    (CryptographicAlgorithm::Rsa, Id::RSA),
    (CryptographicAlgorithm::Dsa, Id::DSA),
];

/// What a PKCS#8 holds, read by OpenSSL: the algorithm of the key, its
/// size in bits and its public key, as a SubjectPublicKeyInfo. `None` for
/// what is not a PKCS#8 in the clear, or is a key the plugin does not
/// keep.
fn private_key(pkcs8: &[u8]) -> Option<(CryptographicAlgorithm, u32, Vec<u8>)> {
    let key = PKey::private_key_from_pkcs8(pkcs8).ok()?;
    let (algorithm, _) = PRIVATE.iter().find(|(_, id)| *id == key.id())?;
    Some((*algorithm, key.bits(), key.public_key_to_der().ok()?))
}

/// Long data between two of its pieces.
struct Stream {
    work: Work,
    /// The object whose key it began with.
    id: ObjectId,
    /// When its last piece came.
    touched: Instant,
}

struct SoftwareBackend {
    keys: MasterKeys,
    settings: Settings,
    streams: Mutex<HashMap<[u8; STREAM_REF], Stream>>,
}

impl SoftwareBackend {
    /// Every call starts here: after its deadline, a call does nothing.
    fn enter(&self, ctx: &Context<'_>) -> Result<(), BackendError> {
        if ctx.remaining().is_zero() {
            return Err(error(ErrorKind::Unavailable, "the deadline had passed"));
        }
        Ok(())
    }

    fn facts(spec: KeySpec, extractable: bool, material: &[u8]) -> KeyFacts {
        let mut facts = KeyFacts::new(spec, extractable);
        // A symmetric key in the contract is its bytes, which is the Raw
        // format of KMIP. Secret data and opaque objects arrive through the
        // server, which hashes them in the format they came in; and so
        // does a private key, whose public key the contract asks for.
        match facts.spec.class {
            KeyClass::Symmetric => {
                facts.digests = vec![Digest {
                    hashing_algorithm: HashingAlgorithm::Sha256.into(),
                    digest_value: Some(openssl::sha::sha256(material).to_vec()),
                    key_format_type: Some(KeyFormatType::Raw.into()),
                }];
            }
            KeyClass::Private => {
                facts.public_key = private_key(material).map(|(_, _, public)| public);
            }
            _ => {}
        }
        facts
    }

    fn keep(
        &self,
        id: &ObjectId,
        spec: &KeySpec,
        extractable: bool,
        material: &[u8],
    ) -> Result<Created, BackendError> {
        let key = seal::seal(&self.keys, id, spec, extractable, material)?;
        // The size and the class, and nothing the request said besides.
        let spec = KeySpec::new(spec.class, spec.algorithm, spec.length_bits);
        Ok(Created::new(key, Self::facts(spec, extractable, material)))
    }

    fn open(&self, id: &ObjectId, key: &KeyRef) -> Result<Opened, BackendError> {
        seal::open(&self.keys, id, key)
    }

    /// The table of long data, with what waited too long forgotten. A
    /// panic elsewhere must not take the table with it.
    fn streams(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; STREAM_REF], Stream>> {
        let mut streams = self.streams.lock().unwrap_or_else(PoisonError::into_inner);
        let idle = self.settings.stream_idle;
        streams.retain(|_, stream| stream.touched.elapsed() < idle);
        streams
    }

    /// Takes long data out of the table, to go on with it. It is put back
    /// if its piece ends well: a piece that is refused ends the long data.
    fn take(
        &self,
        stream: &StreamRef,
        id: &ObjectId,
        req: &Crypt<'_>,
    ) -> Result<([u8; STREAM_REF], Stream), BackendError> {
        let gone = || {
            error(
                ErrorKind::BadParameters,
                "no long data has this reference: it ended, it waited too long, or it never began",
            )
        };
        let name = <[u8; STREAM_REF]>::try_from(stream.0.as_slice()).map_err(|_| gone())?;
        let stream = self.streams().remove(&name).ok_or_else(gone)?;
        if stream.id != *id || stream.work.direction != req.direction {
            return Err(error(
                ErrorKind::BadParameters,
                "the long data began with another key, or in the other direction",
            ));
        }
        if req.iv.is_some() || req.aad.is_some() {
            return Err(error(
                ErrorKind::BadParameters,
                "the IV and the additional data come with the first piece only",
            ));
        }
        Ok((name, stream))
    }
}

impl Backend for SoftwareBackend {
    fn capabilities(&self) -> Capabilities {
        let mut capabilities = Capabilities::new(
            Storage::InReference,
            ProtectionStorageMask::SOFTWARE,
            self.settings.max_concurrent,
            self.settings.max_message_bytes,
        );
        for (algorithm, sizes) in cipher::KEYS {
            let bits: Vec<u32> = sizes.iter().map(|(bits, _)| *bits).collect();
            for call in [Call::CreateKey, Call::ImportKey, Call::Crypt] {
                let algorithm = Some(algorithm.into());
                let keys = Support::keys(call, KeyClass::Symmetric, algorithm, &bits);
                capabilities.supports.push(keys);
            }
        }
        for (algorithm, _) in PRIVATE {
            let algorithm = Some(algorithm.into());
            let keys = Support::keys(Call::ImportKey, KeyClass::Private, algorithm, &[]);
            capabilities.supports.push(keys);
        }
        capabilities.supports.extend([
            Support::keys(Call::ImportKey, KeyClass::SecretData, None, &[]),
            Support::keys(Call::ImportKey, KeyClass::Opaque, None, &[]),
            Support::new(Call::ExportKey),
            Support::new(Call::Random),
            Support::new(Call::RefreshRef),
        ]);
        capabilities
    }

    /// The plugin has nothing to reach: it is well while it is open.
    fn health(&self, _deadline: Instant) -> Health {
        Health::Ok
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.enter(ctx)?;
        let opened = self.open(id, key)?;
        Ok(Self::facts(
            opened.spec,
            opened.extractable,
            &opened.material,
        ))
    }

    /// The plugin holds nothing to erase: the server forgets the reference,
    /// and that is the destruction. A copy of the catalogue made before
    /// still holds the key.
    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        _key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.enter(ctx)?;
        Ok(Destroyed::Now)
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let bytes = cipher::key_bytes(&req.spec).ok_or_else(|| {
            error(
                ErrorKind::UnsupportedParameters,
                format!("the plugin makes no key like {:?}", req.spec),
            )
        })?;
        let mut material = Zeroizing::new(vec![0; bytes]);
        openssl::rand::rand_priv_bytes(&mut material)
            .map_err(|_| error(ErrorKind::Internal, "OpenSSL gave no random bytes"))?;
        self.keep(&req.id, &req.spec, req.extractable, &material)
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.enter(ctx)?;
        let (spec, material) = (&req.spec, &req.material);
        if !matches!(material.form, MaterialForm::Clear) {
            return Err(error(
                ErrorKind::UnsupportedParameters,
                "the plugin takes material in the clear",
            ));
        }
        let unsupported = || {
            error(
                ErrorKind::UnsupportedParameters,
                format!("the plugin keeps no key like {spec:?}"),
            )
        };
        // A symmetric key has the bytes of its size. Secret data and
        // opaque objects have any size, in whole bytes. A private key is
        // the PKCS#8 of a key of the algorithm and the size the request
        // says.
        let is_what_it_says = match spec.class {
            KeyClass::Symmetric => {
                let bytes = cipher::key_bytes(spec).ok_or_else(unsupported)?;
                material.bytes.len() == bytes
            }
            KeyClass::Private => {
                let named = |algorithm: CryptographicAlgorithm| {
                    spec.algorithm == Some(algorithm.into()) && spec.curve.is_none()
                };
                if !PRIVATE.iter().any(|(algorithm, _)| named(*algorithm)) {
                    return Err(unsupported());
                }
                private_key(&material.bytes).is_some_and(|(algorithm, bits, _)| {
                    named(algorithm) && bits == spec.length_bits
                })
            }
            KeyClass::SecretData | KeyClass::Opaque
                if spec.algorithm.is_none()
                    && spec.curve.is_none()
                    && spec.length_bits.is_multiple_of(8)
                    && spec.length_bits > 0 =>
            {
                usize::try_from(spec.length_bits / 8).ok() == Some(material.bytes.len())
            }
            _ => return Err(unsupported()),
        };
        if material.class != spec.class || !is_what_it_says {
            return Err(error(
                ErrorKind::BadParameters,
                "the material is not what the request says",
            ));
        }
        self.keep(&req.id, spec, req.extractable, &material.bytes)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.enter(ctx)?;
        let opened = self.open(id, key)?;
        if !opened.extractable {
            return Err(error(ErrorKind::NotExtractable, "the key was made to stay"));
        }
        Ok(Material::clear(opened.spec.class, opened.material))
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        self.enter(ctx)?;
        // Every piece opens the reference: a piece is not taken with a
        // reference that is not the object's.
        let opened = self.open(id, key)?;
        let begin = || {
            let plan = cipher::plan(&opened.spec, req)?;
            let work = Work::begin(&plan, &opened.material, req.direction, req.aad)?;
            Ok::<_, BackendError>((work, plan.chosen))
        };
        match &req.step {
            Step::Whole => {
                let (work, chosen) = begin()?;
                let (data, tag) = work.end(req)?;
                let mut crypted = Crypted::new(data);
                (crypted.iv, crypted.tag) = (chosen, tag);
                Ok(crypted)
            }
            Step::Begin => {
                let (mut work, chosen) = begin()?;
                let mut crypted = Crypted::new(work.piece(req)?);
                let mut name = [0; STREAM_REF];
                openssl::rand::rand_bytes(&mut name)
                    .map_err(|_| error(ErrorKind::Internal, "OpenSSL gave no random bytes"))?;
                let mut streams = self.streams();
                if streams.len() >= self.settings.max_streams as usize {
                    return Err(error(
                        ErrorKind::NoSpace,
                        format!(
                            "{} long data are half way already, the most the settings allow",
                            streams.len()
                        ),
                    ));
                }
                let stream = Stream {
                    work,
                    id: id.clone(),
                    touched: Instant::now(),
                };
                streams.insert(name, stream);
                (crypted.iv, crypted.stream) = (chosen, Some(StreamRef(name.to_vec())));
                Ok(crypted)
            }
            Step::Continue(stream) => {
                let (name, mut stream) = self.take(stream, id, req)?;
                let mut crypted = Crypted::new(stream.work.piece(req)?);
                stream.touched = Instant::now();
                self.streams().insert(name, stream);
                crypted.stream = Some(StreamRef(name.to_vec()));
                Ok(crypted)
            }
            Step::Finish(stream) => {
                let (_, stream) = self.take(stream, id, req)?;
                let (data, tag) = stream.work.end(req)?;
                let mut crypted = Crypted::new(data);
                crypted.tag = tag;
                Ok(crypted)
            }
        }
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        self.enter(ctx)?;
        let mut random = Zeroizing::new(vec![0; bytes as usize]);
        openssl::rand::rand_bytes(&mut random)
            .map_err(|_| error(ErrorKind::Internal, "OpenSSL gave no random bytes"))?;
        Ok(Secret::new(std::mem::take(&mut *random)))
    }

    /// A reference sealed with a master key that is not the one that seals
    /// today is sealed again, with today's. The old one stays good while
    /// the settings name its master key.
    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.enter(ctx)?;
        let opened = self.open(id, key)?;
        if opened.current {
            return Ok(None);
        }
        seal::seal(
            &self.keys,
            id,
            &opened.spec,
            opened.extractable,
            &opened.material,
        )
        .map(Some)
    }
}
