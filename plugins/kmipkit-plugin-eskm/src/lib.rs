//! A plugin of KMIPKit-Server whose keys live in a Utimaco ESKM, through the
//! REST interface of that appliance. **It is a demonstration**: of a plugin
//! over an interface that is not KMIP. For an ESKM that matters there is the
//! KMIP bridge.
//!
//! `docs/plugin-eskm.md` is for who installs it, and decision 0061 has the
//! reasons.
//!
//! | Contract | In the ESKM |
//! |---|---|
//! | The label | The name of the key: `kmipkit-` and the `ObjectId` |
//! | The reference | That name; of a pair, its public key too |
//! | A creation | Three requests at most: make it, look at it, ask for its public key. What is not what was asked for is deleted |
//! | A signature | Made there, and verified here before it is given to anybody |
//! | An answer that is lost | `OutcomeUnknown` if a change was asked for, and `Unavailable` if not |

mod settings;
mod talk;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm as Algorithm, HashingAlgorithm, ProtectionStorageMask,
};
use kmipkit_plugin::{
    Backend, BackendError, Call, Capabilities, Config, Context, CreateKey, Created, Destroyed,
    ErrorKind, Found, Health, ImportKey, KeyClass, KeyFacts, KeyRef, KeySpec, Material,
    MaterialForm, ObjectId, Plugin, PluginInfo, Sign, Signed, Step, Storage, Support, ToSign,
    Verified, Verify, checked,
};
use kmipkit_plugin_common::signature::{self, Hashing, Plan, Scheme};
use kmipkit_plugin_common::streams::Streams;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use settings::wrong;
use talk::{Answer, Eskm, Failed};

pub use settings::Settings;

/// The most random bytes the ESKM gives at once, and the largest data of a
/// call.
const MOST_BYTES: u32 = 4096;

/// The most data the ESKM signs. Its reference gives a limit of 2048 and does
/// not say whether it is of the data or of its base64, which is what
/// travels: this is the smaller of the two.
const MOST_SIGNED: usize = 2048 / 4 * 3;

const AES: [u32; 3] = [128, 192, 256];
const RSA: [u32; 3] = [2048, 3072, 4096];

/// How long opening the backend may take: the contract gives it no deadline.
const OPENING: Duration = Duration::from_secs(10);

/// The ESKM plugin. Its name, for the catalogue of the server, is `eskm`.
///
/// Its settings are those of [`Settings::from_json`].
#[derive(Debug, Clone, Copy, Default)]
pub struct EskmPlugin;

impl Plugin for EskmPlugin {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("eskm", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }

    /// Asks the ESKM for one random byte: it shows that it is there, who it
    /// is, that it takes the password and that its operations are on.
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        if !self.info().contract.contains(&config.core) {
            return Err(error(
                ErrorKind::NotSupported,
                format!("the ESKM plugin does not speak contract {}", config.core),
            ));
        }
        let settings = Settings::from_json(&config.settings)?;
        let eskm = Eskm::new(&settings)?;
        match eskm.exchange(Instant::now() + OPENING, "GET", &random_path(1), &[]) {
            Err(Failed::NoTrust(why)) => return Err(wrong(format!("the ESKM: {why}"))),
            Err(failed) => return Err(failed.means(false)),
            Ok(answer) if answer.status == 401 => {
                return Err(wrong("the ESKM does not take the user or its password"));
            }
            Ok(answer) if is_off(&answer) => {
                return Err(wrong(
                    "the key and crypto operations of the REST server of the ESKM are off",
                ));
            }
            Ok(answer) => {
                let answer = accepted(answer, false)?;
                random_bytes(&answer, 1)
                    .map_err(|_| wrong("what answers there is not the REST server of an ESKM"))?;
            }
        }
        Ok(checked(Box::new(EskmBackend {
            eskm,
            streams: Streams::new(16, Duration::from_secs(60)),
            connections: settings.connections,
        })))
    }
}

struct EskmBackend {
    eskm: Eskm,
    /// Long data whose signature is verified, which is done here.
    streams: Streams<Hashing>,
    connections: u32,
}

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}

fn unsupported(detail: impl Into<String>) -> BackendError {
    error(ErrorKind::UnsupportedParameters, detail)
}

// --- What the ESKM answers ----------------------------------------------------

/// Whether the text of an answer has these words. The reference does not say
/// whether a message comes as text or inside JSON, so they are looked for.
fn says(answer: &[u8], words: &str) -> bool {
    answer
        .windows(words.len())
        .any(|part| part.eq_ignore_ascii_case(words.as_bytes()))
}

fn is_off(answer: &Answer) -> bool {
    answer.status == 500 && says(&answer.body, "disabled")
}

/// The body of an answer that says yes, or the kind of a no.
///
/// The detail never quotes the ESKM: what it says may have in it what it was
/// sent.
fn accepted(answer: Answer, changes: bool) -> Result<Zeroizing<Vec<u8>>, BackendError> {
    use ErrorKind as K;
    let said = |words| says(&answer.body, words);
    let (kind, why) = match answer.status {
        200..300 => return Ok(answer.body),
        // The login was lost: no key is said to be gone for it.
        401 => (K::Unavailable, "it does not take the user or its password"),
        403 | 412 if said("not exportable") => (K::NotExtractable, "the key may not leave it"),
        403 => (K::Denied, "the user may not do this with the key"),
        404 => (K::Unavailable, "it does not have, or has not now, the call"),
        409 => (K::AlreadyExists, "a key has this name"),
        412 if said("key not found") => (K::KeyNotFound, "it has no such key"),
        412 if said("too long") => (K::NoSpace, "the data is too long for it"),
        412 | 500
            if said("unsupported")
                || said("not supported")
                || said("unknown algorithm")
                || said("security settings") =>
        {
            (K::UnsupportedParameters, "it does not do this")
        }
        400 | 412 => (K::BadParameters, "it says that the request is wrong"),
        500 if said("key capacity") => (K::NoSpace, "it has no room for more keys"),
        500 if is_off(&answer) => (K::Unavailable, "its key and crypto operations are off"),
        // Anything else that failed there may have failed half way.
        500.. if changes => (K::OutcomeUnknown, "it failed"),
        501.. => (K::Unavailable, "it cannot answer now"),
        _ => (K::Internal, "it failed, or answered what is not known"),
    };
    let status = answer.status;
    Err(error(kind, format!("the ESKM: {why} (status {status})")))
}

/// An answer that is not what the reference says.
fn unexpected(what: &str) -> BackendError {
    error(
        ErrorKind::Internal,
        format!("the ESKM answered without {what}, or it is not as expected"),
    )
}

fn fields(answer: &[u8]) -> Result<Map<String, Value>, BackendError> {
    match serde_json::from_slice(answer) {
        Ok(Value::Object(fields)) => Ok(fields),
        _ => Err(unexpected("a JSON object")),
    }
}

/// Takes a text out of an answer: it may be a key, so it is erased.
fn text(fields: &mut Map<String, Value>, name: &str) -> Result<Zeroizing<String>, BackendError> {
    match fields.remove(name) {
        Some(Value::String(text)) => Ok(Zeroizing::new(text)),
        _ => Err(unexpected(name)),
    }
}

fn base64(fields: &mut Map<String, Value>, name: &str) -> Result<Vec<u8>, BackendError> {
    openssl::base64::decode_block(&text(fields, name)?).map_err(|_| unexpected(name))
}

fn random_path(bytes: u32) -> String {
    format!("/api/v6/randgen/{bytes}")
}

fn random_bytes(answer: &[u8], bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
    let random = Zeroizing::new(base64(&mut fields(answer)?, "randomNumber")?);
    match random.len() == bytes as usize {
        true => Ok(random.to_vec().into()),
        false => Err(unexpected("the random bytes that were asked for")),
    }
}

/// The bytes of a text in hexadecimal.
fn unhex(text: &str) -> Option<Vec<u8>> {
    let digit = |byte: &u8| char::from(*byte).to_digit(16);
    let pair = |pair: &[u8]| match pair {
        [high, low] => Some((digit(high)? * 16 + digit(low)?) as u8),
        _ => None,
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() / 2));
    for two in text.as_bytes().chunks(2) {
        bytes.push(pair(two)?);
    }
    Some(std::mem::take(&mut *bytes))
}

fn hex(bytes: &[u8]) -> Zeroizing<String> {
    let digit = |half: u8| char::from(b"0123456789ABCDEF"[usize::from(half)]);
    let mut text = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for byte in bytes {
        text.push(digit(byte >> 4));
        text.push(digit(byte & 15));
    }
    text
}

// --- A key --------------------------------------------------------------------

/// The name a key has in the ESKM. There it begins with a letter, and an
/// identifier may begin with a digit: hence the prefix, which also says
/// whose the key is.
fn name_of(id: &ObjectId) -> Result<String, BackendError> {
    let name = format!("kmipkit-{}", id.0);
    let taken = |byte: u8| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte);
    match name.len() <= 64 && name.bytes().all(taken) {
        true => Ok(name),
        false => Err(error(
            ErrorKind::BadParameters,
            "the identifier cannot be in the name of a key of the ESKM",
        )),
    }
}

/// What a [`KeyRef`] has: the version of the format, the name of the key
/// and, of a pair, a zero and the public key. The public key is no secret and
/// never changes, and with it here a signature is one request.
struct Reference {
    name: String,
    public_key: Option<Vec<u8>>,
}

impl Reference {
    fn write(&self) -> KeyRef {
        let mut bytes = [&[1], self.name.as_bytes()].concat();
        if let Some(key) = &self.public_key {
            bytes.push(0);
            bytes.extend_from_slice(key);
        }
        KeyRef(bytes)
    }

    /// Reads one, which must be of this object.
    fn read(id: &ObjectId, key: &KeyRef) -> Result<Reference, BackendError> {
        let Some((1, rest)) = key.0.split_first() else {
            return Err(error(
                ErrorKind::KeyNotFound,
                "the reference is not of the ESKM plugin",
            ));
        };
        let (name, public_key) = match rest.iter().position(|byte| *byte == 0) {
            Some(end) => (&rest[..end], Some(rest[end + 1..].to_vec())),
            None => (rest, None),
        };
        let name_of_it = name_of(id)?;
        match name == name_of_it.as_bytes() {
            true => Ok(Reference {
                name: name_of_it,
                public_key,
            }),
            false => Err(error(
                ErrorKind::Denied,
                "the reference is of the key of another object",
            )),
        }
    }
}

/// What to make.
struct Asked<'a> {
    id: &'a ObjectId,
    spec: &'a KeySpec,
    extractable: bool,
    /// The key itself, in hexadecimal, if it is brought.
    bytes: Option<&'a str>,
}

impl EskmBackend {
    /// Sends a request. After the deadline it does nothing.
    fn send(
        &self,
        ctx: &Context<'_>,
        changes: bool,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        if ctx.remaining().is_zero() {
            return Err(error(ErrorKind::Unavailable, "the deadline had passed"));
        }
        let answer = self.eskm.exchange(ctx.deadline, method, path, body);
        accepted(answer.map_err(|failed| failed.means(changes))?, changes)
    }

    fn get(&self, ctx: &Context<'_>, path: &str) -> Result<Zeroizing<Vec<u8>>, BackendError> {
        self.send(ctx, false, "GET", path, &[])
    }

    /// The facts of a key, all but its public key.
    fn facts(&self, ctx: &Context<'_>, name: &str) -> Result<KeyFacts, BackendError> {
        let mut fields = fields(&self.get(ctx, &format!("/api/v6/key/{name}/info"))?)?;
        let algorithm = text(&mut fields, "algorithm")?;
        let (class, algorithm) = match algorithm.to_ascii_uppercase().as_str() {
            "AES" => (KeyClass::Symmetric, Algorithm::Aes),
            "RSA" => (KeyClass::Private, Algorithm::Rsa),
            _ => return Err(unexpected("an algorithm of this plugin")),
        };
        let bits = fields.get("keyLength").and_then(Value::as_u64);
        let bits = bits.and_then(|bits| u32::try_from(bits).ok());
        let bits = bits.ok_or_else(|| unexpected("keyLength"))?;
        let exportable = text(&mut fields, "exportable")?;
        let exportable = match exportable.to_ascii_lowercase().as_str() {
            "yes" => true,
            "no" => false,
            _ => return Err(unexpected("exportable")),
        };
        let spec = KeySpec::new(class, Some(algorithm.into()), bits);
        let mut facts = KeyFacts::new(spec, exportable);
        facts.backend_id = Some(name.to_owned());
        Ok(facts)
    }

    /// The public key of a pair, as the contract wants it. By the reference
    /// the ESKM gives it only of a key that may leave.
    fn public_key(&self, ctx: &Context<'_>, name: &str) -> Result<Vec<u8>, BackendError> {
        let mut fields = fields(&self.get(ctx, &format!("/api/v6/key/{name}/pub"))?)?;
        let pem = text(&mut fields, "publicKey")?;
        Rsa::public_key_from_pem_pkcs1(pem.as_bytes())
            .and_then(PKey::from_rsa)
            .and_then(|key| key.public_key_to_der())
            .map_err(|_| unexpected("publicKey"))
    }

    /// Makes a key, or brings one, and looks at what was made. What is not
    /// what was asked for is deleted, and is not made to be so: a key that
    /// must not leave is never made exportable to have its public key.
    fn make(&self, ctx: &Context<'_>, asked: &Asked<'_>) -> Result<Created, BackendError> {
        let name = name_of(asked.id)?;
        let bits = asked.spec.length_bits.to_string();
        let is_pair = asked.spec.class == KeyClass::Private;
        let mut request = BTreeMap::from([
            ("keyName", name.as_str()),
            ("algorithm", if is_pair { "RSA" } else { "AES" }),
            ("exportable", if asked.extractable { "yes" } else { "no" }),
            // Or nobody could ever destroy it from here.
            ("deletable", "yes"),
        ]);
        match asked.bytes {
            Some(bytes) => request.insert("keyBytes", bytes),
            None => request.insert("keyLength", &bits),
        };
        // Reserved at once: a buffer that grows leaves copies of the key.
        let mut body = Zeroizing::new(Vec::with_capacity(1024));
        serde_json::to_writer(&mut *body, &request)
            .map_err(|_| error(ErrorKind::Internal, "the request could not be written"))?;
        let said = self.send(ctx, true, "POST", "/api/v6/key/", &body)?;

        // The key is there. From here on nobody can say that nothing changed
        // unless it is deleted.
        let changed = |later: BackendError| {
            let detail = format!("a key was made, and then: {later}");
            error(ErrorKind::OutcomeUnknown, detail)
        };
        let why = if says(&said, "fail") {
            "the ESKM made the key and did not save all of what it was told"
        } else {
            let mut facts = self.facts(ctx, &name).map_err(changed)?;
            if facts.spec != *asked.spec || (facts.extractable && !asked.extractable) {
                "the ESKM made another key than the one it was asked for"
            } else if !is_pair {
                let public_key = None;
                return Ok(Created::new(Reference { name, public_key }.write(), facts));
            } else {
                match self.public_key(ctx, &name) {
                    Ok(key) => {
                        facts.public_key = Some(key.clone());
                        let public_key = Some(key);
                        return Ok(Created::new(Reference { name, public_key }.write(), facts));
                    }
                    Err(refused) if refused.kind == ErrorKind::NotExtractable => {
                        "the ESKM does not give the public key of a pair whose private key may \
                         not leave it, and without it there is no pair. Extractable: true makes \
                         one, whose private key may leave the ESKM"
                    }
                    Err(failed) => return Err(changed(failed)),
                }
            }
        };
        self.delete(ctx, &name).map_err(changed)?;
        Err(unsupported(why))
    }

    fn delete(&self, ctx: &Context<'_>, name: &str) -> Result<(), BackendError> {
        let path = format!("/api/v6/key/{name}");
        match self.send(ctx, true, "DELETE", &path, &[]) {
            Ok(said) if says(&said, "fail") => Err(error(
                ErrorKind::OutcomeUnknown,
                "the ESKM deleted the key and says that something failed",
            )),
            Err(gone) if gone.kind == ErrorKind::KeyNotFound => Ok(()),
            answer => answer.map(drop),
        }
    }
}

/// The size of a key that is asked for, if the ESKM has it.
fn is_one_of(spec: &KeySpec, class: KeyClass, algorithm: Algorithm, bits: &[u32]) -> bool {
    spec.class == class
        && spec.algorithm.is_some_and(|named| named == algorithm)
        && bits.contains(&spec.length_bits)
}

impl Backend for EskmBackend {
    fn capabilities(&self) -> Capabilities {
        // Off this system is all that can be said of where the key is: the
        // ESKM does not say how it keeps it.
        let mut capabilities = Capabilities::new(
            Storage::Resident,
            ProtectionStorageMask::OFF_SYSTEM,
            self.connections,
            MOST_BYTES,
        );
        capabilities.labels = true;
        let aes =
            |call| Support::keys(call, KeyClass::Symmetric, Some(Algorithm::Aes.into()), &AES);
        let rsa = |call, bits: &[u32]| {
            Support::keys(call, KeyClass::Private, Some(Algorithm::Rsa.into()), bits)
        };
        capabilities.supports = vec![
            aes(Call::CreateKey),
            aes(Call::ImportKey),
            aes(Call::ExportKey),
            rsa(Call::CreateKeyPair, &RSA),
            rsa(Call::Sign, &RSA),
            rsa(Call::Verify, &[]),
            Support::new(Call::FindKey),
            Support::new(Call::Random),
        ];
        capabilities
    }

    fn health(&self, deadline: Instant) -> Health {
        self.streams.expire();
        let answer = self
            .eskm
            .exchange(deadline, "GET", &random_path(1), &[])
            .map_err(|failed| failed.means(false))
            .and_then(|answer| accepted(answer, false));
        match answer {
            Ok(_) => Health::Ok,
            Err(failed) => Health::Down(failed.detail),
        }
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        let key = Reference::read(id, key)?;
        let mut facts = self.facts(ctx, &key.name)?;
        facts.public_key = key.public_key;
        Ok(facts)
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.delete(ctx, &Reference::read(id, key)?.name)?;
        Ok(Destroyed::Now)
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        if !is_one_of(&req.spec, KeyClass::Symmetric, Algorithm::Aes, &AES) {
            return Err(unsupported("the plugin creates AES of 128, 192 or 256"));
        }
        let asked = Asked {
            id: &req.id,
            spec: &req.spec,
            extractable: req.extractable,
            bytes: None,
        };
        self.make(ctx, &asked)
    }

    fn create_key_pair(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        if !is_one_of(&req.spec, KeyClass::Private, Algorithm::Rsa, &RSA) {
            return Err(unsupported(
                "the plugin makes pairs of RSA 2048, 3072 or 4096",
            ));
        }
        let asked = Asked {
            id: &req.id,
            spec: &req.spec,
            extractable: req.extractable,
            bytes: None,
        };
        self.make(ctx, &asked)
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        if !matches!(req.material.form, MaterialForm::Clear)
            || !is_one_of(&req.spec, KeyClass::Symmetric, Algorithm::Aes, &AES)
        {
            return Err(unsupported("the plugin takes AES keys, in the clear"));
        }
        if req.material.class != req.spec.class
            || req.material.bytes.len() * 8 != req.spec.length_bits as usize
        {
            return Err(error(
                ErrorKind::BadParameters,
                "the material is not what the request says",
            ));
        }
        let asked = Asked {
            id: &req.id,
            spec: &req.spec,
            extractable: req.extractable,
            bytes: Some(&hex(&req.material.bytes)),
        };
        self.make(ctx, &asked)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        let key = Reference::read(id, key)?;
        if key.public_key.is_some() {
            return Err(unsupported("the plugin does not export private keys"));
        }
        let mut fields = fields(&self.get(ctx, &format!("/api/v6/key/{}/", key.name))?)?;
        let bits = fields.get("keyLength").and_then(Value::as_u64);
        let bytes = unhex(&text(&mut fields, "keyBytes")?).map(Zeroizing::new);
        match bytes {
            Some(bytes) if !bytes.is_empty() && bits == Some(bytes.len() as u64 * 8) => {
                Ok(Material::clear(KeyClass::Symmetric, bytes.to_vec()))
            }
            _ => Err(unexpected("keyBytes")),
        }
    }

    fn sign(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Sign<'_>,
    ) -> Result<Signed, BackendError> {
        let key = Reference::read(id, key)?;
        let spki = key.public_key.as_deref();
        let spki = spki.ok_or_else(|| unsupported("the plugin does not know the public key"))?;
        let (public, spec) = signature::public_key(spki)?;
        let plan = Plan::of(&spec, req.parameters, true)?;
        // Before the rest: it says no to a digest that is not one.
        let digest = plan.digest(req.input)?;
        let ToSign::Data(data) = req.input else {
            return Err(unsupported(
                "the ESKM hashes what it signs: it takes the data, and not its digest",
            ));
        };
        if req.step != Step::Whole {
            return Err(unsupported("the ESKM signs whole data, and not in pieces"));
        }
        if data.len() > MOST_SIGNED {
            let why = format!("the plugin signs data of up to {MOST_SIGNED} bytes");
            return Err(error(ErrorKind::NoSpace, why));
        }
        let algorithm = match (plan.scheme, plan.hash.name) {
            (Scheme::Pkcs1, HashingAlgorithm::Sha256) => "PKCS1_SHA256",
            (Scheme::Pkcs1, HashingAlgorithm::Sha512) => "PKCS1_SHA512",
            (Scheme::Pss { .. }, HashingAlgorithm::Sha256) => "PSS_SHA256",
            (Scheme::Pss { .. }, HashingAlgorithm::Sha512) => "PSS_SHA512",
            _ => return Err(unsupported("the ESKM signs with SHA-256 or SHA-512")),
        };
        let input = Zeroizing::new(openssl::base64::encode_block(data));
        let mut body = Zeroizing::new(Vec::with_capacity(input.len() + 64));
        let request = BTreeMap::from([("algorithm", algorithm), ("input", input.as_str())]);
        serde_json::to_writer(&mut *body, &request)
            .map_err(|_| error(ErrorKind::Internal, "the request could not be written"))?;
        let path = format!("/api/v6/key/{}/sign/", key.name);
        let answer = self.send(ctx, false, "POST", &path, &body)?;
        let signature = base64(&mut fields(&answer)?, "output")?;
        // The ESKM is not told the salt nor the mask of PSS, and the key of
        // this name may be another by now.
        match plan.verify(&public, &digest, &signature)? {
            true => Ok(Signed::new(signature)),
            false => Err(unsupported(
                "the ESKM made a signature that is not the one it was asked for",
            )),
        }
    }

    /// Done here: it takes no secret.
    fn verify(&self, _ctx: &Context<'_>, req: &Verify<'_>) -> Result<Verified, BackendError> {
        signature::verify(&self.streams, req)
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        match bytes {
            0 => Ok(Vec::new().into()),
            _ => random_bytes(&self.get(ctx, &random_path(bytes))?, bytes),
        }
    }

    /// A name is unique in the ESKM: one key, or none.
    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        let name = name_of(id)?;
        let mut facts = match self.facts(ctx, &name) {
            Ok(facts) => facts,
            Err(gone) if gone.kind == ErrorKind::KeyNotFound => return Ok(Vec::new()),
            Err(failed) => return Err(failed),
        };
        if facts.spec.class == KeyClass::Private {
            facts.public_key = match self.public_key(ctx, &name) {
                Ok(key) => Some(key),
                // A pair whose creation was cut before its end. It is shown,
                // or nobody would destroy it.
                Err(refused) if refused.kind == ErrorKind::NotExtractable => None,
                Err(failed) => return Err(failed),
            };
        }
        let public_key = facts.public_key.clone();
        let key = Reference { name, public_key }.write();
        Ok(vec![Found::new(key, Some(id.clone()), facts)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_one_the_eskm_takes_and_a_reference_is_of_its_object() {
        let id = ObjectId("0e2c1f54-0000-4000-8000-000000000000".to_owned());
        let name = name_of(&id).unwrap();
        assert_eq!(name, "kmipkit-0e2c1f54-0000-4000-8000-000000000000");
        for wrong in ["a/b", "a b", "\u{e9}", &"a".repeat(57)] {
            let refused = name_of(&ObjectId(wrong.to_owned())).unwrap_err();
            assert_eq!(refused.kind, ErrorKind::BadParameters);
        }

        for public_key in [None, Some(vec![0, 1, 0, 2])] {
            let name = name.clone();
            let key = Reference { name, public_key }.write();
            let read = Reference::read(&id, &key).unwrap();
            assert_eq!(read.write(), key);
            let other = ObjectId("another".to_owned());
            let refused = Reference::read(&other, &key).err().unwrap();
            assert_eq!(refused.kind, ErrorKind::Denied);
        }
        for bytes in [vec![], vec![2, b'a']] {
            let refused = Reference::read(&id, &KeyRef(bytes)).err().unwrap();
            assert_eq!(refused.kind, ErrorKind::KeyNotFound);
        }
    }

    #[test]
    fn hexadecimal_comes_and_goes() {
        let bytes = [0x00, 0x9A, 0xFF];
        assert_eq!(*hex(&bytes), "009AFF");
        assert_eq!(unhex("009aFf").unwrap(), bytes);
        for wrong in ["0", "0g", "+1", "\u{e9}"] {
            assert_eq!(unhex(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn a_refusal_is_the_kind_of_its_status_and_its_words() {
        use ErrorKind as K;
        let kind = |status, body: &str, changes| {
            let body = body.as_bytes().to_vec().into();
            let refused = accepted(Answer { status, body }, changes).unwrap_err();
            assert!(!refused.detail.contains("hunter2"));
            refused.kind
        };
        for (status, body, expected) in [
            (401, "", K::Unavailable),
            (403, "hunter2", K::Denied),
            (403, "Key is not exportable", K::NotExtractable),
            (412, r#"{"x": "KEY IS NOT EXPORTABLE"}"#, K::NotExtractable),
            (404, "", K::Unavailable),
            (409, "", K::AlreadyExists),
            (412, r#"{"error": "Key not found"}"#, K::KeyNotFound),
            (412, "too long", K::NoSpace),
            (412, "Unsupported key size", K::UnsupportedParameters),
            (412, "hunter2", K::BadParameters),
            (400, "", K::BadParameters),
            (500, "the key capacity", K::NoSpace),
            (500, "operations are disabled", K::Unavailable),
        ] {
            for changes in [true, false] {
                assert_eq!(kind(status, body, changes), expected, "{status} {body}");
            }
        }
        // It may have done half of it.
        for status in [500, 503] {
            assert_eq!(kind(status, "hunter2", true), K::OutcomeUnknown);
        }
        assert_eq!(kind(500, "", false), K::Internal);
        assert_eq!(kind(503, "", false), K::Unavailable);
        // Never followed: where it points is not where the settings say.
        assert_eq!(kind(302, "", true), K::Internal);
    }
}
