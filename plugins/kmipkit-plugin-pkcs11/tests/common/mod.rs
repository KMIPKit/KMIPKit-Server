//! What the tests with a token share.
#![allow(dead_code)] // Each file of tests uses a part.

use std::env;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::{Slot, TokenInfo};
use cryptoki::types::AuthPin;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute as Kmip, CryptographicParameters};
use kmipkit_plugin::kmipkit::spec::{
    CryptographicAlgorithm as A, CryptographicUsageMask as Mask, RecommendedCurve,
};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Config, Context, CreateKey, Created, Crypt, Crypted,
    Direction, ErrorKind, ImportKey, KeyClass, KeyRef, KeySpec, Material, ObjectId, Plugin,
    RequestId,
};
use kmipkit_plugin_pkcs11::Pkcs11Plugin;
use openssl::pkey::{PKey, Private};
use serde_json::Value;

/// The settings of the plugin, in `KMIPKIT_PKCS11_SETTINGS`.
pub fn settings() -> Value {
    let text = env::var("KMIPKIT_PKCS11_SETTINGS")
        .expect("KMIPKIT_PKCS11_SETTINGS has the settings of the plugin");
    serde_json::from_str(&text).expect("KMIPKIT_PKCS11_SETTINGS is JSON")
}

pub fn config(settings: &Value) -> Config {
    Config::new(settings.to_string())
}

pub fn open(settings: &Value) -> Box<dyn Backend> {
    Pkcs11Plugin::default().open(&config(settings)).unwrap()
}

pub fn now() -> u128 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    since.as_nanos()
}

pub fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

pub fn ctx() -> Context<'static> {
    Context::new(RequestId(now().to_be_bytes()), deadline())
}

/// An identifier nobody used.
pub fn id(what: &str) -> ObjectId {
    ObjectId(format!("test-{what}-{:x}", now()))
}

pub fn symmetric(algorithm: A, bits: u32) -> KeySpec {
    KeySpec::new(KeyClass::Symmetric, Some(algorithm.into()), bits)
}

pub fn rsa(bits: u32) -> KeySpec {
    KeySpec::new(KeyClass::Private, Some(A::Rsa.into()), bits)
}

pub fn curve(curve: RecommendedCurve, bits: u32) -> KeySpec {
    let mut spec = KeySpec::new(KeyClass::Private, Some(A::Ec.into()), bits);
    spec.curve = Some(curve.into());
    spec
}

pub fn both() -> Mask {
    Mask::ENCRYPT | Mask::DECRYPT
}

/// A request for an AES key of 256 bits. `extractable` is what a client asks
/// by default, and no key of the plugin is.
pub fn aes(id: &ObjectId) -> CreateKey {
    CreateKey::new(id.clone(), symmetric(A::Aes, 256), both(), true)
}

pub fn pair(id: &ObjectId, spec: KeySpec) -> CreateKey {
    CreateKey::new(id.clone(), spec, Mask::SIGN, true)
}

pub fn import(
    backend: &dyn Backend,
    id: &ObjectId,
    spec: KeySpec,
    usage: Mask,
    bytes: &[u8],
) -> Result<Created, BackendError> {
    let material = Material::clear(spec.class, bytes.to_vec());
    let request = ImportKey::new(id.clone(), spec, usage, true, material);
    backend.import_key(&ctx(), &request)
}

pub fn import_private(
    backend: &dyn Backend,
    id: &ObjectId,
    spec: KeySpec,
    usage: Mask,
    key: &PKey<Private>,
) -> Created {
    let pkcs8 = key.private_key_to_pkcs8().unwrap();
    import(backend, id, spec, usage, &pkcs8).unwrap()
}

pub fn set_uses(
    backend: &dyn Backend,
    id: &ObjectId,
    key: &KeyRef,
    mask: Mask,
) -> Result<(), BackendError> {
    let change = AttributeChange::new(vec![Kmip::CryptographicUsageMask(mask)], Vec::new());
    backend.set_attributes(&ctx(), id, key, &change)
}

pub fn encrypt(
    backend: &dyn Backend,
    id: &ObjectId,
    key: &KeyRef,
    parameters: &CryptographicParameters,
    data: &[u8],
) -> Result<Crypted, BackendError> {
    let request = Crypt::new(Direction::Encrypt, parameters, data);
    backend.crypt(&ctx(), id, key, &request)
}

pub fn kind<T>(answer: Result<T, BackendError>) -> Option<ErrorKind> {
    answer.err().map(|error| error.kind)
}

/// What a call answered, in a line.
pub fn said<T>(answer: &Result<T, BackendError>) -> String {
    match answer {
        Ok(_) => "done".to_owned(),
        Err(error) => error.to_string(),
    }
}

// --- The library without the plugin -------------------------------------------

/// The library, used directly. A process initializes it once: no backend is
/// open while one of these lives, and a session of it is dropped before it
/// is.
pub struct Direct(pub Pkcs11);

impl Direct {
    pub fn new(settings: &Value) -> Direct {
        let pkcs11 = Pkcs11::new(settings["library"].as_str().unwrap()).unwrap();
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .unwrap();
        Direct(pkcs11)
    }

    pub fn tokens(&self) -> Vec<(Slot, TokenInfo)> {
        let slots = self.0.get_slots_with_token().unwrap();
        slots
            .into_iter()
            .map(|slot| (slot, self.0.get_token_info(slot).unwrap()))
            .collect()
    }

    pub fn slot(&self, label: &str) -> Slot {
        let has = |(_, token): &(Slot, TokenInfo)| token.label() == label;
        self.tokens().into_iter().find(has).unwrap().0
    }

    /// A session of the user of the token of the settings.
    pub fn user(&self, settings: &Value) -> Session {
        let slot = self.slot(settings["token"].as_str().unwrap());
        let session = self.0.open_rw_session(slot).unwrap();
        session.login(UserType::User, Some(&pin(settings))).unwrap();
        session
    }
}

impl Drop for Direct {
    fn drop(&mut self) {
        let _ = self.0.clone().finalize();
    }
}

pub fn pin(settings: &Value) -> AuthPin {
    let file = settings["pin_file"].as_str().unwrap();
    AuthPin::from(std::fs::read_to_string(file).unwrap().trim_end())
}

/// Every object of the token with this label: its class, and the handle.
pub fn labelled(session: &Session, id: &ObjectId) -> Vec<(ObjectClass, ObjectHandle)> {
    let label = Attribute::Label(id.0.clone().into_bytes());
    let class = |handle| {
        let read = session.get_attributes(handle, &[AttributeType::Class]);
        match read.unwrap()[..] {
            [Attribute::Class(class)] => (class, handle),
            _ => panic!("an object with no class"),
        }
    };
    let found = session.find_objects(&[label]).unwrap();
    found.into_iter().map(class).collect()
}

/// A new token in the library, with this PIN for its user. Gives its label.
pub fn new_token(settings: &Value, pin: &str) -> String {
    let label = format!("kmipkit-{:x}", now() & 0xFFFF_FFFF);
    let officer = AuthPin::from("the-officer-of-the-test");
    if let Ok(spare) = env::var("KMIPKIT_PKCS11_SPARE_SLOT") {
        let direct = Direct::new(settings);
        let slot = Slot::try_from(spare.parse::<u64>().unwrap()).unwrap();
        direct.0.init_token(slot, &officer, &label).unwrap();
        let session = direct.0.open_rw_session(slot).unwrap();
        session.login(UserType::So, Some(&officer)).unwrap();
        let first = AuthPin::from("the-pin-the-officer-gave");
        session.init_pin(&first).unwrap();
        session.logout().unwrap();
        // The user changes it before it is good for anything.
        session.login(UserType::User, Some(&first)).unwrap();
        session.set_pin(&first, &AuthPin::from(pin)).unwrap();
        // A token that is initialized again may keep the label it had.
        return direct.0.get_token_info(slot).unwrap().label().to_owned();
    }
    let direct = Direct::new(settings);
    let free = direct
        .tokens()
        .into_iter()
        .find(|(_, token)| !token.token_initialized())
        .expect("the library shows no token that is not initialized")
        .0;
    direct.0.init_token(free, &officer, &label).unwrap();
    drop(direct);

    // The library may move the token when it is initialized again.
    let direct = Direct::new(settings);
    let session = direct.0.open_rw_session(direct.slot(&label)).unwrap();
    session.login(UserType::So, Some(&officer)).unwrap();
    session.init_pin(&AuthPin::from(pin)).unwrap();
    label
}

/// A file with a PIN, for its owner only.
pub fn pin_file(name: &str, pin: &str) -> String {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = env::temp_dir().join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut options = std::fs::OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    writeln!(file, "{pin}").unwrap();
    path.to_str().unwrap().to_owned()
}
