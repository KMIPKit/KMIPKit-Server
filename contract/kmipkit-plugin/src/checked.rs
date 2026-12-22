//! The rules of the contract that do not depend on the plugin.

use std::time::Instant;

use kmipkit::Secret;
use kmipkit::protocol::Enumerated;
use kmipkit::spec::{BlockCipherMode, CryptographicAlgorithm, Tag};

use crate::backend::Backend;
use crate::error::{BackendError, ErrorKind};
use crate::types::{
    AttributeChange, Call, Capabilities, Context, CreateKey, Created, Crypt, Crypted, Cursor,
    Destroyed, Found, Health, ImportKey, KeyFacts, KeyPage, KeyRef, Material, ObjectId,
    StateChange,
};

/// Wraps a backend, and enforces the rules that do not depend on the
/// plugin. A call that breaks one is answered here, and never reaches the
/// backend:
///
/// - **A call that is not declared** answers
///   [`NotSupported`](ErrorKind::NotSupported). The optional calls are
///   declared in [`Capabilities::supports`];
///   [`set_state`](Backend::set_state) with
///   [`Tag::State`] in [`Capabilities::keeps`];
///   [`set_attributes`](Backend::set_attributes) with the tag of each
///   attribute it changes in `keeps`.
/// - **A feature the backend does not understand** ([`Context::must`])
///   answers [`MustUnderstand`](ErrorKind::MustUnderstand).
/// - **A request larger than [`Capabilities::max_message_bytes`]** answers
///   [`NoSpace`](ErrorKind::NoSpace). The size of a message is the bytes of
///   its data: the material of a key, or the data, IV, additional data and
///   tag of a [`Crypt`].
/// - **An IV that AES cannot have in its mode** answers
///   [`BadParameters`](ErrorKind::BadParameters): in CBC, CFB and OFB the
///   IV is one block, 16 bytes. The rule holds when the parameters name
///   AES and the mode. A backend may take a shorter IV and fill it by
///   itself, so the rule is here and not in each plugin.
///
/// An answer of the backend larger than its own limit is turned into
/// [`Internal`](ErrorKind::Internal).
///
/// A plugin returns its backend wrapped from
/// [`open`](crate::Plugin::open). The capabilities are read once, here.
/// Wrapping twice does no harm.
pub fn checked(backend: Box<dyn Backend>) -> Box<dyn Backend> {
    let capabilities = backend.capabilities();
    Box::new(Checked {
        backend,
        capabilities,
    })
}

struct Checked {
    backend: Box<dyn Backend>,
    capabilities: Capabilities,
}

impl Checked {
    /// The two rules of every call with a context: declared, and understood.
    fn admit(&self, ctx: &Context<'_>, declared: bool, call: &str) -> Result<(), BackendError> {
        if !declared {
            return Err(BackendError::new(
                ErrorKind::NotSupported,
                format!("the backend does not declare {call}"),
            ));
        }
        match ctx
            .must
            .iter()
            .find(|feature| !self.capabilities.understands.contains(feature))
        {
            Some(feature) => Err(BackendError::new(
                ErrorKind::MustUnderstand,
                format!("the backend does not understand {:?}", feature.0),
            )),
            None => Ok(()),
        }
    }

    fn declared(&self, ctx: &Context<'_>, call: Call, name: &str) -> Result<(), BackendError> {
        self.admit(ctx, self.capabilities.declares(call), name)
    }

    /// A message of `bytes` fits, or the error is of `kind`.
    fn fits(&self, bytes: usize, kind: ErrorKind, what: &str) -> Result<(), BackendError> {
        let limit = self.capabilities.max_message_bytes;
        if u32::try_from(bytes).is_ok_and(|bytes| bytes <= limit) {
            Ok(())
        } else {
            Err(BackendError::new(
                kind,
                format!("{what} has {bytes} bytes; the backend takes {limit}"),
            ))
        }
    }

    /// Whether the backend keeps an attribute other than the state.
    fn keeps(&self, tag: impl PartialEq<Tag>) -> bool {
        self.capabilities
            .keeps
            .iter()
            .any(|kept| *kept != Tag::State && tag == *kept)
    }
}

/// The IV of AES in a mode whose IV is one block is 16 bytes.
fn iv_fits(req: &Crypt<'_>) -> Result<(), BackendError> {
    let parameters = req.parameters;
    let aes =
        parameters.cryptographic_algorithm == Some(Enumerated::Known(CryptographicAlgorithm::Aes));
    let one_block = [
        BlockCipherMode::Cbc,
        BlockCipherMode::Cfb,
        BlockCipherMode::Ofb,
    ]
    .iter()
    .any(|mode| parameters.block_cipher_mode == Some(Enumerated::Known(*mode)));
    match req.iv {
        Some(iv) if aes && one_block && iv.len() != 16 => Err(BackendError::new(
            ErrorKind::BadParameters,
            format!("the IV has {} bytes; AES takes 16 in this mode", iv.len()),
        )),
        _ => Ok(()),
    }
}

fn length(bytes: Option<&[u8]>) -> usize {
    bytes.map_or(0, <[u8]>::len)
}

impl Backend for Checked {
    fn capabilities(&self) -> Capabilities {
        self.capabilities.clone()
    }

    fn health(&self, deadline: Instant) -> Health {
        self.backend.health(deadline)
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        self.admit(ctx, true, "describe_key")?;
        self.backend.describe_key(ctx, id, key)
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        self.admit(ctx, true, "destroy_key")?;
        self.backend.destroy_key(ctx, id, key)
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        self.declared(ctx, Call::CreateKey, "create_key")?;
        self.backend.create_key(ctx, req)
    }

    fn import_key(&self, ctx: &Context<'_>, req: &ImportKey) -> Result<Created, BackendError> {
        self.declared(ctx, Call::ImportKey, "import_key")?;
        self.fits(req.material.bytes.len(), ErrorKind::NoSpace, "the material")?;
        self.backend.import_key(ctx, req)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        self.declared(ctx, Call::ExportKey, "export_key")?;
        let material = self.backend.export_key(ctx, id, key)?;
        self.fits(material.bytes.len(), ErrorKind::Internal, "the material")?;
        Ok(material)
    }

    fn set_state(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &StateChange,
    ) -> Result<(), BackendError> {
        let declared = self.capabilities.keeps.contains(&Tag::State);
        self.admit(ctx, declared, "set_state")?;
        self.backend.set_state(ctx, id, key, change)
    }

    fn set_attributes(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        change: &AttributeChange,
    ) -> Result<(), BackendError> {
        let declared = self
            .capabilities
            .keeps
            .iter()
            .any(|kept| *kept != Tag::State)
            && change
                .set
                .iter()
                .all(|attribute| self.keeps(attribute.tag()))
            && change.delete.iter().all(|tag| self.keeps(*tag));
        self.admit(ctx, declared, "set_attributes of these attributes")?;
        self.backend.set_attributes(ctx, id, key, change)
    }

    fn crypt(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
        req: &Crypt<'_>,
    ) -> Result<Crypted, BackendError> {
        self.declared(ctx, Call::Crypt, "crypt")?;
        let request = req.data.len() + length(req.iv) + length(req.aad) + length(req.tag);
        self.fits(request, ErrorKind::NoSpace, "the request")?;
        iv_fits(req)?;
        let crypted = self.backend.crypt(ctx, id, key, req)?;
        let answer =
            crypted.data.len() + length(crypted.iv.as_deref()) + length(crypted.tag.as_deref());
        self.fits(answer, ErrorKind::Internal, "the answer")?;
        Ok(crypted)
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        self.declared(ctx, Call::Random, "random")?;
        // The answer is as large as what is asked.
        self.fits(bytes as usize, ErrorKind::NoSpace, "the random data")?;
        self.backend.random(ctx, bytes)
    }

    fn list_keys(
        &self,
        ctx: &Context<'_>,
        after: Option<&Cursor>,
        limit: u32,
    ) -> Result<KeyPage, BackendError> {
        self.declared(ctx, Call::ListKeys, "list_keys")?;
        self.backend.list_keys(ctx, after, limit)
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        self.declared(ctx, Call::FindKey, "find_key")?;
        self.backend.find_key(ctx, id)
    }

    fn refresh_ref(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Option<KeyRef>, BackendError> {
        self.declared(ctx, Call::RefreshRef, "refresh_ref")?;
        self.backend.refresh_ref(ctx, id, key)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::Duration;

    use kmipkit::protocol::attributes::{Attribute, CryptographicParameters, Name};
    use kmipkit::spec::{CryptographicUsageMask, ProtectionStorageMask};

    use super::*;
    use crate::types::{Direction, Feature, KeyClass, KeySpec, RequestId, Storage, Support};

    /// A backend that answers every call, and counts the calls it gets.
    struct Open {
        capabilities: Capabilities,
        calls: Arc<AtomicU32>,
        /// What `crypt` and `export_key` answer.
        answer: usize,
    }

    impl Open {
        fn called<T>(&self, answer: T) -> Result<T, BackendError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(answer)
        }
    }

    fn spec() -> KeySpec {
        KeySpec::new(KeyClass::Opaque, None, 8)
    }

    impl Backend for Open {
        fn capabilities(&self) -> Capabilities {
            self.capabilities.clone()
        }
        fn health(&self, _: Instant) -> Health {
            Health::Ok
        }
        fn describe_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<KeyFacts, BackendError> {
            self.called(KeyFacts::new(spec(), true))
        }
        fn destroy_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<Destroyed, BackendError> {
            self.called(Destroyed::Now)
        }
        fn create_key(&self, _: &Context<'_>, _: &CreateKey) -> Result<Created, BackendError> {
            self.called(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
        }
        fn import_key(&self, _: &Context<'_>, _: &ImportKey) -> Result<Created, BackendError> {
            self.called(Created::new(KeyRef(vec![1]), KeyFacts::new(spec(), true)))
        }
        fn export_key(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<Material, BackendError> {
            self.called(Material::clear(KeyClass::Opaque, vec![0; self.answer]))
        }
        fn set_state(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            _: &StateChange,
        ) -> Result<(), BackendError> {
            self.called(())
        }
        fn set_attributes(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            _: &AttributeChange,
        ) -> Result<(), BackendError> {
            self.called(())
        }
        fn crypt(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
            _: &Crypt<'_>,
        ) -> Result<Crypted, BackendError> {
            self.called(Crypted::new(vec![0; self.answer]))
        }
        fn random(&self, _: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
            self.called(Secret::new(vec![0; bytes as usize]))
        }
        fn list_keys(
            &self,
            _: &Context<'_>,
            _: Option<&Cursor>,
            _: u32,
        ) -> Result<KeyPage, BackendError> {
            self.called(KeyPage::new(Vec::new(), None))
        }
        fn find_key(&self, _: &Context<'_>, _: &ObjectId) -> Result<Vec<Found>, BackendError> {
            self.called(Vec::new())
        }
        fn refresh_ref(
            &self,
            _: &Context<'_>,
            _: &ObjectId,
            _: &KeyRef,
        ) -> Result<Option<KeyRef>, BackendError> {
            self.called(None)
        }
    }

    const LIMIT: u32 = 64;
    const CALLS: [Call; 8] = [
        Call::CreateKey,
        Call::ImportKey,
        Call::ExportKey,
        Call::Crypt,
        Call::Random,
        Call::ListKeys,
        Call::FindKey,
        Call::RefreshRef,
    ];

    fn nothing_declared() -> Capabilities {
        Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 1, LIMIT)
    }

    fn everything_declared() -> Capabilities {
        let mut capabilities = nothing_declared();
        capabilities.supports = CALLS.into_iter().map(Support::new).collect();
        capabilities.keeps = vec![Tag::State, Tag::CryptographicUsageMask];
        capabilities.understands = vec![Feature("known".to_owned())];
        capabilities
    }

    fn wrap(capabilities: Capabilities, answer: usize) -> (Box<dyn Backend>, Arc<AtomicU32>) {
        let calls = Arc::new(AtomicU32::new(0));
        let backend = Open {
            capabilities,
            calls: Arc::clone(&calls),
            answer,
        };
        (checked(Box::new(backend)), calls)
    }

    fn context<'a>(must: &'a [Feature]) -> Context<'a> {
        let mut ctx = Context::new(RequestId([7; 16]), Instant::now() + Duration::from_secs(5));
        ctx.must = must;
        ctx
    }

    fn import(bytes: usize) -> ImportKey {
        ImportKey::new(
            ObjectId("id".to_owned()),
            spec(),
            CryptographicUsageMask::default(),
            true,
            Material::clear(KeyClass::Opaque, vec![0; bytes]),
        )
    }

    fn usage() -> AttributeChange {
        AttributeChange::new(
            vec![Attribute::CryptographicUsageMask(
                CryptographicUsageMask::ENCRYPT,
            )],
            Vec::new(),
        )
    }

    /// Every call that has a context, each as the kind of its error.
    fn call_all(
        backend: &dyn Backend,
        ctx: &Context<'_>,
    ) -> Vec<(&'static str, Option<ErrorKind>)> {
        let id = ObjectId("id".to_owned());
        let key = KeyRef(vec![1]);
        let create = CreateKey::new(id.clone(), spec(), CryptographicUsageMask::default(), true);
        let parameters = CryptographicParameters::new();
        let crypt = Crypt::new(Direction::Encrypt, &parameters, b"data");
        fn kind<T>(result: Result<T, BackendError>) -> Option<ErrorKind> {
            result.err().map(|error| error.kind)
        }
        vec![
            ("describe_key", kind(backend.describe_key(ctx, &id, &key))),
            ("destroy_key", kind(backend.destroy_key(ctx, &id, &key))),
            ("create_key", kind(backend.create_key(ctx, &create))),
            ("import_key", kind(backend.import_key(ctx, &import(8)))),
            ("export_key", kind(backend.export_key(ctx, &id, &key))),
            (
                "set_state",
                kind(backend.set_state(ctx, &id, &key, &StateChange::Activate)),
            ),
            (
                "set_attributes",
                kind(backend.set_attributes(ctx, &id, &key, &usage())),
            ),
            ("crypt", kind(backend.crypt(ctx, &id, &key, &crypt))),
            ("random", kind(backend.random(ctx, 8))),
            ("list_keys", kind(backend.list_keys(ctx, None, 10))),
            ("find_key", kind(backend.find_key(ctx, &id))),
            ("refresh_ref", kind(backend.refresh_ref(ctx, &id, &key))),
        ]
    }

    #[test]
    fn what_is_declared_reaches_the_backend() {
        let (backend, calls) = wrap(everything_declared(), 8);
        let known = [Feature("known".to_owned())];
        for (call, error) in call_all(backend.as_ref(), &context(&known)) {
            assert_eq!(error, None, "{call}");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 12);
        assert_eq!(backend.health(Instant::now()), Health::Ok);
        assert_eq!(backend.capabilities(), everything_declared());
    }

    #[test]
    fn what_is_not_declared_is_not_supported_and_does_not_reach_the_backend() {
        let (backend, calls) = wrap(nothing_declared(), 8);
        for (call, error) in call_all(backend.as_ref(), &context(&[])) {
            let required = call == "describe_key" || call == "destroy_key";
            let expected = (!required).then_some(ErrorKind::NotSupported);
            assert_eq!(error, expected, "{call}");
        }
        // Only the two required calls.
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn each_optional_call_is_declared_on_its_own() {
        for declared in CALLS {
            let mut capabilities = nothing_declared();
            capabilities.supports = vec![Support::new(declared)];
            let (backend, calls) = wrap(capabilities, 8);
            let passed = call_all(backend.as_ref(), &context(&[]))
                .into_iter()
                .filter(|(_, error)| error.is_none())
                .count();
            // The two required calls and the one declared.
            assert_eq!(passed, 3, "{declared:?}");
            assert_eq!(calls.load(Ordering::Relaxed), 3, "{declared:?}");
        }
    }

    #[test]
    fn set_state_needs_the_state_among_what_the_backend_keeps() {
        let mut capabilities = nothing_declared();
        capabilities.keeps = vec![Tag::CryptographicUsageMask];
        let (backend, _) = wrap(capabilities, 8);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let error = backend
            .set_state(&context(&[]), &id, &key, &StateChange::Activate)
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotSupported);
    }

    #[test]
    fn set_attributes_needs_each_attribute_among_what_the_backend_keeps() {
        let mut capabilities = nothing_declared();
        capabilities.keeps = vec![Tag::State, Tag::CryptographicUsageMask];
        let (backend, calls) = wrap(capabilities, 8);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let ctx = context(&[]);
        let set = |change: &AttributeChange| {
            backend
                .set_attributes(&ctx, &id, &key, change)
                .err()
                .map(|error| error.kind)
        };

        assert_eq!(set(&usage()), None);
        let delete = AttributeChange::new(Vec::new(), vec![Tag::CryptographicUsageMask]);
        assert_eq!(set(&delete), None);
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // One attribute the backend does not keep spoils the change; and
        // the state does not travel as an attribute.
        let mut mixed = usage();
        mixed.set.push(Attribute::Name(Name::new("a name")));
        assert_eq!(set(&mixed), Some(ErrorKind::NotSupported));
        let name = AttributeChange::new(Vec::new(), vec![Tag::Name]);
        assert_eq!(set(&name), Some(ErrorKind::NotSupported));
        let state = AttributeChange::new(Vec::new(), vec![Tag::State]);
        assert_eq!(set(&state), Some(ErrorKind::NotSupported));
        assert_eq!(calls.load(Ordering::Relaxed), 2);

        // A backend that keeps only the state has no set_attributes.
        let mut capabilities = nothing_declared();
        capabilities.keeps = vec![Tag::State];
        let (backend, _) = wrap(capabilities, 8);
        let error = backend
            .set_attributes(
                &ctx,
                &id,
                &key,
                &AttributeChange::new(Vec::new(), Vec::new()),
            )
            .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotSupported);
    }

    #[test]
    fn a_feature_the_backend_does_not_understand_stops_every_call() {
        let (backend, calls) = wrap(everything_declared(), 8);
        let must = [Feature("known".to_owned()), Feature("new".to_owned())];
        for (call, error) in call_all(backend.as_ref(), &context(&must)) {
            assert_eq!(error, Some(ErrorKind::MustUnderstand), "{call}");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_request_too_large_does_not_reach_the_backend() {
        let (backend, calls) = wrap(everything_declared(), 8);
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let limit = LIMIT as usize;

        assert!(backend.import_key(&ctx, &import(limit)).is_ok());
        let error = backend.import_key(&ctx, &import(limit + 1)).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NoSpace);

        assert!(backend.random(&ctx, LIMIT).is_ok());
        let error = backend.random(&ctx, LIMIT + 1).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NoSpace);

        // The data, the IV, the additional data and the tag count together.
        let parameters = CryptographicParameters::new();
        let data = vec![0; limit - 3];
        let mut crypt = Crypt::new(Direction::Decrypt, &parameters, &data);
        crypt.iv = Some(&[1]);
        crypt.aad = Some(&[2]);
        crypt.tag = Some(&[3]);
        assert!(backend.crypt(&ctx, &id, &key, &crypt).is_ok());
        crypt.aad = Some(&[2, 2]);
        let error = backend.crypt(&ctx, &id, &key, &crypt).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NoSpace);

        assert_eq!(calls.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn an_iv_that_aes_cannot_have_does_not_reach_the_backend() {
        let (backend, calls) = wrap(everything_declared(), 8);
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let cbc = CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Aes)
            .block_cipher_mode(BlockCipherMode::Cbc);
        let gcm = cbc.clone().block_cipher_mode(BlockCipherMode::Gcm);
        // The algorithm is not named: the key says it, and the wrapper
        // does not know the key.
        let unnamed = CryptographicParameters::new().block_cipher_mode(BlockCipherMode::Cbc);

        let crypt = |parameters, iv| {
            let mut crypt = Crypt::new(Direction::Encrypt, parameters, &[]);
            crypt.iv = iv;
            backend.crypt(&ctx, &id, &key, &crypt).map_err(|e| e.kind)
        };
        assert_eq!(crypt(&cbc, Some(&[0; 3])), Err(ErrorKind::BadParameters));
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(crypt(&cbc, Some(&[0; 16])).is_ok());
        assert!(crypt(&cbc, None).is_ok());
        assert!(crypt(&gcm, Some(&[0; 3])).is_ok());
        assert!(crypt(&unnamed, Some(&[0; 3])).is_ok());
        assert_eq!(calls.load(Ordering::Relaxed), 4);
    }

    #[test]
    fn an_answer_too_large_is_an_internal_error() {
        let (backend, _) = wrap(everything_declared(), LIMIT as usize + 1);
        let ctx = context(&[]);
        let (id, key) = (ObjectId("id".to_owned()), KeyRef(vec![1]));
        let parameters = CryptographicParameters::new();
        let crypt = Crypt::new(Direction::Encrypt, &parameters, b"data");
        let error = backend.crypt(&ctx, &id, &key, &crypt).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Internal);
        let error = backend.export_key(&ctx, &id, &key).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Internal);
    }

    #[test]
    fn wrapping_twice_changes_nothing() {
        let (once, calls) = wrap(everything_declared(), 8);
        let twice = checked(once);
        for (call, error) in call_all(twice.as_ref(), &context(&[])) {
            assert_eq!(error, None, "{call}");
        }
        assert_eq!(calls.load(Ordering::Relaxed), 12);
    }
}
