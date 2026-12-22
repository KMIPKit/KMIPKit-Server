//! The eleven checks, and what they share.

use std::sync::Barrier;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::protocol::attributes::{Attribute, CryptographicParameters};
use kmipkit_plugin::kmipkit::spec::{
    BlockCipherMode, CryptographicAlgorithm, CryptographicUsageMask, PaddingMethod,
    ProtectionStorageMask, RevocationReasonCode, State, Tag,
};
use kmipkit_plugin::{
    AttributeChange, Backend, BackendError, Call, Capabilities, Config, Context, CreateKey,
    Created, Crypt, Cursor, DestroyKind, Destroyed, Direction, ErrorKind, Feature, Found, Health,
    ImportKey, KeyClass, KeyFacts, KeyRef, KeySpec, Listing, Material, ObjectId, Plugin, RequestId,
    StateChange, Step, Storage,
};

/// How long the checker gives a call.
const PATIENCE: Duration = Duration::from_secs(30);
/// "At once", for a call that arrives after its deadline.
const AT_ONCE: Duration = Duration::from_secs(1);
/// The most calls the checker makes at the same time.
const MOST_CALLERS: u32 = 64;
/// More pages than this is a listing that does not end.
const MOST_PAGES: u32 = 100_000;

/// Why a check stopped before its end.
pub(crate) enum Stop {
    Failed(String),
    Skipped(String),
}

type Checked = Result<(), Stop>;

fn fail<T>(why: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Failed(why.into()))
}

fn skip<T>(why: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Skipped(why.into()))
}

/// Fails the check unless the condition holds.
macro_rules! ensure {
    ($condition:expr, $($why:tt)+) => {
        if !$condition {
            return fail(format!($($why)+));
        }
    };
}

/// A call that must work.
fn ok<T>(call: &str, result: Result<T, BackendError>) -> Result<T, Stop> {
    result.or_else(|error| fail(format!("{call} failed: {error}")))
}

/// A call that must be refused, with one of these kinds.
fn refused<T>(call: &str, result: Result<T, BackendError>, kinds: &[ErrorKind]) -> Checked {
    match result {
        Err(error) if kinds.contains(&error.kind) => Ok(()),
        Err(error) => fail(format!(
            "{call} answered {error}; the contract asks for {kinds:?}"
        )),
        Ok(_) => fail(format!("{call} succeeded; the contract asks for {kinds:?}")),
    }
}

/// Bytes to encrypt or to import. Not a secret: a pattern.
fn pattern(bytes: u32) -> Vec<u8> {
    (0..bytes).map(|index| (index * 7 + 3) as u8).collect()
}

fn aes() -> Enumerated<CryptographicAlgorithm> {
    Enumerated::Known(CryptographicAlgorithm::Aes)
}

fn usage() -> CryptographicUsageMask {
    CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT
}

/// A reference no backend gave.
fn no_key() -> KeyRef {
    KeyRef(vec![0])
}

/// What stands in the place of a backend that is closed.
struct Closed;

impl Closed {
    fn error<T>() -> Result<T, BackendError> {
        Err(BackendError::new(
            ErrorKind::Unavailable,
            "the checker closed the backend",
        ))
    }
}

impl Backend for Closed {
    fn capabilities(&self) -> Capabilities {
        Capabilities::new(Storage::Resident, ProtectionStorageMask::default(), 0, 0)
    }
    fn health(&self, _: Instant) -> Health {
        Health::Down("the checker closed the backend".to_owned())
    }
    fn describe_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        Closed::error()
    }
    fn destroy_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        Closed::error()
    }
}

/// A key a check made.
struct Made {
    id: ObjectId,
    key: KeyRef,
    facts: KeyFacts,
    /// What the checker asked for.
    asked: KeySpec,
}

/// A run of the checker: the open backend and what the checks share.
pub(crate) struct Run<'a> {
    plugin: &'a dyn Plugin,
    config: &'a Config,
    backend: Box<dyn Backend>,
    capabilities: Capabilities,
    /// What the running check created, to destroy when it ends.
    made: Vec<(ObjectId, KeyRef)>,
    /// What the running check has to tell.
    pub(crate) notes: Vec<String>,
    /// Why the backend could not be opened again, when it could not.
    pub(crate) closed: Option<String>,
    /// Different in each run, so that two runs against one backend do not
    /// use the same identifiers.
    stamp: u64,
    serial: AtomicU64,
}

impl<'a> Run<'a> {
    pub(crate) fn open(plugin: &'a dyn Plugin, config: &'a Config) -> Result<Run<'a>, String> {
        let backend = plugin
            .open(config)
            .map_err(|error| format!("the backend did not open: {error}"))?;
        if let Health::Down(why) = backend.health(Instant::now() + PATIENCE) {
            return Err(format!("the backend says it is down: {why}"));
        }
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos() as u64);
        Ok(Run {
            plugin,
            config,
            capabilities: backend.capabilities(),
            backend,
            made: Vec::new(),
            notes: Vec::new(),
            closed: None,
            stamp,
            serial: AtomicU64::new(0),
        })
    }

    fn next(&self) -> u64 {
        self.serial.fetch_add(1, Ordering::Relaxed)
    }

    /// The context of a call of the checker: the server itself asks.
    fn ctx(&self) -> Context<'static> {
        let mut request = [0; 16];
        request[..8].copy_from_slice(&self.stamp.to_be_bytes());
        request[8..].copy_from_slice(&self.next().to_be_bytes());
        Context::new(RequestId(request), Instant::now() + PATIENCE)
    }

    /// An identifier nobody used.
    fn id(&self) -> ObjectId {
        ObjectId(format!(
            "kmipkit-plugin-check-{:x}-{}",
            self.stamp,
            self.next()
        ))
    }

    fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }

    fn declares(&self, call: Call) -> bool {
        self.capabilities.declares(call)
    }

    fn keeps(&self, tag: Tag) -> bool {
        self.capabilities.keeps.contains(&tag)
    }

    /// A key the backend declares for this call and the checker can make:
    /// an AES key if there is one, else whatever is not a private key.
    fn spec_for(&self, call: Call) -> Option<KeySpec> {
        let declared = || {
            self.capabilities
                .supports
                .iter()
                .filter(move |support| support.call == call)
        };
        let support = declared()
            .find(|support| {
                matches!(support.class, None | Some(KeyClass::Symmetric))
                    && support.algorithm.is_none_or(|algorithm| algorithm == aes())
            })
            .or_else(|| declared().find(|support| support.class != Some(KeyClass::Private)))?;
        let class = support.class.unwrap_or(KeyClass::Symmetric);
        let algorithm = support
            .algorithm
            .or((class == KeyClass::Symmetric).then(aes));
        let bits = support.lengths.first().copied().unwrap_or(256);
        Some(KeySpec::new(class, algorithm, bits))
    }

    /// Asks the backend for a key with this identifier: created if the
    /// backend creates, imported if it only imports. `None` if it does
    /// neither for a key the checker can make.
    fn request(
        &self,
        ctx: &Context<'_>,
        id: &ObjectId,
        extractable: bool,
    ) -> Option<(KeySpec, Result<Created, BackendError>)> {
        if let Some(spec) = self.spec_for(Call::CreateKey) {
            let request = CreateKey::new(id.clone(), spec.clone(), usage(), extractable);
            Some((spec, self.backend.create_key(ctx, &request)))
        } else if let Some(spec) = self.spec_for(Call::ImportKey) {
            let material = Material::clear(spec.class, pattern(spec.length_bits / 8));
            let request = ImportKey::new(id.clone(), spec.clone(), usage(), extractable, material);
            Some((spec, self.backend.import_key(ctx, &request)))
        } else {
            None
        }
    }

    /// A new key, destroyed when the check ends.
    fn make(&mut self, extractable: bool) -> Result<Made, Stop> {
        let id = self.id();
        let Some((asked, created)) = self.request(&self.ctx(), &id, extractable) else {
            return skip(
                "the backend declares neither create_key nor import_key for a key the checker \
                 can make: a symmetric key, secret data or an opaque object",
            );
        };
        let created = ok("making a key", created)?;
        self.made.push((id.clone(), created.key.clone()));
        Ok(Made {
            id,
            key: created.key,
            facts: created.facts,
            asked,
        })
    }

    fn describe(&self, key: &Made) -> Result<KeyFacts, BackendError> {
        self.backend.describe_key(&self.ctx(), &key.id, &key.key)
    }

    /// After a creation that must not have happened: with labels, no key
    /// has the identifier.
    fn left_nothing(&mut self, id: &ObjectId, what: &str) -> Checked {
        if !self.declares(Call::FindKey) {
            self.note(format!(
                "find_key is not declared: the checker cannot see whether {what} left a key"
            ));
            return Ok(());
        }
        let found = ok("find_key", self.backend.find_key(&self.ctx(), id))?;
        let left = !found.is_empty();
        self.made
            .extend(found.into_iter().map(|found| (id.clone(), found.key)));
        ensure!(!left, "{what} left a key in the backend");
        Ok(())
    }

    /// Closes the backend and opens it again.
    fn reopen(&mut self) -> Checked {
        // The old one is dropped here, before the new one is opened.
        self.backend = Box::new(Closed);
        match self.plugin.open(self.config) {
            Ok(backend) => {
                self.backend = backend;
                Ok(())
            }
            Err(error) => {
                let why = format!("the backend did not open a second time: {error}");
                self.closed = Some(why.clone());
                fail(why)
            }
        }
    }

    /// Destroys what the check that just ended created.
    pub(crate) fn clean(&mut self) {
        for (id, key) in std::mem::take(&mut self.made) {
            let destroy = || self.backend.destroy_key(&self.ctx(), &id, &key);
            let mut destroyed = destroy();
            if destroyed.is_err() && self.keeps(Tag::State) {
                // A backend with states may not destroy an active key.
                let _ = self
                    .backend
                    .set_state(&self.ctx(), &id, &key, &compromised());
                destroyed = destroy();
            }
            if let Err(error) = destroyed {
                self.note(format!(
                    "the key {:?} could not be destroyed and is still in the backend: {error}",
                    id.0
                ));
            }
        }
    }
}

fn compromised() -> StateChange {
    StateChange::Revoke {
        reason: RevocationReasonCode::KeyCompromise.into(),
        compromised_at: None,
        message: Some("kmipkit-plugin-check".to_owned()),
    }
}

type Check = fn(&mut Run<'_>) -> Checked;

/// The checks, in order, each with what it checks.
pub(crate) const CHECKS: [(&str, Check); 11] = [
    (
        "What is declared works, and what is not declared answers NotSupported",
        declared_works,
    ),
    (
        "The facts of a new key are what was asked, and describe_key agrees",
        facts_agree,
    ),
    (
        "A reference is good after the backend is closed and opened again",
        reference_survives,
    ),
    (
        "With labels, a repeated creation creates no second key",
        repeat_creates_nothing,
    ),
    (
        "Destroying twice is not an error, and the key is gone",
        destroy_twice,
    ),
    (
        "What is encrypted decrypts to the same, and impossible parameters are refused",
        crypt_round_trip,
    ),
    (
        "A feature the backend does not understand is refused",
        unknown_feature_refused,
    ),
    (
        "A call after its deadline returns at once and creates nothing",
        expired_deadline,
    ),
    (
        "A change of state shows in describe_key, and an impossible one is WrongState",
        states,
    ),
    ("list_keys, page by page, shows everything created", listing),
    (
        "The backend takes max_concurrent calls at the same time",
        concurrent_calls,
    ),
];

// --- 1 ------------------------------------------------------------------------

/// The answer of a call that is not declared: `NotSupported`, or it goes to
/// the list of what is wrong. Gives back what a wrong success returned.
fn not_declared<T>(
    call: &str,
    result: Result<T, BackendError>,
    wrong: &mut Vec<String>,
) -> Option<T> {
    match result {
        Err(error) if error.kind == ErrorKind::NotSupported => None,
        Err(error) => {
            wrong.push(format!("{call} answered {error}"));
            None
        }
        Ok(value) => {
            wrong.push(format!("{call} succeeded"));
            Some(value)
        }
    }
}

fn declared_works(run: &mut Run<'_>) -> Checked {
    // Settings that are not the settings of any plugin. The backend is
    // closed first: two are never open at once.
    run.backend = Box::new(Closed);
    let not_settings = Config::new("kmipkit-plugin-check: these are not settings");
    let answer = run.plugin.open(&not_settings).map(drop);
    run.reopen()?;
    match answer {
        Err(error) if error.kind == ErrorKind::BadSettings => {}
        Err(error) => {
            return fail(format!(
                "open, with settings that are not JSON, answered {error}; the contract asks for \
                 BadSettings"
            ));
        }
        Ok(()) => run.note("open takes settings that are not JSON: the plugin reads none"),
    }

    let capabilities = run.capabilities.clone();
    ensure!(
        capabilities.max_concurrent >= 1,
        "max_concurrent is 0: the backend would take no call"
    );
    ensure!(
        capabilities.max_message_bytes >= 1,
        "max_message_bytes is 0: the backend would take no data"
    );
    ensure!(
        (capabilities.listing != Listing::No) == run.declares(Call::ListKeys),
        "listing is {:?}, and list_keys is{} among the calls declared: the two must agree",
        capabilities.listing,
        if run.declares(Call::ListKeys) {
            ""
        } else {
            " not"
        }
    );
    ensure!(
        capabilities.labels || !run.declares(Call::FindKey),
        "find_key is declared by a backend with no labels"
    );

    // What is not declared: asked about a key that does not exist, which is
    // enough for a backend that refuses before it looks.
    let (ctx, id, key) = (run.ctx(), run.id(), no_key());
    let spec = KeySpec::new(KeyClass::Symmetric, Some(aes()), 256);
    let mut wrong = Vec::new();
    let mut created = Vec::new();
    let backend = &*run.backend;
    if !run.declares(Call::CreateKey) {
        let request = CreateKey::new(id.clone(), spec.clone(), usage(), false);
        created.extend(not_declared(
            "create_key",
            backend.create_key(&ctx, &request),
            &mut wrong,
        ));
    }
    if !run.declares(Call::ImportKey) {
        let material = Material::clear(KeyClass::Symmetric, pattern(32));
        let request = ImportKey::new(id.clone(), spec, usage(), false, material);
        created.extend(not_declared(
            "import_key",
            backend.import_key(&ctx, &request),
            &mut wrong,
        ));
    }
    if !run.declares(Call::ExportKey) {
        not_declared(
            "export_key",
            backend.export_key(&ctx, &id, &key),
            &mut wrong,
        );
    }
    if !run.keeps(Tag::State) {
        let result = backend.set_state(&ctx, &id, &key, &StateChange::Activate);
        not_declared("set_state", result, &mut wrong);
    }
    if !capabilities.keeps.iter().any(|kept| *kept != Tag::State) {
        let change =
            AttributeChange::new(vec![Attribute::CryptographicUsageMask(usage())], Vec::new());
        let result = backend.set_attributes(&ctx, &id, &key, &change);
        not_declared("set_attributes", result, &mut wrong);
    }
    if !run.declares(Call::Crypt) {
        let parameters = CryptographicParameters::new();
        let request = Crypt::new(Direction::Encrypt, &parameters, b"data");
        not_declared(
            "crypt",
            backend.crypt(&ctx, &id, &key, &request),
            &mut wrong,
        );
    }
    if !run.declares(Call::Random) {
        not_declared("random", backend.random(&ctx, 16), &mut wrong);
    }
    if !run.declares(Call::ListKeys) {
        not_declared("list_keys", backend.list_keys(&ctx, None, 1), &mut wrong);
    }
    if !run.declares(Call::FindKey) {
        not_declared("find_key", backend.find_key(&ctx, &id), &mut wrong);
    }
    if !run.declares(Call::RefreshRef) {
        not_declared(
            "refresh_ref",
            backend.refresh_ref(&ctx, &id, &key),
            &mut wrong,
        );
    }
    run.made
        .extend(created.into_iter().map(|created| (id.clone(), created.key)));
    ensure!(
        wrong.is_empty(),
        "a call that is not declared answers NotSupported, but {}",
        wrong.join("; ")
    );

    // What is declared, and no other check looks at.
    if run.declares(Call::Random) {
        let first = ok("random", run.backend.random(&run.ctx(), 32))?;
        let second = ok("random", run.backend.random(&run.ctx(), 32))?;
        ensure!(
            first.len() == 32 && second.len() == 32,
            "random was asked for 32 bytes twice, and gave {} and {}",
            first.len(),
            second.len()
        );
        ensure!(first != second, "random gave the same 32 bytes twice");
    }

    let imported = match run.spec_for(Call::ImportKey) {
        Some(spec) => {
            let bytes = pattern(spec.length_bits / 8);
            let id = run.id();
            let material = Material::clear(spec.class, bytes.clone());
            let request = ImportKey::new(id.clone(), spec.clone(), usage(), true, material);
            let created = ok("import_key", run.backend.import_key(&run.ctx(), &request))?;
            run.made.push((id.clone(), created.key.clone()));
            ensure!(
                created.facts.spec.class == spec.class
                    && created.facts.spec.length_bits == spec.length_bits,
                "import_key was given {spec:?}, and its facts say {:?}",
                created.facts.spec
            );
            Some((id, created.key, bytes))
        }
        None => {
            if run.declares(Call::ImportKey) {
                run.note("import_key is declared for private keys only, which the checker does not import");
            }
            None
        }
    };

    if run.declares(Call::ExportKey) {
        if let Some((id, key, bytes)) = &imported {
            let material = ok("export_key", run.backend.export_key(&run.ctx(), id, key))?;
            ensure!(
                *material.bytes == *bytes,
                "export_key did not give back the bytes import_key was given"
            );
        } else {
            let made = run.make(true)?;
            let export = run.backend.export_key(&run.ctx(), &made.id, &made.key);
            let material = ok("export_key", export)?;
            ensure!(
                material.bytes.len() * 8 == made.facts.spec.length_bits as usize,
                "export_key gave {} bytes for a key of {} bits",
                material.bytes.len(),
                made.facts.spec.length_bits
            );
        }
        let kept_in = run.make(false)?;
        let export = run
            .backend
            .export_key(&run.ctx(), &kept_in.id, &kept_in.key);
        refused(
            "export_key of a key made with extractable: false",
            export,
            &[ErrorKind::NotExtractable],
        )?;
    }

    if run.keeps(Tag::CryptographicUsageMask) {
        let made = run.make(false)?;
        let narrower = Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
        let change = AttributeChange::new(vec![narrower.clone()], Vec::new());
        let set = run
            .backend
            .set_attributes(&run.ctx(), &made.id, &made.key, &change);
        ok("set_attributes, narrowing the usage mask", set)?;
        let facts = ok("describe_key", run.describe(&made))?;
        ensure!(
            facts.kept.contains(&narrower),
            "after set_attributes, the kept attributes of describe_key do not show the new usage \
             mask: {:?}",
            facts.kept
        );
    }
    if capabilities
        .keeps
        .iter()
        .any(|kept| ![Tag::State, Tag::CryptographicUsageMask].contains(kept))
    {
        run.note(
            "set_attributes was tried with the usage mask only, not with the other kept attributes",
        );
    }
    Ok(())
}

// --- 2 ------------------------------------------------------------------------

fn facts_agree(run: &mut Run<'_>) -> Checked {
    let made = run.make(false)?;
    let (asked, got) = (&made.asked, &made.facts.spec);
    ensure!(
        got.class == asked.class
            && got.algorithm == asked.algorithm
            && got.length_bits == asked.length_bits,
        "the checker asked for {asked:?}, and the facts of the new key say {got:?}"
    );
    ensure!(
        !made.facts.extractable,
        "the checker asked for a key that never leaves the backend, and its facts say it is \
         extractable"
    );
    let described = ok("describe_key", run.describe(&made))?;
    ensure!(
        described == made.facts,
        "the creation gave the facts {:?}, and describe_key gives {described:?}",
        made.facts
    );
    Ok(())
}

// --- 3 ------------------------------------------------------------------------

fn well_formed(key: &KeyRef) -> Checked {
    ensure!(
        !key.0.is_empty() && key.0.len() <= KeyRef::MAX_BYTES,
        "a reference has from 1 to {} bytes; this one has {}",
        KeyRef::MAX_BYTES,
        key.0.len()
    );
    Ok(())
}

fn reference_survives(run: &mut Run<'_>) -> Checked {
    let made = run.make(false)?;
    well_formed(&made.key)?;
    let before = ok("describe_key", run.describe(&made))?;
    run.reopen()?;
    let after = ok(
        "describe_key, after the backend was closed and opened again,",
        run.describe(&made),
    )?;
    ensure!(
        after == before,
        "the key was {before:?}; after the backend was closed and opened again it is {after:?}"
    );

    if !run.declares(Call::RefreshRef) {
        return Ok(());
    }
    let refresh = run.backend.refresh_ref(&run.ctx(), &made.id, &made.key);
    if let Some(newer) = ok("refresh_ref", refresh)? {
        well_formed(&newer)?;
        let by_newer = run.backend.describe_key(&run.ctx(), &made.id, &newer);
        ensure!(
            ok("describe_key with the reference refresh_ref gave", by_newer)? == before,
            "the reference refresh_ref gave is of another key"
        );
        let by_old = ok(
            "describe_key with the old reference, after refresh_ref,",
            run.describe(&made),
        )?;
        ensure!(
            by_old == before,
            "the old reference is of another key after refresh_ref"
        );
    }
    Ok(())
}

// --- 4 ------------------------------------------------------------------------

fn repeat_creates_nothing(run: &mut Run<'_>) -> Checked {
    if !run.capabilities.labels {
        return skip("the backend declares no labels");
    }
    let made = run.make(false)?;
    match run.request(&run.ctx(), &made.id, false) {
        Some((_, Err(error))) if error.kind == ErrorKind::AlreadyExists => {}
        Some((_, Err(error))) => {
            return fail(format!(
                "a repeated creation answered {error}; with labels the contract asks for \
                 AlreadyExists"
            ));
        }
        Some((_, Ok(second))) => {
            run.made.push((made.id.clone(), second.key));
            return fail("a repeated creation, with the same identifier, created a second key");
        }
        None => {}
    }

    if !run.declares(Call::FindKey) {
        run.note("find_key is not declared: a key cannot be found again by its label");
        return Ok(());
    }
    let found = ok("find_key", run.backend.find_key(&run.ctx(), &made.id))?;
    let [found] = found.as_slice() else {
        // Whatever it found has the label of the checker: it is destroyed.
        let found_keys = found.len();
        let others = found.into_iter().filter(|found| found.key != made.key);
        run.made
            .extend(others.map(|found| (made.id.clone(), found.key)));
        return fail(format!(
            "find_key finds {found_keys} keys by the identifier one key was created with"
        ));
    };
    ensure!(
        found.id.as_ref() == Some(&made.id) && found.facts == made.facts,
        "find_key found {found:?}, which is not the key that was created"
    );
    let nobody = ok("find_key", run.backend.find_key(&run.ctx(), &run.id()))?;
    ensure!(
        nobody.is_empty(),
        "find_key found a key for an identifier nobody used"
    );
    Ok(())
}

// --- 5 ------------------------------------------------------------------------

fn destroy_twice(run: &mut Run<'_>) -> Checked {
    let made = run.make(false)?;
    // Destroyed here, not at the end of the check.
    run.made.pop();
    let destroy = || run.backend.destroy_key(&run.ctx(), &made.id, &made.key);
    let first = ok("destroy_key", destroy())?;
    ensure!(
        first == Destroyed::Now || run.capabilities.destroy == DestroyKind::Scheduled,
        "a backend that destroys at once answered {first:?}"
    );
    ok("destroy_key of a key that was destroyed already", destroy())?;

    if run.capabilities.storage == Storage::InReference {
        run.note(
            "the material lives in the reference, so the backend has nothing to forget: \
             describe_key was not asked after destroy_key",
        );
        return Ok(());
    }
    refused(
        "describe_key of a destroyed key",
        run.describe(&made),
        &[ErrorKind::KeyNotFound],
    )
}

// --- 6 ------------------------------------------------------------------------

/// Parameters the checker knows how to encrypt with.
struct Mode {
    name: &'static str,
    parameters: CryptographicParameters,
    iv: &'static [u8],
    aad: Option<&'static [u8]>,
}

fn modes() -> [Mode; 2] {
    let parameters = || CryptographicParameters::new().cryptographic_algorithm(aes());
    [
        Mode {
            name: "AES-GCM",
            parameters: parameters()
                .block_cipher_mode(BlockCipherMode::Gcm)
                .tag_length(16),
            iv: &[0x1C; 12],
            aad: Some(b"kmipkit-plugin-check"),
        },
        Mode {
            name: "AES-CBC with PKCS5 padding",
            parameters: parameters()
                .block_cipher_mode(BlockCipherMode::Cbc)
                .padding_method(PaddingMethod::Pkcs5),
            iv: &[0x1C; 16],
            aad: None,
        },
    ]
}

impl Mode {
    /// A request with these parameters, this IV and the additional data of
    /// the mode.
    fn request<'a>(&'a self, direction: Direction, data: &'a [u8], iv: &'a [u8]) -> Crypt<'a> {
        let mut request = Crypt::new(direction, &self.parameters, data);
        request.iv = Some(iv);
        request.aad = self.aad;
        request
    }
}

fn crypt_round_trip(run: &mut Run<'_>) -> Checked {
    if !run.declares(Call::Crypt) {
        return skip("crypt is not declared");
    }
    let made = run.make(false)?;
    if made.asked.class != KeyClass::Symmetric || made.asked.algorithm != Some(aes()) {
        return skip("the checker encrypts with AES keys only, and the backend makes none");
    }
    // As the server does: a backend with states of its own, a KMIP server
    // for one, uses a key only while it is Active.
    if run.keeps(Tag::State) {
        let activate =
            run.backend
                .set_state(&run.ctx(), &made.id, &made.key, &StateChange::Activate);
        ok("set_state, activating the key to encrypt with,", activate)?;
    }
    let plaintext = pattern(64);
    let crypt = |request: &Crypt<'_>| run.backend.crypt(&run.ctx(), &made.id, &made.key, request);
    let mut worked = 0;
    let mut notes = Vec::new();

    for mode in modes() {
        let name = mode.name;
        let encrypted = match crypt(&mode.request(Direction::Encrypt, &plaintext, mode.iv)) {
            Err(error) if error.kind == ErrorKind::UnsupportedParameters => continue,
            other => ok(&format!("crypt, encrypting with {name},"), other)?,
        };
        ensure!(
            *encrypted.data != plaintext,
            "encrypting with {name} gave the plaintext back"
        );
        // The IV the backend chose, if it chose one.
        let iv = encrypted.iv.as_deref().unwrap_or(mode.iv);
        let mut decrypt = mode.request(Direction::Decrypt, &encrypted.data, iv);
        decrypt.tag = encrypted.tag.as_deref();
        let decrypted = ok(&format!("crypt, decrypting with {name},"), crypt(&decrypt))?;
        ensure!(
            *decrypted.data == plaintext,
            "decrypting with {name} did not give back what was encrypted"
        );
        worked += 1;

        // Long data: encrypted in three pieces, decrypted whole.
        let mut piece = mode.request(Direction::Encrypt, &plaintext[..16], mode.iv);
        piece.step = Step::Begin;
        let first = match crypt(&piece) {
            Err(error)
                if matches!(
                    error.kind,
                    ErrorKind::NotSupported | ErrorKind::UnsupportedParameters
                ) =>
            {
                notes.push(format!(
                    "the backend does not take long data in pieces with {name}"
                ));
                continue;
            }
            other => ok(
                &format!("crypt, the first piece of long data with {name},"),
                other,
            )?,
        };
        let no_stream = || {
            fail::<()>(format!(
                "with {name}, the answer to a piece of long data that is not the last has no \
                 stream reference"
            ))
        };
        let Some(stream) = first.stream.clone() else {
            return no_stream();
        };
        let mut piece = Crypt::new(Direction::Encrypt, &mode.parameters, &plaintext[16..48]);
        piece.step = Step::Continue(stream);
        let second = ok(
            &format!("crypt, a middle piece of long data with {name},"),
            crypt(&piece),
        )?;
        let Some(stream) = second.stream.clone() else {
            return no_stream();
        };
        let mut piece = Crypt::new(Direction::Encrypt, &mode.parameters, &plaintext[48..]);
        piece.step = Step::Finish(stream);
        let third = ok(
            &format!("crypt, the last piece of long data with {name},"),
            crypt(&piece),
        )?;

        let ciphertext = [&first.data[..], &second.data[..], &third.data[..]].concat();
        let iv = first.iv.as_deref().unwrap_or(mode.iv);
        let mut decrypt = mode.request(Direction::Decrypt, &ciphertext, iv);
        decrypt.tag = third.tag.as_deref();
        let decrypted = ok(
            &format!("crypt, decrypting what was encrypted in pieces with {name},"),
            crypt(&decrypt),
        )?;
        ensure!(
            *decrypted.data == plaintext,
            "what was encrypted in three pieces with {name} does not decrypt to the same"
        );
    }

    // Something no AES can do: an IV of three bytes.
    let [_, cbc] = modes();
    let mut impossible = Crypt::new(Direction::Encrypt, &cbc.parameters, &plaintext);
    impossible.iv = Some(&[0x1C; 3]);
    let impossible = crypt(&impossible);
    run.notes.extend(notes);
    if worked == 0 {
        return skip(
            "crypt is declared, but for none of the parameters the checker knows: AES-GCM with \
             a tag of 16 bytes, and AES-CBC with PKCS5 padding",
        );
    }
    refused(
        "crypt with AES-CBC and an IV of 3 bytes",
        impossible,
        &[ErrorKind::UnsupportedParameters, ErrorKind::BadParameters],
    )
}

// --- 7 ------------------------------------------------------------------------

fn unknown_feature_refused(run: &mut Run<'_>) -> Checked {
    let must = [Feature("kmipkit-plugin-check.nobody-knows-this".to_owned())];
    let mut ctx = run.ctx();
    ctx.must = &must;
    let what = "a call with a feature the backend does not understand";

    refused(
        &format!("describe_key, as {what},"),
        run.backend.describe_key(&ctx, &run.id(), &no_key()),
        &[ErrorKind::MustUnderstand],
    )?;

    let id = run.id();
    match run.request(&ctx, &id, false) {
        None => return Ok(()),
        Some((_, Err(error))) if error.kind == ErrorKind::MustUnderstand => {}
        Some((_, Err(error))) => {
            return fail(format!(
                "a creation, as {what}, answered {error}; the contract asks for MustUnderstand"
            ));
        }
        Some((_, Ok(created))) => {
            run.made.push((id, created.key));
            return fail(format!("a creation, as {what}, created a key"));
        }
    }
    run.left_nothing(&id, "a creation that was refused")
}

// --- 8 ------------------------------------------------------------------------

fn expired_deadline(run: &mut Run<'_>) -> Checked {
    let now = Instant::now();
    let passed = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
    let mut ctx = run.ctx();
    ctx.deadline = passed;

    let started = Instant::now();
    let _ = run.backend.health(passed);
    ensure!(
        started.elapsed() < AT_ONCE,
        "health took {:?} with a deadline that had passed",
        started.elapsed()
    );

    let id = run.id();
    let started = Instant::now();
    let answer = run.request(&ctx, &id, false);
    let took = started.elapsed();
    match answer {
        None => {
            // A backend that creates nothing: any call, to see it return.
            let started = Instant::now();
            let _ = run.backend.describe_key(&ctx, &id, &no_key());
            ensure!(
                started.elapsed() < AT_ONCE,
                "describe_key took {:?} with a deadline that had passed",
                started.elapsed()
            );
            return Ok(());
        }
        Some((_, Ok(created))) => {
            run.made.push((id, created.key));
            return fail("a creation that arrived after its deadline was done all the same");
        }
        Some((_, Err(error))) => ensure!(
            matches!(
                error.kind,
                ErrorKind::Unavailable | ErrorKind::OutcomeUnknown
            ),
            "a creation that arrived after its deadline answered {error}; the contract asks for \
             Unavailable, or for OutcomeUnknown if something may have been done"
        ),
    }
    ensure!(
        took < AT_ONCE,
        "a creation that arrived after its deadline took {took:?} to return"
    );
    run.left_nothing(&id, "a creation that arrived after its deadline")
}

// --- 9 ------------------------------------------------------------------------

fn states(run: &mut Run<'_>) -> Checked {
    if !run.keeps(Tag::State) {
        return skip("the backend keeps no state of its own");
    }
    let made = run.make(false)?;
    let state = |facts: &KeyFacts| {
        facts.kept.iter().find_map(|attribute| match attribute {
            Attribute::State(state) => Some(*state),
            _ => None,
        })
    };
    let is = |facts: &KeyFacts, expected: State| state(facts) == Some(Enumerated::Known(expected));
    let set = |change: &StateChange| {
        run.backend
            .set_state(&run.ctx(), &made.id, &made.key, change)
    };

    ensure!(
        is(&made.facts, State::PreActive),
        "a new key is Pre-Active; the kept attributes of its facts say {:?}",
        state(&made.facts)
    );
    ok(
        "set_state, activating a new key,",
        set(&StateChange::Activate),
    )?;
    let facts = ok("describe_key", run.describe(&made))?;
    ensure!(
        is(&facts, State::Active),
        "after the key was activated, describe_key says its state is {:?}",
        state(&facts)
    );
    ok(
        "set_state, revoking a key as compromised,",
        set(&compromised()),
    )?;
    let facts = ok("describe_key", run.describe(&made))?;
    ensure!(
        is(&facts, State::Compromised),
        "after the key was revoked as compromised, describe_key says its state is {:?}",
        state(&facts)
    );
    refused(
        "set_state, activating a compromised key,",
        set(&StateChange::Activate),
        &[ErrorKind::WrongState],
    )
}

// --- 10 -----------------------------------------------------------------------

fn listing(run: &mut Run<'_>) -> Checked {
    if run.capabilities.listing == Listing::No {
        return skip("the backend does not list its keys");
    }
    let made = [run.make(false)?, run.make(false)?, run.make(false)?];

    let mut listed: Vec<Found> = Vec::new();
    let mut after: Option<Cursor> = None;
    for page in 0.. {
        ensure!(
            page < MOST_PAGES,
            "list_keys did not end after {MOST_PAGES} pages"
        );
        // Small pages first, to see more than one; then large ones, for a
        // backend that already holds many keys.
        let limit = if page < 2 { 2 } else { 200 };
        let list = run.backend.list_keys(&run.ctx(), after.as_ref(), limit);
        let answer = ok("list_keys", list)?;
        ensure!(
            answer.keys.len() <= limit as usize,
            "a page of at most {limit} keys has {}",
            answer.keys.len()
        );
        listed.extend(answer.keys);
        match answer.next {
            None => break,
            Some(next) => {
                ensure!(
                    after.as_ref() != Some(&next),
                    "list_keys gave the same cursor twice: the listing does not advance"
                );
                after = Some(next);
            }
        }
    }

    for key in &made {
        let entries: Vec<&Found> = listed
            .iter()
            .filter(|found| found.key == key.key || found.id.as_ref() == Some(&key.id))
            .collect();
        ensure!(
            entries.len() == 1,
            "list_keys shows a key the checker created {} times, not once",
            entries.len()
        );
        ensure!(
            !run.capabilities.labels || entries[0].id.as_ref() == Some(&key.id),
            "list_keys shows a key without the label it was created with: {:?}",
            entries[0]
        );
    }
    Ok(())
}

// --- 11 -----------------------------------------------------------------------

fn concurrent_calls(run: &mut Run<'_>) -> Checked {
    let made = run.make(false)?;
    let declared = run.capabilities.max_concurrent;
    let callers = declared.min(MOST_CALLERS) as usize;
    if declared > MOST_CALLERS {
        run.note(format!(
            "max_concurrent is {declared}; the checker made {MOST_CALLERS} calls at the same time"
        ));
    }

    let alone = ok("describe_key", run.describe(&made))?;
    let barrier = Barrier::new(callers);
    let call = || {
        // All the callers leave together.
        barrier.wait();
        run.describe(&made)
    };
    let answers: Vec<Result<KeyFacts, BackendError>> = thread::scope(|scope| {
        let callers: Vec<_> = (0..callers).map(|_| scope.spawn(call)).collect();
        callers
            .into_iter()
            .map(|caller| {
                caller.join().unwrap_or_else(|_| {
                    Err(BackendError::new(ErrorKind::Internal, "the call panicked"))
                })
            })
            .collect()
    });
    for answer in answers {
        let facts = ok(
            &format!("describe_key, one of {callers} calls at the same time,"),
            answer,
        )?;
        ensure!(
            facts == alone,
            "one of {callers} calls at the same time did not answer what a call alone does: \
             {facts:?}"
        );
    }
    Ok(())
}
