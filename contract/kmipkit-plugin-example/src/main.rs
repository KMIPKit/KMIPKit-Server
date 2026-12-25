//! A plugin of KMIPKit-Server in a process of its own, small enough to read
//! whole. `docs/plugin-author.md` builds it step by step.
//!
//! Its backend is a folder with a file for each key. **It protects nothing**:
//! the keys are in the clear, for whoever can read the folder. It is here to
//! show how a plugin is written, and not to keep keys that matter.

use std::fs::{File, OpenOptions, hard_link, read_dir, remove_file};
use std::io::{self, ErrorKind as Io, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use kmipkit_plugin::kmipkit::Secret;
use kmipkit_plugin::kmipkit::spec::{CryptographicAlgorithm, ProtectionStorageMask};
use kmipkit_plugin::{
    Backend, BackendError, Call, Capabilities, Config, Context, CreateKey, Created, Destroyed,
    ErrorKind, Found, Health, KeyClass, KeyFacts, KeyRef, KeySpec, Material, ObjectId, Plugin,
    PluginInfo, Storage, Support, checked,
};

fn main() -> ExitCode {
    kmipkit_plugin_process::run(Example)
}

/// The plugin: who it is, and how its backend is opened.
struct Example;

impl Plugin for Example {
    fn info(&self) -> PluginInfo {
        PluginInfo::new("example", "KMIPKit", env!("CARGO_PKG_VERSION"))
    }

    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let wrong = |why: &str| BackendError::new(ErrorKind::BadSettings, why);
        let settings: serde_json::Value = serde_json::from_str(&config.settings)
            .map_err(|_| wrong("the settings are not JSON"))?;
        let folder = settings["folder"]
            .as_str()
            .ok_or_else(|| wrong("folder is missing: where the keys are"))?;
        let files = read_dir(folder).map_err(|error| wrong(&format!("folder: {error}")))?;
        // What a creation left when it was cut has a key in it, which nobody
        // would destroy. None is under way: a backend is open once at a time.
        for file in files {
            let path = file.map_err(nothing_done)?.path();
            if path.extension().is_some_and(|name| name == "draft") {
                remove_file(path).map_err(nothing_done)?;
            }
        }
        Ok(checked(Box::new(Folder(folder.into()))))
    }
}

/// The backend: a folder with a file for each key.
struct Folder(PathBuf);

/// The sizes of an AES key, in bits.
const SIZES: [u32; 3] = [128, 192, 256];

/// What went wrong with a file, when nothing was changed.
fn nothing_done(error: io::Error) -> BackendError {
    let kind = match error.kind() {
        Io::NotFound => ErrorKind::KeyNotFound,
        Io::AlreadyExists => ErrorKind::AlreadyExists,
        Io::StorageFull | Io::QuotaExceeded => ErrorKind::NoSpace,
        _ => ErrorKind::Unavailable,
    };
    BackendError::new(kind, error.to_string())
}

/// A call that arrives after its deadline does nothing.
fn in_time(ctx: &Context<'_>) -> Result<(), BackendError> {
    match ctx.remaining().is_zero() {
        true => Err(BackendError::new(
            ErrorKind::Unavailable,
            "the deadline had passed",
        )),
        false => Ok(()),
    }
}

fn random_bytes(bytes: usize) -> Result<Secret<Vec<u8>>, BackendError> {
    let mut random = vec![0; bytes];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut random))
        .map_err(nothing_done)?;
    Ok(random.into())
}

fn aes(bits: u32, extractable: bool) -> KeyFacts {
    let algorithm = Some(CryptographicAlgorithm::Aes.into());
    let spec = KeySpec::new(KeyClass::Symmetric, algorithm, bits);
    KeyFacts::new(spec, extractable)
}

impl Folder {
    /// The file of a key. A reference is the version of its format, which is
    /// 1, and the identifier of the object. It is good for ever: it says
    /// nothing that changes when something starts again.
    fn file(&self, key: &KeyRef) -> Result<PathBuf, BackendError> {
        // Up to 100 bytes, because the name of a file has 255 at most.
        let Some((1, id @ [_, ..])) = key.0.split_first().filter(|_| key.0.len() <= 101) else {
            let why = "not a reference of this plugin";
            return Err(BackendError::new(ErrorKind::KeyNotFound, why));
        };
        // In hexadecimal: an identifier is any text, `../` too.
        let name: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(self.0.join(name))
    }

    /// What went wrong with a file of the folder. If the folder is not there,
    /// as when its disk was taken out, the backend is away and its keys are
    /// not destroyed: never `KeyNotFound`.
    fn failed(&self, error: io::Error) -> BackendError {
        match self.0.is_dir() {
            true => nothing_done(error),
            false => BackendError::new(ErrorKind::Unavailable, "the folder is not there"),
        }
    }

    /// Reads a key: whether it can leave, and its bytes.
    fn read(&self, key: &KeyRef) -> Result<(KeyFacts, Secret<Vec<u8>>), BackendError> {
        let mut file = File::open(self.file(key)?).map_err(|error| self.failed(error))?;
        let mut extractable = [0];
        let mut bytes = vec![0; 32];
        let read = file
            .read_exact(&mut extractable)
            .and_then(|()| file.read(&mut bytes));
        bytes.truncate(read.map_err(|error| self.failed(error))?);
        let facts = aes(bytes.len() as u32 * 8, extractable == [1]);
        Ok((facts, bytes.into()))
    }

    /// Makes sure that a change of the folder is on the disk. If it fails,
    /// the change was made and may be lost: nobody knows.
    fn keep(&self) -> Result<(), BackendError> {
        File::open(&self.0)
            .and_then(|folder| folder.sync_all())
            .map_err(|error| BackendError::new(ErrorKind::OutcomeUnknown, error.to_string()))
    }
}

impl Backend for Folder {
    fn capabilities(&self) -> Capabilities {
        let software = ProtectionStorageMask::SOFTWARE;
        let mut capabilities = Capabilities::new(Storage::Resident, software, 8, 64 * 1024);
        let mut create = Support::new(Call::CreateKey);
        create.class = Some(KeyClass::Symmetric);
        create.algorithm = Some(CryptographicAlgorithm::Aes.into());
        create.lengths = SIZES.to_vec();
        capabilities.supports = vec![
            create,
            Support::new(Call::ExportKey),
            Support::new(Call::FindKey),
            Support::new(Call::Random),
        ];
        capabilities.labels = true;
        capabilities
    }

    fn health(&self, _deadline: Instant) -> Health {
        match read_dir(&self.0) {
            Ok(_) => Health::Ok,
            Err(error) => Health::Down(error.to_string()),
        }
    }

    fn create_key(&self, ctx: &Context<'_>, req: &CreateKey) -> Result<Created, BackendError> {
        in_time(ctx)?;
        let facts = aes(req.spec.length_bits, req.extractable);
        if facts.spec != req.spec || !SIZES.contains(&req.spec.length_bits) {
            let why = "only AES keys of 128, 192 and 256 bits";
            return Err(BackendError::new(ErrorKind::UnsupportedParameters, why));
        }
        let key = KeyRef([&[1], req.id.0.as_bytes()].concat());
        let path = self.file(&key).map_err(|_| {
            let why = "an identifier has from 1 to 100 bytes";
            BackendError::new(ErrorKind::UnsupportedParameters, why)
        })?;

        // The key is written whole under another name, and then given its own,
        // which fails if there is one: two creations never leave two keys,
        // and one that is cut leaves none.
        let draft = path.with_extension("draft");
        let bytes = random_bytes(req.spec.length_bits as usize / 8)?;
        let written = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&draft)
            .and_then(|mut file| {
                file.write_all(&[u8::from(req.extractable)])?;
                file.write_all(&bytes)?;
                file.sync_all()
            })
            .and_then(|()| hard_link(&draft, &path));
        remove_file(&draft).ok();
        written.map_err(|error| self.failed(error))?;
        self.keep()?;
        Ok(Created::new(key, facts))
    }

    fn describe_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        in_time(ctx)?;
        Ok(self.read(key)?.0)
    }

    fn export_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Material, BackendError> {
        in_time(ctx)?;
        match self.read(key)? {
            (facts, bytes) if facts.extractable => Ok(Material::clear(KeyClass::Symmetric, bytes)),
            _ => Err(BackendError::new(
                ErrorKind::NotExtractable,
                "it was created so",
            )),
        }
    }

    fn destroy_key(
        &self,
        ctx: &Context<'_>,
        _id: &ObjectId,
        key: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        in_time(ctx)?;
        match remove_file(self.file(key)?).map_err(|error| self.failed(error)) {
            // Destroying a key that is gone already is not an error.
            Err(error) if error.kind != ErrorKind::KeyNotFound => Err(error),
            _ => self.keep().map(|()| Destroyed::Now),
        }
    }

    fn find_key(&self, ctx: &Context<'_>, id: &ObjectId) -> Result<Vec<Found>, BackendError> {
        in_time(ctx)?;
        let key = KeyRef([&[1], id.0.as_bytes()].concat());
        match self.read(&key) {
            Ok((facts, _)) => Ok(vec![Found::new(key, Some(id.clone()), facts)]),
            Err(error) if error.kind == ErrorKind::KeyNotFound => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    fn random(&self, ctx: &Context<'_>, bytes: u32) -> Result<Secret<Vec<u8>>, BackendError> {
        in_time(ctx)?;
        random_bytes(bytes as usize)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use kmipkit_plugin_check::{Options, Switch, check, check_with};

    use super::*;

    #[test]
    fn the_checker_passes_it() {
        let folder = std::env::temp_dir().join(format!("kmipkit-example-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        // What a creation that was cut left: `open` takes it away.
        std::fs::write(folder.join("6b6579.draft"), [1; 17]).unwrap();
        let settings = serde_json::json!({ "folder": folder }).to_string();
        let report = check(&Example, &Config::new(settings));
        let left = read_dir(&folder).unwrap().count();
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(report.passed(), "{report}");
        assert_eq!(left, 0, "the checker destroys what it creates");
    }

    #[test]
    fn it_lasts() {
        let folder = std::env::temp_dir().join(format!("kmipkit-lasts-{}", std::process::id()));
        std::fs::create_dir(&folder).unwrap();
        let settings = serde_json::json!({ "folder": folder }).to_string();

        // The folder goes away, as when a disk is taken out, and comes back.
        let (here, away) = (folder.clone(), folder.with_extension("away"));
        let switch = Switch::new(move |there| {
            let (from, to) = match there {
                true => (&away, &here),
                false => (&here, &away),
            };
            std::fs::rename(from, to).map_err(|error| error.to_string())
        });
        let mut options = Options::default();
        options.endurance = Some(Duration::from_secs(5));
        options.switch = Some(switch);
        let report = check_with(&Example, &Config::new(settings), &options);

        std::fs::remove_dir_all(&folder).unwrap();
        assert!(report.passed(), "{report}");
        println!("{report}");
    }
}
