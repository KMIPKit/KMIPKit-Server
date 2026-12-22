//! What the tests of the plugin share.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kmipkit_plugin::kmipkit::protocol::Enumerated;
use kmipkit_plugin::kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask};
use kmipkit_plugin::{
    Backend, Config, Context, Created, ImportKey, KeyClass, KeySpec, Material, ObjectId, Plugin,
    RequestId,
};
use kmipkit_plugin_software::{SoftwarePlugin, create_master_key_file};

/// A new, empty folder for one test, under the build folder: nothing of a
/// test goes to the temporary folder of the system.
pub fn folder(test: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("software-{test}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

/// The settings, as the server gives them: JSON text.
pub fn settings(keys: &[(u32, &Path)], seal_with: u32, more: &str) -> String {
    let keys: Vec<String> = keys
        .iter()
        .map(|(number, file)| format!(r#"{{"number": {number}, "file": {file:?}}}"#))
        .collect();
    format!(
        r#"{{"master_keys": [{}], "seal_with": {seal_with}{more}}}"#,
        keys.join(", ")
    )
}

/// A backend with one new master key, in a folder of its own.
pub fn backend(test: &str, more: &str) -> Box<dyn Backend> {
    let file = folder(test).join("master-1.key");
    create_master_key_file(&file).unwrap();
    open(&settings(&[(1, &file)], 1, more))
}

pub fn open(settings: &str) -> Box<dyn Backend> {
    SoftwarePlugin.open(&Config::new(settings)).unwrap()
}

/// The context of a call of the server itself, with time to spare.
pub fn ctx() -> Context<'static> {
    Context::new(RequestId([7; 16]), Instant::now() + Duration::from_secs(30))
}

pub fn id(name: &str) -> ObjectId {
    ObjectId(name.to_owned())
}

pub fn usage() -> CryptographicUsageMask {
    CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT
}

pub fn symmetric(algorithm: CryptographicAlgorithm, bits: u32) -> KeySpec {
    KeySpec::new(
        KeyClass::Symmetric,
        Some(Enumerated::Known(algorithm)),
        bits,
    )
}

/// Imports a symmetric key that may leave.
pub fn import(
    backend: &dyn Backend,
    id: &ObjectId,
    algorithm: CryptographicAlgorithm,
    bits: u32,
    material: &[u8],
) -> Created {
    let material = Material::clear(KeyClass::Symmetric, material);
    let request = ImportKey::new(
        id.clone(),
        symmetric(algorithm, bits),
        usage(),
        true,
        material,
    );
    backend.import_key(&ctx(), &request).unwrap()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "{text}");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}
