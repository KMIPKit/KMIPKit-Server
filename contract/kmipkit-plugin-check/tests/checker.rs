//! The whole checker over the fake backend: right, and wrong in each way a
//! check is there to catch.

use std::time::Instant;

use kmipkit_plugin::kmipkit::spec::{CryptographicAlgorithm, ProtectionStorageMask};
use kmipkit_plugin::{
    Backend, BackendError, CONTRACT, Call, Capabilities, Config, Context, ContractVersion,
    Destroyed, ErrorKind, Health, KeyClass, KeyFacts, KeyRef, LoadedLibrary, ObjectId, Plugin,
    PluginInfo, Storage, Support,
};
use kmipkit_plugin_check::{Options, Outcome, Report, check, check_with};
use kmipkit_plugin_fake::{FakePlugin, Fault};

fn run(plugin: &dyn Plugin) -> Report {
    check(plugin, &Config::new("{}"))
}

fn failed(report: &Report) -> Vec<u8> {
    let failed = |check: &&kmipkit_plugin_check::Check| matches!(check.outcome, Outcome::Failed(_));
    report
        .checks
        .iter()
        .filter(failed)
        .map(|check| check.number)
        .collect()
}

fn skipped(report: &Report) -> Vec<u8> {
    let skipped =
        |check: &&kmipkit_plugin_check::Check| matches!(check.outcome, Outcome::Skipped(_));
    report
        .checks
        .iter()
        .filter(skipped)
        .map(|check| check.number)
        .collect()
}

/// A backend that only creates AES keys: no labels, no listing, no state,
/// no encryption.
fn only_creates() -> Capabilities {
    let mut capabilities =
        Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 2, 4096);
    capabilities.supports = vec![Support::keys(
        Call::CreateKey,
        KeyClass::Symmetric,
        Some(CryptographicAlgorithm::Aes.into()),
        &[256],
    )];
    capabilities
}

#[test]
fn the_fake_passes_the_fourteen_checks_and_none_is_skipped() {
    let report = run(&FakePlugin::new());
    assert!(report.passed(), "{report}");
    assert_eq!(report.checks.len(), 14);
    assert!(skipped(&report).is_empty(), "{report}");
    for check in &report.checks[..13] {
        assert_eq!(check.outcome, Outcome::Passed, "{report}");
        assert_eq!(check.notes, Vec::<String>::new(), "{report}");
    }
    // The last one says how much it read, and what it cannot read.
    let [read] = &report.checks[13].notes[..] else {
        panic!("{report}")
    };
    assert!(read.ends_with("answers were read; the log of the plugin was not"));
    let errors: u32 = read.split(' ').next().unwrap().parse().unwrap();
    assert!(errors > 30, "{read}");
    assert_eq!(report.contract, CONTRACT);

    let text = report.to_string();
    let first = text.lines().next().unwrap();
    assert!(first.contains("contract 0.2:"), "{text}");
    assert!(first.contains("the plugin fake"), "{text}");
    assert!(text.ends_with("14 passed, 0 failed, 0 skipped"), "{text}");
}

#[test]
fn the_report_says_what_was_skipped_because_it_is_not_declared() {
    let report = run(&FakePlugin::new().with_capabilities(only_creates()));
    assert!(report.passed(), "{report}");
    assert_eq!(skipped(&report), [4, 6, 9, 10, 12, 13], "{report}");

    let text = report.to_string();
    for why in [
        "the backend declares no labels",
        "crypt is not declared",
        "the backend keeps no state of its own",
        "the backend does not list its keys",
        // Not skipped, but less was seen than with labels.
        "find_key is not declared",
    ] {
        assert!(text.contains(why), "{why}: {text}");
    }
    assert!(text.ends_with("8 passed, 0 failed, 6 skipped"), "{text}");
}

#[test]
fn a_backend_that_only_imports_is_checked_with_imported_keys() {
    let mut capabilities = only_creates();
    capabilities.supports[0].call = Call::ImportKey;
    capabilities.supports.push(Support::new(Call::ExportKey));
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    assert_eq!(skipped(&report), [4, 6, 9, 10, 12, 13], "{report}");
}

#[test]
fn a_backend_that_makes_no_key_passes_what_needs_none() {
    let mut capabilities = only_creates();
    capabilities.supports = vec![Support::new(Call::Random)];
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    // What is left: the declarations, the feature, the deadline.
    assert_eq!(
        skipped(&report),
        [2, 3, 4, 5, 6, 9, 10, 11, 12, 13],
        "{report}"
    );
}

#[test]
fn a_backend_that_keeps_the_key_in_the_reference_is_not_asked_to_forget_it() {
    let mut capabilities = FakePlugin::full_capabilities();
    capabilities.storage = Storage::InReference;
    let report = run(&FakePlugin::new().with_capabilities(capabilities));
    assert!(report.passed(), "{report}");
    assert!(
        report.checks[4].notes[0].contains("lives in the reference"),
        "{report}"
    );
}

/// The ways of being wrong, each with the check that catches it and what
/// that check says. `docs/contract-checks.md` names them by the promise they
/// break.
const FAULTS: &[(Fault, u8, &str)] = &[
    (Fault::ShortRandom, 1, "32 bytes"),
    (Fault::ExportsWhatStays, 1, "extractable: false"),
    (Fault::ExportsOtherBytes, 1, "did not give back the bytes"),
    (Fault::HidesKept, 1, "do not show the new usage"),
    (Fault::SettingsAsInternal, 1, "BadSettings"),
    (Fault::CapabilitiesChange, 1, "closed and opened again"),
    (Fault::DeclaresWhatItLacks, 1, "which is declared"),
    // Nothing refuses a request that is too large, either.
    (Fault::Unwrapped, 1, "one more than max_message_bytes"),
    (Fault::FactsDiffer, 2, "describe_key gives"),
    (Fault::HidesKept, 2, "do not show the one it was given"),
    (Fault::SaysExtractable, 2, "its facts say it is extractable"),
    (Fault::WrongDigest, 2, "SHA-256"),
    (Fault::ForgetsOnClose, 3, "closed and opened again"),
    (Fault::HugeReference, 3, "this one has 65537"),
    (Fault::RefreshKillsOld, 3, "with the old reference"),
    (Fault::FindsNothing, 4, "finds 0 keys"),
    (Fault::DuplicatesOnRepeat, 4, "created a second key"),
    (Fault::SecondDestroyFails, 5, "destroyed already"),
    (Fault::FindsDestroyed, 5, "find_key finds, by its label,"),
    (Fault::UsesDestroyed, 5, "export_key of a destroyed key"),
    (
        Fault::DecryptsWrong,
        6,
        "did not give back what was encrypted",
    ),
    (Fault::KeepsItsIv, 6, "did not give the IV it chose"),
    (Fault::SameIvTwice, 6, "chose the same IV"),
    (Fault::TagAtTheEnd, 6, "apart from the ciphertext"),
    (Fault::IgnoresTag, 6, "a tag with a bit changed"),
    (Fault::AnyStreamReference, 6, "that had ended"),
    (Fault::BreaksPieces, 6, "what was encrypted in pieces"),
    (Fault::Unwrapped, 7, "MustUnderstand"),
    (Fault::IgnoresDeadline, 8, "after its deadline"),
    (Fault::DestroysLate, 8, "destroy_key, after its deadline,"),
    (Fault::AnswersLate, 8, "describe_key, after its deadline,"),
    (Fault::RefusesAndCreates, 8, "left a key in the backend"),
    (Fault::SlowWhenLate, 8, "to return"),
    (Fault::HidesKept, 9, "a new key is Pre-Active"),
    (Fault::AnyStateChange, 9, "WrongState"),
    (Fault::DeactivateDoesNothing, 9, "was deactivated"),
    (Fault::RevokeAlwaysCompromises, 9, "was revoked as superseded"),
    (Fault::UsesAnyState, 9, "Pre-Active"),
    (Fault::ListStopsEarly, 10, "0 times"),
    (Fault::OneCallAtATime, 11, "at the same time"),
    (
        Fault::SignsWithoutDer,
        12,
        "does not verify with the public key",
    ),
    (Fault::SignsAnyDigest, 12, "a digest of 20 bytes"),
    (Fault::AnySignatureIsValid, 12, "a bit changed is not valid"),
    (Fault::PairWithoutPublic, 12, "have no public key"),
    (Fault::SaysExtractable, 12, "its facts say it is extractable"),
    (Fault::FindsNothing, 12, "finds 0 keys"),
    (Fault::ExportsOtherBytes, 12, "did not give back the PKCS#8"),
    (Fault::AnyMacIsValid, 13, "a bit changed is not valid"),
    (Fault::WrongMac, 13, "is not the one OpenSSL makes"),
    (
        Fault::SettingsInError,
        14,
        "the error of open shows a secret of the settings, as it is",
    ),
    (
        Fault::MaterialInError,
        14,
        "the error of import_key shows the material of an imported key, in hexadecimal",
    ),
    (
        Fault::DataInError,
        14,
        "the error of crypt shows the data of a call, in hexadecimal",
    ),
    (
        Fault::MaterialInFacts,
        14,
        "the answer of import_key shows the material of an imported key, in hexadecimal",
    ),
];

/// Each way of being wrong is caught by its check, and by no other.
#[test]
fn each_fault_fails_its_check() {
    for fault in Fault::ALL {
        let caught: Vec<_> = FAULTS.iter().filter(|(one, ..)| *one == fault).collect();
        assert!(!caught.is_empty(), "no check is tried with {fault:?}");
        let report = run(&FakePlugin::new().with_fault(fault));
        let numbers: Vec<u8> = caught.iter().map(|(_, number, _)| *number).collect();
        assert_eq!(failed(&report), numbers, "{fault:?}: {report}");
        for (_, number, why) in caught {
            let Outcome::Failed(reason) = &report.checks[usize::from(*number) - 1].outcome else {
                unreachable!()
            };
            assert!(reason.contains(why), "{fault:?}: {reason}");
        }
    }
}

/// The page of the promises names every fault, and no fault that is not.
#[test]
fn the_page_of_the_promises_names_every_fault() {
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/contract-checks.md");
    let page = std::fs::read_to_string(page).unwrap();
    for fault in Fault::ALL {
        assert!(page.contains(&format!("`{fault:?}`")), "{fault:?}");
    }
    // And each row that names one names the check that catches it.
    for (fault, number, _) in FAULTS {
        let row = |line: &&str| line.contains(&format!("`{fault:?}`"));
        let checks = |line: &str| line.split('|').nth(2).unwrap_or_default().to_owned();
        let said = page.lines().filter(row).map(checks);
        let numbers: Vec<String> = said.flat_map(|cell| numbers_of(&cell)).collect();
        assert!(numbers.contains(&number.to_string()), "{fault:?}, {number}");
    }
}

/// The numbers of a cell of the page: "1, 12" is 1 and 12.
fn numbers_of(cell: &str) -> Vec<String> {
    let numbers = cell.split(|letter: char| !letter.is_ascii_digit());
    numbers.filter(|number| !number.is_empty()).map(str::to_owned).collect()
}

#[test]
fn a_library_is_declared_with_the_hash_of_its_file() {
    let me = std::env::current_exe().unwrap();
    let file = std::fs::read(&me).unwrap();
    let right = openssl::sha::sha256(&file);
    let declares = |sha256: [u8; 32], path: &str| {
        let mut capabilities = FakePlugin::full_capabilities();
        capabilities.loaded = vec![LoadedLibrary {
            path: path.to_owned(),
            sha256,
        }];
        run(&FakePlugin::new().with_capabilities(capabilities))
    };
    let me = me.to_str().unwrap();
    let report = declares(right, me);
    assert!(report.passed(), "{report}");
    assert!(report.checks[0].notes.is_empty(), "{report}");

    let report = declares([7; 32], me);
    assert_eq!(failed(&report), [1], "{report}");
    assert!(report.to_string().contains("a SHA-256 that is not the one"));

    // One the checker cannot read is said, and fails nothing.
    let report = declares(right, "/nowhere/libvendor.so");
    assert!(report.passed(), "{report}");
    assert!(report.checks[0].notes[0].contains("was not read"), "{report}");
}

/// A backend with no key, which says its PIN when it is asked how it is.
struct Talks;

impl Backend for Talks {
    fn capabilities(&self) -> Capabilities {
        Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 1, 1)
    }
    fn health(&self, _: Instant) -> Health {
        Health::Degraded("the token took the PIN 4711 late".to_owned())
    }
    fn describe_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<KeyFacts, BackendError> {
        Err(BackendError::new(ErrorKind::Unavailable, "no key"))
    }
    fn destroy_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        Ok(Destroyed::Now)
    }
}

#[test]
fn a_secret_of_the_settings_that_the_author_names_is_looked_for() {
    let plugin = Broken {
        contract: CONTRACT,
        open: || Ok(kmipkit_plugin::checked(Box::new(Talks))),
    };
    let report = run(&plugin);
    assert!(report.passed(), "{report}");

    let mut options = Options::default();
    options.secrets.push("4711".to_owned().into());
    let report = check_with(&plugin, &Config::new("{}"), &options);
    assert_eq!(failed(&report), [14], "{report}");
    let said = "the answer of health shows a secret of the settings, as it is";
    assert!(report.to_string().contains(said), "{report}");
    // The report does not repeat it.
    assert!(!report.to_string().contains("4711"), "{report}");
    assert!(!format!("{options:?}").contains("4711"));
}

#[test]
fn a_call_that_answers_without_being_declared_fails_the_first_check() {
    // Not wrapped in `checked`, the fake answers everything it has,
    // declared or not.
    let plugin = FakePlugin::new()
        .with_capabilities(only_creates())
        .with_fault(Fault::Unwrapped);
    let report = run(&plugin);
    assert_eq!(failed(&report), [1, 7], "{report}");
    let Outcome::Failed(reason) = &report.checks[0].outcome else {
        unreachable!()
    };
    for call in [
        "import_key succeeded",
        "random succeeded",
        "create_key_pair succeeded",
        "list_keys succeeded",
    ] {
        assert!(reason.contains(call), "{reason}");
    }
}

#[test]
fn capabilities_that_contradict_themselves_fail_the_first_check() {
    let spoil: [fn(&mut Capabilities); 4] = [
        |capabilities| capabilities.max_concurrent = 0,
        |capabilities| capabilities.max_message_bytes = 0,
        |capabilities| capabilities.listing = kmipkit_plugin::Listing::No,
        |capabilities| capabilities.labels = false,
    ];
    for spoil in spoil {
        let mut capabilities = FakePlugin::full_capabilities();
        spoil(&mut capabilities);
        let report = run(&FakePlugin::new().with_capabilities(capabilities));
        assert!(failed(&report).contains(&1), "{report}");
    }
}

/// A plugin that is wrong before any check starts.
struct Broken {
    contract: ContractVersion,
    open: fn() -> Result<Box<dyn Backend>, BackendError>,
}

impl Plugin for Broken {
    fn info(&self) -> PluginInfo {
        let mut info = PluginInfo::new("broken", "nobody", "0");
        info.contract = vec![self.contract];
        info
    }
    fn open(&self, _: &Config) -> Result<Box<dyn Backend>, BackendError> {
        (self.open)()
    }
}

/// A backend that panics when asked about a key.
struct Panics;

impl Backend for Panics {
    fn capabilities(&self) -> Capabilities {
        Capabilities::new(Storage::Resident, ProtectionStorageMask::SOFTWARE, 1, 1)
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
        panic!("a defect of the plugin")
    }
    fn destroy_key(
        &self,
        _: &Context<'_>,
        _: &ObjectId,
        _: &KeyRef,
    ) -> Result<Destroyed, BackendError> {
        Ok(Destroyed::Now)
    }
}

fn all_fail_with(plugin: &Broken, why: &str) {
    let report = run(plugin);
    assert_eq!(
        failed(&report),
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14],
        "{report}"
    );
    assert!(report.to_string().contains(why), "{report}");
}

fn refuses() -> Result<Box<dyn Backend>, BackendError> {
    Err(BackendError::new(ErrorKind::Unavailable, "no such device"))
}

fn panics() -> Result<Box<dyn Backend>, BackendError> {
    panic!("open is broken")
}

fn opens_the_fake() -> Result<Box<dyn Backend>, BackendError> {
    FakePlugin::new().open(&Config::new("{}"))
}

fn opens_a_backend_that_panics() -> Result<Box<dyn Backend>, BackendError> {
    Ok(Box::new(Panics))
}

#[test]
fn a_plugin_that_cannot_be_checked_fails_every_check() {
    let later = ContractVersion { major: 0, minor: 3 };
    all_fail_with(
        &Broken {
            contract: later,
            open: opens_the_fake,
        },
        "does not speak contract 0.2",
    );
    all_fail_with(
        &Broken {
            contract: CONTRACT,
            open: refuses,
        },
        "the backend did not open: Unavailable: no such device",
    );
    all_fail_with(
        &Broken {
            contract: CONTRACT,
            open: panics,
        },
        "the plugin panicked: open is broken",
    );
}

#[test]
fn a_backend_that_panics_fails_the_check_and_not_the_checker() {
    let report = run(&Broken {
        contract: CONTRACT,
        open: opens_a_backend_that_panics,
    });
    // The checks that ask about a key; the others end before.
    assert!(failed(&report).contains(&7), "{report}");
    assert!(
        report
            .to_string()
            .contains("the plugin panicked: a defect of the plugin"),
        "{report}"
    );
    assert_eq!(report.checks.len(), 14);
}
