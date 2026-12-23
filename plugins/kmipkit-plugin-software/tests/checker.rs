//! The plugin passes the checker of the contract.

mod common;

use kmipkit_plugin::Config;
use kmipkit_plugin_check::{Outcome, check};
use kmipkit_plugin_software::{SoftwarePlugin, create_master_key_file};

#[test]
fn the_plugin_passes_the_checker() {
    let file = common::folder("checker").join("master-1.key");
    create_master_key_file(&file).unwrap();
    let config = Config::new(common::settings(&[(1, &file)], 1, ""));

    let report = check(&SoftwarePlugin, &config);
    println!("{report}");
    assert!(report.passed(), "{report}");

    // Skipped, and nothing else: the plugin has no labels, no states of
    // its own and no listing, because it stores nothing; and it makes no
    // MAC.
    let skipped: Vec<u8> = report
        .checks
        .iter()
        .filter(|check| matches!(check.outcome, Outcome::Skipped(_)))
        .map(|check| check.number)
        .collect();
    assert_eq!(skipped, [4, 9, 10, 13], "{report}");
}
