//! The checker of the contract, whole, against the fake ESKM. It is alone in
//! this program: it counts the threads and the files of the process.

mod fake;

use std::time::Duration;

use fake::{Fake, PASSWORD};
use kmipkit_plugin::Config;
use kmipkit_plugin_check::{Options, Switch, check_with};
use kmipkit_plugin_eskm::EskmPlugin;

#[test]
fn the_plugin_passes_the_checker() {
    let fake = Fake::start();
    let switch = fake.switch();
    let mut options = Options::default();
    options.endurance = Some(Duration::from_secs(5));
    options.secrets = vec![PASSWORD.to_owned().into()];
    options.switch = Some(Switch::new(move |there| {
        switch(there);
        Ok(())
    }));
    let report = check_with(
        &EskmPlugin,
        &Config::new(fake.settings().to_string()),
        &options,
    );
    println!("{report}");
    assert!(report.passed(), "{report}");
    assert_eq!(fake.keys(), [""; 0], "the checker left a key");
}
