//! The KMIPKit-Server executable.
//!
//! `kmipkit-server run <file>` reads the configuration file, opens the
//! catalogue and the plugin, listens, and serves until it is told to stop
//! (`SIGTERM` or `SIGINT`). `kmipkit-server validate <file>` reads the
//! file, says whether it is valid, and starts nothing.
//! `kmipkit-server create-master-key <file>` makes a master key for the
//! software plugin. `docs/configuration.md` describes the file.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use kmipkit_plugin::Health;
use kmipkit_server_core::core::Core;
use kmipkit_server_core::door::Door;
use kmipkit_server_core::gate::Gate;
use kmipkit_server_postgres::PgStore;

mod config;
mod plugin;

/// What the server says each time it starts, whatever the level of its log.
const NOTICE: &str = "KMIPKit-Server is NOT FOR PRODUCTION: it has had no external audit, and it \
                      must not hold keys that protect anything real.";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let done = match arguments.as_slice() {
        ["run", file] => {
            eprintln!("{NOTICE}");
            run(Path::new(file))
        }
        ["validate", file] => config::load(Path::new(file)).map(|_| println!("{file}: valid")),
        ["create-master-key", file] => create_master_key(file),
        _ => {
            eprintln!("usage: kmipkit-server run <configuration file>");
            eprintln!("       kmipkit-server validate <configuration file>");
            eprintln!("       kmipkit-server create-master-key <new file>");
            return ExitCode::from(2);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("kmipkit-server: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(file: &Path) -> Result<(), String> {
    let config = config::load(file)?;
    log::set_logger(&Stderr).map_err(|error| error.to_string())?;
    log::set_max_level(config.log_level);

    let stop = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGTERM, signal_hook::consts::SIGINT] {
        let registered = signal_hook::flag::register(signal, Arc::clone(&stop));
        registered.map_err(|error| format!("the stop signals cannot be caught: {error}"))?;
    }

    // The catalogue first: one that was made with another plugin stops
    // the server here, before the backend is touched.
    let name = &config.plugin;
    let catalogue = PgStore::open(&config.catalogue, name)
        .map_err(|error| format!("the catalogue: {error}"))?;
    let backend = plugin::open(name, &config.plugin_settings)
        .map_err(|error| format!("the plugin {name}: {error}"))?;
    let gate = Gate::new(backend);
    match gate.ask_health(Instant::now() + config.core.call_timeout) {
        Health::Ok => log::info!("the plugin {name} is open, and its backend is well"),
        Health::Degraded(why) => log::warn!("the plugin {name} is open, degraded: {why}"),
        Health::Down(why) => log::error!(
            "the plugin {name} is open and its backend is down: {why}. What needs it fails \
             until it is back"
        ),
    }
    let core = Arc::new(Core::new(Box::new(catalogue), gate, config.core));

    let permissions = Box::new(config.permissions);
    let operations = Box::new(Arc::clone(&core));
    let door = Door::open(&config.door, config.clients, permissions, operations)?;
    log::info!("listening on {}", door.address()?);
    std::thread::scope(|scope| {
        // The task of the journal: what an earlier run left half done is
        // settled now, and what this one leaves, every few seconds.
        scope.spawn(|| core.run(&stop));
        door.run(&stop);
    });
    log::info!("stopped");
    Ok(())
}

/// Makes a master key of the software plugin in a new file, which only
/// its owner can open. A file that is there is never written over.
fn create_master_key(file: &str) -> Result<(), String> {
    kmipkit_plugin_software::create_master_key_file(Path::new(file))
        .map_err(|error| format!("{file}: {error}"))?;
    println!(
        "{file}: a new master key, for its owner only. Keep a copy of it, and never beside the \
         copies of the catalogue: without it the catalogue opens no key."
    );
    Ok(())
}

/// The log, on the standard error: a level and a line. What runs the
/// server stamps the time.
struct Stderr;

impl log::Log for Stderr {
    /// The lines of the server, and from its libraries only what is wrong:
    /// theirs are written for their own users.
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        metadata.target().starts_with("kmipkit_server") || metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record<'_>) {
        if self.enabled(record.metadata()) {
            eprintln!("{:5} {}", record.level(), record.args());
        }
    }

    fn flush(&self) {}
}
