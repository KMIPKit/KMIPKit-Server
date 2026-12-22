//! The KMIPKit-Server executable.
//!
//! `kmipkit-server run <file>` reads the configuration file, listens, and
//! serves until it is told to stop (`SIGTERM` or `SIGINT`).
//! `kmipkit-server validate <file>` reads the file, says whether it is
//! valid, and starts nothing. `docs/configuration.md` describes the file.

use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use kmipkit_server_core::door::{Door, NoOperations};

mod config;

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
        _ => {
            eprintln!("usage: kmipkit-server run <configuration file>");
            eprintln!("       kmipkit-server validate <configuration file>");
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

    let permissions = Box::new(config.permissions);
    let door = Door::open(
        &config.door,
        config.clients,
        permissions,
        Box::new(NoOperations),
    )?;
    log::info!("listening on {}", door.address()?);
    // Always PostgreSQL, and nothing uses it yet: its settings are read and
    // it is not opened until an operation needs it.
    let catalogue = &config.catalogue;
    log::info!(
        "the catalogue, schema {} of {} at {}, is not opened: no operation uses it yet",
        catalogue.schema,
        catalogue.database,
        catalogue.host
    );
    door.run(&stop);
    log::info!("stopped");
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
