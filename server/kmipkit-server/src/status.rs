//! How the server is, for whatever watches it: a few lines of text on a Unix
//! socket (`docs/configuration.md`, "Whether it can serve").

use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kmipkit_plugin::Health;
use rustix::fs::Mode;
use rustix::process::umask;

const CAN_SERVE: &str = "can serve";

/// The text: that it is alive, whether it can serve, whether something is
/// wrong, and its backend apart.
pub fn text(
    catalogue: Result<(), String>,
    backend: &Health,
    configuration: Option<String>,
    (audit, audit_stops): (Option<String>, bool),
) -> String {
    let (mut cannot, mut degraded) = (Vec::new(), Vec::new());
    if let Err(why) = catalogue {
        cannot.push(format!("the catalogue: {why}"));
    }
    let backend = match backend {
        Health::Ok => "ok".to_owned(),
        Health::Degraded(why) => {
            degraded.push(format!("the backend: {why}"));
            format!("degraded: {why}")
        }
        Health::Down(why) => {
            cannot.push(format!("the backend is down: {why}"));
            format!("down: {why}")
        }
    };
    if let Some(why) = configuration {
        degraded.push(format!("the configuration was not read again: {why}"));
    }
    match audit.map(|why| format!("the audit trail waits in the catalogue: {why}")) {
        Some(why) if audit_stops => cannot.push(why),
        None if audit_stops => cannot.push("the audit trail is not sent out".to_owned()),
        why => degraded.extend(why),
    }
    let serves = match cannot.is_empty() {
        true => CAN_SERVE.to_owned(),
        false => format!("cannot serve: {}", cannot.join("; ")),
    };
    let state = match degraded.is_empty() {
        true => "nothing is degraded".to_owned(),
        false => format!("degraded: {}", degraded.join("; ")),
    };
    let lines = [
        "alive".to_owned(),
        serves,
        state,
        format!("backend: {backend}"),
    ];
    // A line is a line, whatever a backend said.
    let lines = lines.map(|line| line.replace(char::is_control, " ") + "\n");
    lines.concat()
}

/// The socket, while the server has it.
pub struct Status {
    listener: UnixListener,
    path: PathBuf,
}

impl Status {
    /// Listens at `path`, for the user of the server alone. What an earlier
    /// run left there is removed, and nothing else.
    pub fn open(path: &Path) -> Result<Status, String> {
        let wrong = |why: &str| format!("status_socket: {}: {why}", path.display());
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(wrong(&error.to_string())),
            Ok(there) if !there.file_type().is_socket() => {
                return Err(wrong("what is there is not a socket, and is not removed"));
            }
            Ok(_) => match UnixStream::connect(path) {
                Err(error) if error.kind() == ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path).map_err(|error| wrong(&error.to_string()))?;
                }
                Ok(_) => return Err(wrong("another process listens there")),
                Err(error) => return Err(wrong(&format!("somebody may listen there: {error}"))),
            },
        }
        // The kernel makes the socket with this mode.
        let before = umask(Mode::from_raw_mode(0o177));
        let bound = UnixListener::bind(path);
        umask(before);
        let listener = bound.map_err(|error| wrong(&error.to_string()))?;
        let quick = listener.set_nonblocking(true);
        quick.map_err(|error| wrong(&error.to_string()))?;
        Ok(Status {
            listener,
            path: path.to_owned(),
        })
    }

    /// Answers whoever connects with `text`, until `stop` is set.
    pub fn run(&self, stop: &AtomicBool, text: impl Fn() -> String) {
        while !stop.load(Ordering::SeqCst) {
            match self.listener.accept() {
                // It fits in what the kernel keeps: who does not read it holds
                // nobody. Who is gone does not matter.
                Ok((mut asks, _)) => drop(asks.write_all(text().as_bytes())),
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    }
}

impl Drop for Status {
    fn drop(&mut self) {
        std::fs::remove_file(&self.path).ok();
    }
}

/// Asks the server of this socket, and writes what it says. An error if it
/// cannot serve, or does not say.
pub fn ask(path: &str) -> Result<(), String> {
    let mut said = String::new();
    let asked = UnixStream::connect(path).and_then(|mut server| {
        server.set_read_timeout(Some(Duration::from_secs(30)))?;
        server.read_to_string(&mut said)
    });
    asked.map_err(|error| format!("{path}: no server says how it is: {error}"))?;
    print!("{said}");
    match said.lines().nth(1) {
        Some(CAN_SERVE) => Ok(()),
        _ => Err(format!("{path}: the server cannot serve")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_says_whether_it_can_serve_and_what_is_degraded() {
        let well = text(Ok(()), &Health::Ok, None, (None, false));
        assert_eq!(well, "alive\ncan serve\nnothing is degraded\nbackend: ok\n");
        let said = text(
            Ok(()),
            &Health::Ok,
            Some("a.yaml: wrong\nalive".to_owned()),
            (None, false),
        );
        assert!(said.starts_with(
            "alive\ncan serve\ndegraded: the configuration was not read again: a.yaml: wrong alive\n"
        ));
        let slow = Health::Degraded("slow".to_owned());
        let said = text(Ok(()), &slow, None, (None, false));
        assert!(
            said.ends_with("can serve\ndegraded: the backend: slow\nbackend: degraded: slow\n")
        );
        let down = Health::Down("no token".to_owned());
        let said = text(Err("not available".to_owned()), &down, None, (None, false));
        assert!(said.contains(
            "\ncannot serve: the catalogue: not available; the backend is down: no token\n"
        ));
        let full = || Some("the disk is full".to_owned());
        let waits = "the audit trail waits in the catalogue: the disk is full";
        let said = text(Ok(()), &Health::Ok, None, (full(), false));
        assert!(
            said.contains(&format!("can serve\ndegraded: {waits}\n")),
            "{said}"
        );
        let said = text(Ok(()), &Health::Ok, None, (full(), true));
        assert!(
            said.contains(&format!("\ncannot serve: {waits}\n")),
            "{said}"
        );
    }
}
