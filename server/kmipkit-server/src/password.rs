//! `kmipkit-server hash-password`: the hash of a password, for the file.

use std::io::{BufRead, IsTerminal, Stdin};

use kmipkit::Secret;
use kmipkit_server_core::door::PasswordHash;
use rustix::termios::{LocalModes, OptionalActions, Termios, tcgetattr, tcsetattr};

/// Reads a password from the standard input, twice from a terminal, and
/// writes its hash. The password is in no argument, on no screen and in no
/// log.
pub fn hash() -> Result<(), String> {
    let input = std::io::stdin();
    let password = if input.is_terminal() {
        let quiet = Quiet::new(&input)?;
        eprint!("Password: ");
        let password = line(&input)?;
        eprint!("\nThe same again: ");
        let again = line(&input)?;
        eprintln!();
        drop(quiet);
        if *password != *again {
            return Err("the two are not the same".to_owned());
        }
        password
    } else {
        line(&input)?
    };
    println!("{}", PasswordHash::of(&password)?.text());
    Ok(())
}

fn line(input: &Stdin) -> Result<Secret<String>, String> {
    // Long enough for one not to be copied as it grows.
    let mut line = String::with_capacity(1024);
    let read = input.lock().read_line(&mut line);
    let line = Secret::new(line);
    read.map_err(|error| format!("the password cannot be read: {error}"))?;
    let text = line.strip_suffix('\n').unwrap_or(&line);
    Ok(Secret::new(
        text.strip_suffix('\r').unwrap_or(text).to_owned(),
    ))
}

/// A terminal that does not show what is typed, until this is dropped.
// shortcut: a Ctrl-C here leaves it so until `stty echo`, catch the signal if
// it bothers.
struct Quiet<'a> {
    input: &'a Stdin,
    before: Termios,
}

impl Quiet<'_> {
    fn new(input: &Stdin) -> Result<Quiet<'_>, String> {
        let wrong = |error| format!("the terminal cannot hide the password: {error}");
        let before = tcgetattr(input).map_err(wrong)?;
        let mut quiet = before.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        tcsetattr(input, OptionalActions::Flush, &quiet).map_err(wrong)?;
        Ok(Quiet { input, before })
    }
}

impl Drop for Quiet<'_> {
    fn drop(&mut self) {
        tcsetattr(self.input, OptionalActions::Flush, &self.before).ok();
    }
}
