//! A PIN or a password, which is in a file or in a credential of systemd, and
//! never in the settings of a plugin.
//!
//! It is one line, and nothing else. An error says what is wrong with the
//! file, never what is in it. `what` is what the secret is called there: "PIN".

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use zeroize::Zeroizing;

/// The longest secret, in bytes, and with it its file.
const MOST: u64 = 255;

/// Reads it from a file, of the user the plugin runs as and that nobody else
/// can open.
pub fn file(path: &Path, what: &str) -> Result<Zeroizing<String>, String> {
    read(path, what, false)
}

/// Reads it from the credential of systemd with this name (`LoadCredential=`
/// or `LoadCredentialEncrypted=` in the unit).
///
/// The name is that of a file in a folder: who reads the settings has checked
/// that it is no way out of it.
pub fn credential(name: &str, what: &str) -> Result<Zeroizing<String>, String> {
    // The folder is in the environment, and the secret never is.
    let folder = std::env::var_os("CREDENTIALS_DIRECTORY")
        .ok_or("the process has no credentials: is \"LoadCredential=\" in its unit?")?;
    read(&Path::new(&folder).join(name), what, true)
}

/// `credential`: systemd made the file. It is of root, and its group is the
/// mask of the list that lets the user of the unit read it.
fn read(path: &Path, what: &str, credential: bool) -> Result<Zeroizing<String>, String> {
    // Opened once: what is checked is what is read.
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let about = file.metadata().map_err(|error| error.to_string())?;
    if !about.is_file() {
        return Err("it is not a file".to_owned());
    }
    let me = rustix::process::geteuid().as_raw();
    if about.uid() != me && !(credential && about.uid() == 0) {
        return Err("it is not of the user the plugin runs as".to_owned());
    }
    let others = if credential { 0o007 } else { 0o077 };
    if about.mode() & others != 0 {
        return Err("others than its owner can open it: chmod 600".to_owned());
    }
    // Reserved at once: a buffer that grows leaves copies behind.
    let mut text = Zeroizing::new(Vec::with_capacity(MOST as usize + 4));
    (&mut file)
        .take(MOST + 3)
        .read_to_end(&mut text)
        .map_err(|error| error.to_string())?;
    let line = text.strip_suffix(b"\n").unwrap_or(&text);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let is_one = (1..=MOST as usize).contains(&line.len())
        && line.iter().all(|byte| !byte.is_ascii_control());
    match std::str::from_utf8(line) {
        Ok(secret) if is_one => Ok(Zeroizing::new(secret.to_owned())),
        _ => Err(format!(
            "it must hold one line with the {what}, and nothing else"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn a_secret_is_one_line_of_a_file_nobody_else_can_open() {
        let folder = std::env::temp_dir().join(format!("kmipkit-secret-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("pin");
        let write = |text: &[u8], mode: u32| {
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        };
        for (text, mode, secret) in [
            (&b"1234"[..], 0o600, "1234"),
            (b"12 34\n", 0o400, "12 34"),
            (b"a:b\r\n", 0o600, "a:b"),
        ] {
            write(text, mode);
            assert_eq!(*file(&path, "PIN").unwrap(), secret);
        }
        let open = "others than its owner can open it: chmod 600";
        let not_one = "it must hold one line with the PIN, and nothing else";
        for (text, mode, why) in [
            (&b"hunter2"[..], 0o640, open),
            (b"hunter2", 0o604, open),
            (b"", 0o600, not_one),
            (b"\n", 0o600, not_one),
            (b"hunter2\nhunter2\n", 0o600, not_one),
            (b"hunter2\0", 0o600, not_one),
            (b"hunter2\xff", 0o600, not_one),
            (&[b'1'; 256], 0o600, not_one),
            (&[b'1'; 400], 0o600, not_one),
        ] {
            write(text, mode);
            assert_eq!(file(&path, "PIN").unwrap_err(), why);
        }
        // The group of a credential is not somebody else. The rest are.
        write(b"1234", 0o440);
        assert_eq!(*read(&path, "PIN", true).unwrap(), "1234");
        write(b"1234", 0o444);
        assert_eq!(read(&path, "PIN", true).unwrap_err(), open);

        assert_eq!(file(&folder, "PIN").unwrap_err(), "it is not a file");
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(file(&path, "PIN").is_err());
    }
}
