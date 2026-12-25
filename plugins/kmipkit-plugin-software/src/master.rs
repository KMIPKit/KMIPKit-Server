//! The master keys: the files that hold them, and how one is made.
//!
//! A master key is 32 random bytes, for AES-256-GCM. Its file holds one
//! line, the key as 64 hexadecimal digits, like the other files with a
//! secret that the server reads: one line, and only its owner may open it.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use kmipkit_plugin::BackendError;
use kmipkit_plugin::kmipkit::Secret;
use zeroize::Zeroizing;

use crate::settings::{Settings, wrong};

/// The bytes of a master key.
pub(crate) const KEY_BYTES: usize = 32;
/// A file of a master key is not longer than this: its line and its end.
const MOST_FILE_BYTES: u64 = 2 * KEY_BYTES as u64 + 2;

/// The master keys of an open backend, in memory. Each is erased when the
/// backend is dropped.
pub(crate) struct MasterKeys {
    keys: BTreeMap<u32, Secret<Vec<u8>>>,
    seal_with: u32,
}

/// The numbers, never the keys.
impl fmt::Debug for MasterKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKeys")
            .field("numbers", &self.keys.keys().collect::<Vec<_>>())
            .field("seal_with", &self.seal_with)
            .finish()
    }
}

impl MasterKeys {
    /// Reads every file the settings name. It never makes one: a file that
    /// is missing is an error, because a new key in its place would open
    /// none of the references the catalogue may hold already.
    pub(crate) fn load(settings: &Settings) -> Result<MasterKeys, BackendError> {
        settings.check()?;
        let mut keys: BTreeMap<u32, Secret<Vec<u8>>> = BTreeMap::new();
        for file in &settings.master_keys {
            let number = file.number;
            let key = read(&file.file)
                .map_err(|why| wrong(format!("the file of master key {number}: {why}")))?;
            // A copy of the old file under a new number is no new key.
            if let Some((same, _)) = keys.iter().find(|(_, other)| **other == key) {
                return Err(wrong(format!(
                    "master keys {same} and {number} are the same key: make a new one"
                )));
            }
            keys.insert(number, key);
        }
        Ok(MasterKeys {
            keys,
            seal_with: settings.seal_with,
        })
    }

    /// The key that seals new references, and its number.
    pub(crate) fn sealing(&self) -> (u32, &[u8]) {
        // `load` checked that the number is one of the keys.
        (self.seal_with, &self.keys[&self.seal_with])
    }

    /// The key with this number, if the settings name it.
    pub(crate) fn get(&self, number: u32) -> Option<&[u8]> {
        self.keys.get(&number).map(|key| key.as_slice())
    }
}

/// Reads a master key from its file. The error says what is wrong with the
/// file, never what is in it.
fn read(path: &Path) -> Result<Secret<Vec<u8>>, String> {
    // Opened once: what is checked is what is read.
    let mut file = File::open(path).map_err(|error| {
        format!("{error}. The plugin never makes a master key: see docs/plugin-software.md")
    })?;
    let about = file.metadata().map_err(|error| error.to_string())?;
    if !about.is_file() {
        return Err("it is not a file".to_owned());
    }
    if about.permissions().mode() & 0o077 != 0 {
        return Err("others than its owner can open it: chmod 600".to_owned());
    }
    let not_a_key = || "it must hold one line of 64 hexadecimal digits, and nothing else";
    if about.len() > MOST_FILE_BYTES {
        return Err(not_a_key().to_owned());
    }
    // Reserved at once: a buffer that grows leaves copies behind.
    let mut text = Zeroizing::new(Vec::with_capacity(MOST_FILE_BYTES as usize + 1));
    (&mut file)
        .take(MOST_FILE_BYTES)
        .read_to_end(&mut text)
        .map_err(|error| error.to_string())?;
    let line = text.strip_suffix(b"\n").unwrap_or(&text);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.len() != 2 * KEY_BYTES {
        return Err(not_a_key().to_owned());
    }
    let mut key = Zeroizing::new(Vec::with_capacity(KEY_BYTES));
    for &[high, low] in line.as_chunks::<2>().0 {
        let digit = |byte: u8| char::from(byte).to_digit(16);
        let (Some(high), Some(low)) = (digit(high), digit(low)) else {
            return Err(not_a_key().to_owned());
        };
        key.push((high * 16 + low) as u8);
    }
    Ok(Secret::new(std::mem::take(&mut *key)))
}

/// Makes a new master key and writes it to a new file, which only its
/// owner can open.
///
/// It is the one way the plugin makes a master key, and something asks for
/// it by name: a command of the server, or a test. [`open`](crate::open)
/// never calls it. A file that is there already is left as it is, and the
/// answer is an error: a key is never written over. The file and its folder
/// are on the disk when it answers; if either cannot be, the answer is an
/// error and no file is left.
///
/// The file holds one line: the key, 32 random bytes of OpenSSL, as 64
/// hexadecimal digits. An operator can make the same file by hand
/// (`docs/plugin-software.md`).
///
/// ```no_run
/// kmipkit_plugin_software::create_master_key_file("/etc/kmipkit-server/master-1.key".as_ref())?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn create_master_key_file(path: &Path) -> std::io::Result<()> {
    let mut key = Zeroizing::new([0_u8; KEY_BYTES]);
    openssl::rand::rand_priv_bytes(&mut *key).map_err(std::io::Error::other)?;
    let mut line = Zeroizing::new(Vec::with_capacity(2 * KEY_BYTES + 1));
    for byte in key.iter() {
        line.push(b"0123456789abcdef"[usize::from(byte >> 4)]);
        line.push(b"0123456789abcdef"[usize::from(byte & 0x0F)]);
    }
    line.push(b'\n');
    // `create_new`: never over a file that is there. The mode is that of
    // the new file, before a byte is written to it.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    // The folder too: without it a machine that loses its power may come
    // back with the keys sealed with this one, and without its file.
    let folder = path.parent().filter(|folder| *folder != Path::new(""));
    let written = file
        .write_all(&line)
        .and_then(|()| file.sync_all())
        .and_then(|()| File::open(folder.unwrap_or(Path::new(".")))?.sync_all());
    // shortcut: a power cut before this line may leave an empty file, which
    // `open` refuses; a second name and a link would close that too.
    if written.is_err() {
        let _ = std::fs::remove_file(path);
    }
    written
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_the_numbers_and_never_a_key() {
        let keys = MasterKeys {
            keys: BTreeMap::from([(3, Secret::new(vec![0xAB; KEY_BYTES]))]),
            seal_with: 3,
        };
        let shown = format!("{keys:?}");
        assert_eq!(shown, "MasterKeys { numbers: [3], seal_with: 3 }");
    }
}
