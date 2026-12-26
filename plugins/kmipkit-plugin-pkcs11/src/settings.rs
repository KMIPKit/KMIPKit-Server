//! The settings of the plugin, and the file its PIN is in.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use kmipkit_plugin::{BackendError, ErrorKind};
use zeroize::Zeroizing;

/// The settings of the PKCS#11 plugin.
///
/// The server gives them to [`Plugin::open`](kmipkit_plugin::Plugin::open)
/// as JSON text. They hold no secret: the PIN is in a file of its own, and
/// the settings say which.
///
/// ```
/// use kmipkit_plugin_pkcs11::Settings;
///
/// let settings = Settings::from_json(
///     r#"{"library": "/usr/lib/softhsm/libsofthsm2.so", "token": "kmipkit",
///         "pin_credential": "pin"}"#,
/// )?;
/// assert_eq!(settings.sessions, 8);
/// assert!(!settings.import);
/// # Ok::<(), kmipkit_plugin::BackendError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Settings {
    /// The PKCS#11 library of the token, as a path from the root. Only root
    /// and the user the plugin runs as may write it and the folders it is in.
    pub library: PathBuf,
    /// The label of the token.
    pub token: String,
    /// The serial number of the token, for when two have that label.
    pub serial: Option<String>,
    /// Where the PIN is.
    pub pin: Pin,
    /// Whether a key made elsewhere may be brought to the token. Default:
    /// no.
    pub import: bool,
    /// How many calls the plugin takes at the same time, each with a
    /// session of the token. Default: 8.
    pub sessions: u32,
    /// The largest data of one call, in bytes. Default: 1 MiB.
    pub max_message_bytes: u32,
    /// How many long data in pieces may be half way at the same time. One
    /// that is encrypted or MACed holds a session more. Default: 16.
    pub max_streams: u32,
    /// How long a long data in pieces waits for its next piece before the
    /// plugin forgets it. Default: 60 seconds.
    pub stream_idle: Duration,
}

/// Where the PIN is, never the PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pin {
    /// In a file, as a path from the root, of the user the plugin runs as
    /// and that nobody else can open.
    File(PathBuf),
    /// In the credential of systemd with this name (`LoadCredential=` or
    /// `LoadCredentialEncrypted=` in the unit).
    Credential(String),
}

const NAMES: [&str; 10] = [
    "library",
    "token",
    "serial",
    "pin_file",
    "pin_credential",
    "import",
    "sessions",
    "max_message_bytes",
    "max_streams",
    "stream_idle_seconds",
];

/// The longest PIN, in bytes, and with it its file.
const MOST_PIN: u64 = 255;

pub(crate) fn wrong(why: impl AsRef<str>) -> BackendError {
    BackendError::new(
        ErrorKind::BadSettings,
        format!("the settings of the PKCS#11 plugin: {}", why.as_ref()),
    )
}

impl Settings {
    /// Reads the settings from JSON text, and checks them. It opens no
    /// file.
    ///
    /// A name that is not a setting is an error, and so is a value that
    /// cannot be: the kind is [`BadSettings`](ErrorKind::BadSettings), and
    /// the detail names the setting and never quotes the text.
    pub fn from_json(text: &str) -> Result<Settings, BackendError> {
        let json: serde_json::Value = serde_json::from_str(text)
            .map_err(|error| wrong(format!("not JSON, at column {}", error.column())))?;
        let json = json.as_object().ok_or_else(|| wrong("not a JSON object"))?;
        if json.contains_key("pin") {
            return Err(wrong(
                "the PIN is not written in the settings: \"pin_file\" or \"pin_credential\" say \
                 where it is",
            ));
        }
        if let Some(name) = json.keys().find(|name| !NAMES.contains(&name.as_str())) {
            return Err(wrong(format!("{name:?} is not a setting")));
        }
        let text = |name: &str| match json.get(name) {
            None => Ok(None),
            Some(value) => match value.as_str() {
                Some(text) if !text.is_empty() => Ok(Some(text.to_owned())),
                _ => Err(wrong(format!("{name:?} is not a text"))),
            },
        };
        let required =
            |name: &str| text(name)?.ok_or_else(|| wrong(format!("{name:?} is missing")));
        let path = |name: &str, path: String| {
            // The plugin does not know the folder of the configuration file.
            let path = PathBuf::from(path);
            match path.is_absolute() {
                true => Ok(path),
                false => Err(wrong(format!("{name:?} is not a path from the root"))),
            }
        };
        let number = |name: &str, default: u32, most: u32| match json.get(name) {
            None => Ok(default),
            Some(value) => value
                .as_u64()
                .and_then(|number| u32::try_from(number).ok())
                .filter(|number| (1..=most).contains(number))
                .ok_or_else(|| wrong(format!("{name:?} is not a number from 1 to {most}"))),
        };
        let pin = match (text("pin_file")?, text("pin_credential")?) {
            (Some(file), None) => Pin::File(path("pin_file", file)?),
            (None, Some(name)) => {
                // It is the name of a file in a folder: never a way out of it.
                let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._-".contains(&byte);
                if !name.bytes().all(plain) || name.starts_with('.') {
                    return Err(wrong("\"pin_credential\" is not the name of a credential"));
                }
                Pin::Credential(name)
            }
            _ => {
                return Err(wrong(
                    "one of \"pin_file\" and \"pin_credential\" is needed, and only one",
                ));
            }
        };
        let import = match json.get("import") {
            None => false,
            Some(value) => value
                .as_bool()
                .ok_or_else(|| wrong("\"import\" is not true nor false"))?,
        };
        Ok(Settings {
            library: path("library", required("library")?)?,
            token: required("token")?,
            serial: text("serial")?,
            pin,
            import,
            sessions: number("sessions", 8, 512)?,
            // C_Encrypt and the others count in a CK_ULONG, and a call that
            // is in the library cannot be cut: more than this is long data.
            max_message_bytes: number("max_message_bytes", 1 << 20, 64 << 20)?,
            max_streams: number("max_streams", 16, 512)?,
            stream_idle: Duration::from_secs(number("stream_idle_seconds", 60, 86_400)?.into()),
        })
    }
}

impl Pin {
    /// Reads the PIN: one line, and nothing else. The error says what is
    /// wrong with the file, never what is in it.
    pub(crate) fn read(&self) -> Result<Zeroizing<String>, String> {
        match self {
            Pin::File(file) => read(file, false),
            Pin::Credential(name) => {
                // The folder is in the environment, and the PIN never is.
                let folder = std::env::var_os("CREDENTIALS_DIRECTORY")
                    .ok_or("the process has no credentials: is \"LoadCredential=\" in its unit?")?;
                read(&Path::new(&folder).join(name), true)
            }
        }
    }
}

/// `credential`: systemd made the file. It is of root, and its group is the
/// mask of the list that lets the user of the unit read it.
fn read(path: &Path, credential: bool) -> Result<Zeroizing<String>, String> {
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
    let mut text = Zeroizing::new(Vec::with_capacity(MOST_PIN as usize + 4));
    (&mut file)
        .take(MOST_PIN + 3)
        .read_to_end(&mut text)
        .map_err(|error| error.to_string())?;
    let line = text.strip_suffix(b"\n").unwrap_or(&text);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let is_a_pin = (1..=MOST_PIN as usize).contains(&line.len())
        && line.iter().all(|byte| !byte.is_ascii_control());
    match std::str::from_utf8(line) {
        Ok(pin) if is_a_pin => Ok(Zeroizing::new(pin.to_owned())),
        _ => Err("it must hold one line with the PIN, and nothing else".to_owned()),
    }
}

/// The library, with no links in its path: what is checked is what is
/// loaded.
///
/// The path comes from the server, and the code runs beside the PIN. So
/// nobody may have put another file there but root and the user the plugin
/// runs as: not in the file, and not in a folder on the way to it. In a
/// folder with the sticky bit, as `/tmp`, anybody can.
pub(crate) fn library(path: &Path) -> Result<PathBuf, BackendError> {
    let unread = |failed| wrong(format!("the library cannot be read: {failed}"));
    let file = path.canonicalize().map_err(unread)?;
    if !file.metadata().map_err(unread)?.is_file() {
        return Err(wrong("the library is not a file"));
    }
    let me = rustix::process::geteuid().as_raw();
    for part in file.ancestors() {
        let about = part.metadata().map_err(unread)?;
        if !only_ours(about.uid(), about.mode(), me) {
            return Err(wrong(format!(
                "the library is not loaded: others than root and the user the plugin runs as can \
                 write {}",
                part.display()
            )));
        }
    }
    Ok(file)
}

/// Whether nobody but root and `me` can write what has this owner and mode.
fn only_ours(owner: u32, mode: u32, me: u32) -> bool {
    (owner == 0 || owner == me) && mode & 0o022 == 0
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const ONE: &str = r#"{"library": "/p11.so", "token": "t", "pin_file": "/pin"}"#;

    #[test]
    fn the_defaults_and_every_setting() {
        let settings = Settings::from_json(ONE).unwrap();
        assert_eq!(settings.pin, Pin::File("/pin".into()));
        assert!(!settings.import, "a key is not imported unless it is said");
        assert_eq!((settings.sessions, settings.max_streams), (8, 16));

        let all = Settings::from_json(
            r#"{"library": "/p11.so", "token": "t", "serial": "0042", "pin_credential": "pin",
                "import": true, "sessions": 2, "max_message_bytes": 4096, "max_streams": 3,
                "stream_idle_seconds": 5}"#,
        )
        .unwrap();
        assert_eq!(all.pin, Pin::Credential("pin".to_owned()));
        assert_eq!(all.serial.as_deref(), Some("0042"));
        assert!(all.import);
        assert_eq!(
            (all.sessions, all.max_message_bytes, all.max_streams),
            (2, 4096, 3)
        );
        assert_eq!(all.stream_idle, Duration::from_secs(5));
    }

    #[test]
    fn settings_that_cannot_be_are_refused_and_not_quoted() {
        let with = |more: &str| ONE.replace('}', &format!(", {more}}}"));
        for text in [
            "hunter2, and not JSON".to_owned(),
            r#"["hunter2"]"#.to_owned(),
            r#"{"library": "/p11.so", "token": "t"}"#.to_owned(),
            r#"{"token": "t", "pin_file": "/pin"}"#.to_owned(),
            r#"{"library": "/p11.so", "pin_file": "/pin"}"#.to_owned(),
            r#"{"library": "hunter2.so", "token": "t", "pin_file": "/pin"}"#.to_owned(),
            r#"{"library": "/p11.so", "token": "t", "pin_file": "hunter2"}"#.to_owned(),
            r#"{"library": "/p11.so", "token": "t", "pin_credential": "../hunter2"}"#.to_owned(),
            r#"{"library": "/p11.so", "token": "t", "pin_credential": ".hunter2"}"#.to_owned(),
            with(r#""pin": "hunter2""#),
            with(r#""pin_credential": "pin""#),
            with(r#""slot": 0"#),
            with(r#""serial": 42"#),
            with(r#""import": "hunter2""#),
            with(r#""sessions": 0"#),
            with(r#""sessions": 513"#),
            with(r#""max_message_bytes": 67108865"#),
            with(r#""max_streams": -1"#),
            with(r#""stream_idle_seconds": 86401"#),
        ] {
            let refused = Settings::from_json(&text).expect_err(&text);
            assert_eq!(refused.kind, ErrorKind::BadSettings, "{text}");
            assert!(!refused.detail.contains("hunter2"), "{refused}");
        }
    }

    #[test]
    fn what_others_can_write_is_not_ours() {
        for (owner, mode, ours) in [
            (0, 0o755, true),
            (7, 0o700, true),
            (8, 0o755, false),
            (0, 0o775, false),
            (7, 0o757, false),
            (0, 0o1777, false),
        ] {
            assert_eq!(only_ours(owner, mode, 7), ours, "{owner} {mode:o}");
        }
    }

    #[test]
    fn a_pin_is_one_line_of_a_file_nobody_else_can_open() {
        let folder = std::env::temp_dir().join(format!("kmipkit-pin-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("pin");
        let write = |text: &[u8], mode: u32| {
            let _ = std::fs::remove_file(&file);
            std::fs::write(&file, text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            Pin::File(file.clone()).read()
        };
        assert_eq!(*write(b"1234", 0o600).unwrap(), "1234");
        assert_eq!(*write(b"12 34\n", 0o400).unwrap(), "12 34");
        assert_eq!(*write(b"1234\r\n", 0o600).unwrap(), "1234");
        for (text, mode) in [
            (&b"hunter2"[..], 0o640),
            (b"hunter2", 0o604),
            (b"", 0o600),
            (b"\n", 0o600),
            (b"hunter2\nhunter2\n", 0o600),
            (b"hunter2\0", 0o600),
            (b"hunter2\xff", 0o600),
            (&[b'1'; 256], 0o600),
            (&[b'1'; 400], 0o600),
        ] {
            let why = write(text, mode).expect_err("it was taken for a PIN");
            assert!(!why.contains("hunter2"), "{why}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(Pin::File(file).read().is_err());
    }
}
