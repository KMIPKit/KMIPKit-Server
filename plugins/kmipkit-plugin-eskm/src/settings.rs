//! The settings of the plugin: where the ESKM is, and who the plugin is for
//! it.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use kmipkit_plugin::{BackendError, ErrorKind};
use zeroize::Zeroizing;

/// The settings of the ESKM plugin.
///
/// The server gives them to [`Plugin::open`](kmipkit_plugin::Plugin::open)
/// as JSON text. They hold no secret: the password is in a file of its own.
///
/// **The certificate of the ESKM is always verified**, and its name with it:
/// no setting turns it off.
///
/// ```
/// use kmipkit_plugin_eskm::Settings;
///
/// let settings = Settings::from_json(
///     r#"{"host": "eskm.example.com", "server_ca_file": "/etc/eskm/ca.pem",
///         "user": "kmipkit", "password_file": "/etc/eskm/password"}"#,
/// )?;
/// assert_eq!((settings.port, settings.connections), (8443, 8));
/// # Ok::<(), kmipkit_plugin::BackendError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Settings {
    /// The name or the address of the ESKM.
    pub host: String,
    /// The port of its REST server. Default: 8443.
    pub port: u16,
    /// The name its certificate must have. Default: `host`.
    pub server_name: String,
    /// The authorities that may have signed its certificate, in PEM.
    pub server_ca_file: PathBuf,
    /// The local user of the ESKM the plugin is.
    pub user: String,
    /// The file with the password of that user, which nobody else can open.
    pub password_file: PathBuf,
    /// How many calls the plugin takes at the same time, each with a
    /// connection. Default: 8.
    pub connections: u32,
}

const NAMES: [&str; 7] = [
    "host",
    "port",
    "server_name",
    "server_ca_file",
    "user",
    "password_file",
    "connections",
];

/// The longest password, in bytes.
const MOST_PASSWORD: u64 = 255;

pub(crate) fn wrong(why: impl AsRef<str>) -> BackendError {
    BackendError::new(
        ErrorKind::BadSettings,
        format!("the settings of the ESKM plugin: {}", why.as_ref()),
    )
}

impl Settings {
    /// Reads the settings from JSON text, and checks them. It opens no file
    /// and no connection.
    ///
    /// A name that is not a setting is an error, and so is a value that
    /// cannot be: the kind is [`BadSettings`](ErrorKind::BadSettings), and
    /// the detail names the setting and never quotes the text.
    pub fn from_json(text: &str) -> Result<Settings, BackendError> {
        let json: serde_json::Value = serde_json::from_str(text)
            .map_err(|error| wrong(format!("not JSON, at column {}", error.column())))?;
        let json = json.as_object().ok_or_else(|| wrong("not a JSON object"))?;
        if json.contains_key("password") {
            return Err(wrong(
                "the password is not written in the settings: \"password_file\" says where it is",
            ));
        }
        if let Some(name) = json.keys().find(|name| !NAMES.contains(&name.as_str())) {
            return Err(wrong(format!("{name:?} is not a setting")));
        }
        // They go in the head of a request, where a line break would begin
        // another line.
        let text = |name: &str| match json.get(name) {
            None => Ok(None),
            Some(value) => match value.as_str() {
                Some(text) if !text.is_empty() && !text.contains(char::is_control) => {
                    Ok(Some(text.to_owned()))
                }
                _ => Err(wrong(format!("{name:?} is not a text of one line"))),
            },
        };
        let required =
            |name: &str| text(name)?.ok_or_else(|| wrong(format!("{name:?} is missing")));
        let path = |name: &str| {
            // The plugin does not know the folder of the configuration file.
            let path = PathBuf::from(required(name)?);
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
        let host = required("host")?;
        let user = required("user")?;
        // Basic authentication ends the user at the first colon (RFC 7617,
        // section 2).
        if user.contains(':') {
            return Err(wrong("\"user\" has a colon, which no user may have here"));
        }
        Ok(Settings {
            port: number("port", 8443, 65_535)? as u16,
            server_name: text("server_name")?.unwrap_or_else(|| host.clone()),
            server_ca_file: path("server_ca_file")?,
            password_file: path("password_file")?,
            connections: number("connections", 8, 256)?,
            host,
            user,
        })
    }

    /// Reads the password: one line, and nothing else. The error says what is
    /// wrong with the file, never what is in it.
    pub(crate) fn password(&self) -> Result<Zeroizing<String>, BackendError> {
        read(&self.password_file).map_err(|why| wrong(format!("\"password_file\": {why}")))
    }
}

fn read(path: &Path) -> Result<Zeroizing<String>, String> {
    // Opened once: what is checked is what is read.
    let mut file = File::open(path).map_err(|error| error.to_string())?;
    let about = file.metadata().map_err(|error| error.to_string())?;
    if !about.is_file() {
        return Err("it is not a file".to_owned());
    }
    if about.uid() != rustix::process::geteuid().as_raw() {
        return Err("it is not of the user the plugin runs as".to_owned());
    }
    if about.mode() & 0o077 != 0 {
        return Err("others than its owner can open it: chmod 600".to_owned());
    }
    // Reserved at once: a buffer that grows leaves copies behind.
    let mut text = Zeroizing::new(Vec::with_capacity(MOST_PASSWORD as usize + 4));
    (&mut file)
        .take(MOST_PASSWORD + 3)
        .read_to_end(&mut text)
        .map_err(|error| error.to_string())?;
    let line = text.strip_suffix(b"\n").unwrap_or(&text);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let is_one = (1..=MOST_PASSWORD as usize).contains(&line.len())
        && line.iter().all(|byte| !byte.is_ascii_control());
    match std::str::from_utf8(line) {
        Ok(password) if is_one => Ok(Zeroizing::new(password.to_owned())),
        _ => Err("it must hold one line with the password, and nothing else".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const ONE: &str =
        r#"{"host": "h", "server_ca_file": "/ca", "user": "u", "password_file": "/p"}"#;

    #[test]
    fn the_defaults_and_every_setting() {
        let settings = Settings::from_json(ONE).unwrap();
        assert_eq!((settings.port, settings.connections), (8443, 8));
        assert_eq!(settings.server_name, "h");
        let all = ONE.replace('}', r#", "port": 1, "server_name": "n", "connections": 2}"#);
        let all = Settings::from_json(&all).unwrap();
        assert_eq!((all.port, all.connections), (1, 2));
        assert_eq!(all.server_name, "n");
    }

    #[test]
    fn settings_that_cannot_be_are_refused_and_not_quoted() {
        let with = |more: &str| ONE.replace('}', &format!(", {more}}}"));
        for text in [
            "hunter2, and not JSON".to_owned(),
            r#"["hunter2"]"#.to_owned(),
            ONE.replace(r#""host": "h", "#, ""),
            ONE.replace(r#""host": "h""#, r#""host": "hunter2\r\nX: y""#),
            ONE.replace("\"/ca\"", "7"),
            ONE.replace("/p", "hunter2"),
            ONE.replace("\"u\"", "\"hunter2:x\""),
            with(r#""password": "hunter2""#),
            with(r#""verify": false"#),
            with(r#""port": 0"#),
            with(r#""port": 70000"#),
            with(r#""connections": 257"#),
        ] {
            let refused = Settings::from_json(&text).expect_err(&text);
            assert_eq!(refused.kind, ErrorKind::BadSettings, "{text}");
            assert!(!refused.detail.contains("hunter2"), "{refused}");
        }
    }

    #[test]
    fn a_password_is_one_line_of_a_file_nobody_else_can_open() {
        let folder = std::env::temp_dir().join(format!("kmipkit-eskm-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("password");
        let write = |text: &[u8], mode: u32| {
            let _ = std::fs::remove_file(&file);
            std::fs::write(&file, text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
            read(&file)
        };
        assert_eq!(*write(b"a b:c\n", 0o600).unwrap(), "a b:c");
        assert_eq!(*write(b"abc\r\n", 0o400).unwrap(), "abc");
        for (text, mode) in [
            (&b"hunter2"[..], 0o640),
            (b"hunter2", 0o604),
            (b"\n", 0o600),
            (b"hunter2\nhunter2\n", 0o600),
            (b"hunter2\xff", 0o600),
            (&[b'1'; 256], 0o600),
            (&[b'1'; 400], 0o600),
        ] {
            let why = write(text, mode).expect_err("it was taken for a password");
            assert!(!why.contains("hunter2"), "{why}");
        }
        std::fs::remove_dir_all(&folder).unwrap();
        assert!(read(&file).is_err());
    }
}
