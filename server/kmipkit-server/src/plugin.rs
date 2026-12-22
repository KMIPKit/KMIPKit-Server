//! The plugins this program is built with, by the name the configuration
//! file gives one of them. A server has exactly one
//! (`docs/decisions/0007-one-server-one-plugin.md`).

use std::path::Path;

use kmipkit::Secret;
use kmipkit_plugin::{Backend, Config, Plugin};
use kmipkit_plugin_software::{Settings, SoftwarePlugin};
use serde_json::Value;

/// The names `plugin.name` may be.
const NAMES: &str = "software";

/// The settings of the plugin `name` as the JSON text the contract gives
/// it, checked as far as they can be without opening anything. A file
/// they name is taken from `folder` unless it starts at the root, as every
/// other file of the configuration.
///
/// The error says which key of `plugin` is wrong, and why. It quotes no
/// value.
pub fn settings(
    name: &str,
    mut settings: Value,
    folder: &Path,
) -> Result<Secret<String>, (&'static str, String)> {
    match name {
        "software" => {
            let keys = settings.get_mut("master_keys");
            for key in keys.and_then(Value::as_array_mut).into_iter().flatten() {
                let Some(file) = key.get_mut("file") else {
                    continue;
                };
                if let Some(path) = file.as_str().map(|path| folder.join(path)) {
                    let path = path.to_str().ok_or_else(|| {
                        let why = "the path of a master key is not text in UTF-8";
                        ("settings", why.to_owned())
                    })?;
                    *file = Value::String(path.to_owned());
                }
            }
            let text = settings.to_string();
            Settings::from_json(&text).map_err(|error| ("settings", error.detail))?;
            Ok(text.into())
        }
        _ => {
            let why = format!("this server has no such plugin. It has: {NAMES}");
            Err(("name", why))
        }
    }
}

/// Opens the backend of the plugin `name`, with settings that
/// [`settings`] made.
pub fn open(name: &str, settings: &Secret<String>) -> Result<Box<dyn Backend>, String> {
    let config = Config::new(settings.as_str());
    let opened = match name {
        "software" => SoftwarePlugin.open(&config),
        _ => return Err(format!("this server has no such plugin. It has: {NAMES}")),
    };
    opened.map_err(|error| error.to_string())
}
