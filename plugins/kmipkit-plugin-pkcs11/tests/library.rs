//! Which file the plugin loads. It needs no token: no file here is a library,
//! and the plugin says whether it tried one.

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use kmipkit_plugin::{Config, ErrorKind, Plugin};
use kmipkit_plugin_pkcs11::Pkcs11Plugin;

/// What the plugin says of this library.
fn said(library: &Path) -> String {
    let settings = format!(r#"{{"library": {library:?}, "token": "t", "pin_file": "/pin"}}"#);
    let opened = Pkcs11Plugin::default().open(&Config::new(settings));
    let refused = opened.err().expect("it is not a library");
    assert_eq!(refused.kind, ErrorKind::BadSettings);
    refused.detail
}

fn mode(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// A file in two folders of the test, and nobody else writes them.
fn files(name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let outer = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&outer);
    let inner = outer.join("inner");
    fs::create_dir_all(&inner).unwrap();
    let file = inner.join("p11.so");
    fs::write(&file, "not a library").unwrap();
    mode(&outer, 0o755);
    mode(&inner, 0o755);
    mode(&file, 0o644);
    (outer, inner, file)
}

const TRIED: &str = "the library cannot be loaded";
const NOT_TRIED: &str = "the library is not loaded";

#[test]
fn a_library_others_can_write_is_not_loaded() {
    let (outer, inner, file) = files("library");
    assert!(said(&file).contains(TRIED), "{}", said(&file));
    assert!(said(Path::new("/etc/passwd")).contains(TRIED), "of root");
    for (part, wrong, right) in [
        (&file, 0o664, 0o644),
        (&file, 0o646, 0o644),
        (&inner, 0o775, 0o755),
        (&outer, 0o757, 0o755),
        // As /tmp.
        (&outer, 0o1777, 0o755),
    ] {
        mode(part, wrong);
        let why = said(&file);
        assert!(why.contains(NOT_TRIED), "{wrong:o}: {why}");
        assert!(why.ends_with(&part.display().to_string()), "{why}");
        mode(part, right);
    }
    assert!(said(&file).contains(TRIED));
    assert!(said(&inner).contains("not a file"));
    fs::remove_dir_all(outer).unwrap();
}

/// A link is as good as what it names: the folder the link is in does not
/// matter, and the one of the file does.
#[test]
fn a_link_is_followed_before_it_is_looked_at() {
    let (outer, inner, file) = files("library-link");
    let link = outer.join("link.so");
    symlink(&file, &link).unwrap();
    assert!(said(&link).contains(TRIED));
    mode(&inner, 0o777);
    assert!(said(&link).contains(NOT_TRIED));
    fs::remove_dir_all(outer).unwrap();
}
