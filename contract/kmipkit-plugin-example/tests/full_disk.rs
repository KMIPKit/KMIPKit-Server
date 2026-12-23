//! A log that cannot be written does not end the plugin.

use std::fs::{File, create_dir, metadata, remove_dir_all};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::thread::sleep;
use std::time::Duration;

#[test]
fn a_plugin_whose_log_is_on_a_full_disk_goes_on() {
    let folder = std::env::temp_dir().join(format!("kmipkit-full-{}", std::process::id()));
    create_dir(&folder).unwrap();
    let socket = folder.join("own/plugin.sock");
    let me = metadata(&folder).unwrap().uid();
    let full = File::options().write(true).open("/dev/full").unwrap();
    let mut plugin = Command::new(env!("CARGO_BIN_EXE_kmipkit-plugin-example"))
        .arg("--socket")
        .arg(&socket)
        .args(["--server-user", &me.to_string(), "--log-level", "trace"])
        .stderr(full)
        .spawn()
        .unwrap();
    // Each connection has its lines in the log.
    let mut served = 0;
    for _ in 0..500 {
        served += u32::from(UnixStream::connect(&socket).is_ok());
        if served == 5 {
            break;
        }
        sleep(Duration::from_millis(20));
    }
    let ended = plugin.try_wait().unwrap();
    plugin.kill().ok();
    plugin.wait().unwrap();
    remove_dir_all(&folder).unwrap();
    assert_eq!((served, ended), (5, None));
}
