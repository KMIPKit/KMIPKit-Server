//! A plugin the lab starts itself, as a child
//! (`docs/decisions/0031-a-plugin-in-another-process-its-own-side.md`).
//!
//! It is for a laboratory. The child is of the same user, so each can read
//! the memory and the files of the other; it is not started again if it
//! falls; and it stays if the server is killed. In production the system
//! starts the plugin, as a user of its own: `docs/installation.md`.

use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use openssl::rand::rand_bytes;
use rustix::process::{Pid, Signal, geteuid, kill_process};

/// How long it has to listen.
const STARTING: Duration = Duration::from_secs(20);
/// How long it has to end. A plugin made with `kmipkit-plugin-process` gives
/// the calls under way 30 seconds, and 10 more to its backend.
const ENDING: Duration = Duration::from_secs(60);

/// The program of a plugin: one that takes the options of
/// `kmipkit_plugin_process::run`.
pub struct Program {
    path: PathBuf,
    /// The plugin makes the folder. Short, as the path of a socket must be.
    folder: PathBuf,
}

impl Program {
    pub fn new(path: &Path) -> Result<Program, String> {
        // One with no `/` would be looked for in the PATH.
        let path = std::path::absolute(path).map_err(|error| format!("plugin.program: {error}"))?;
        // A name nobody can take before, nor an earlier plugin still have. And
        // with no symbolic link, which the path of a socket cannot have.
        let place = std::env::temp_dir().canonicalize();
        let place = place.map_err(|error| format!("the temporary folder: {error}"))?;
        let mut name = [0; 8];
        rand_bytes(&mut name).map_err(|error| error.to_string())?;
        let name = u64::from_ne_bytes(name);
        Ok(Program {
            path,
            folder: place.join(format!("kmipkit-lab-{name:016x}")),
        })
    }

    /// Where it listens.
    pub fn socket(&self) -> PathBuf {
        self.folder.join("plugin.sock")
    }

    /// The user it runs as, which is that of this process.
    pub fn user(&self) -> u32 {
        geteuid().as_raw()
    }

    /// Starts it, and waits until it listens. `apart`: a Ctrl-C in the
    /// terminal is for the server alone, which ends the plugin when it has
    /// closed what it has open there.
    pub fn start(&self, level: log::LevelFilter, apart: bool) -> Result<Started, String> {
        let wrong = |why: String| format!("plugin.program: {}: {why}", self.path.display());
        let mut program = Command::new(&self.path);
        program.arg("--socket").arg(self.socket());
        program.args(["--server-user", &self.user().to_string()]);
        program.args(["--log-level", &level.to_string().to_lowercase()]);
        program.stdin(Stdio::null()).stdout(Stdio::null());
        if apart {
            program.process_group(0);
        }
        let child = program.spawn().map_err(|error| wrong(error.to_string()))?;
        let mut started = Started {
            child,
            folder: self.folder.clone(),
        };
        log::warn!(
            "the plugin was started here, as the process {}: this is for a laboratory",
            started.child.id()
        );
        let start = Instant::now();
        while UnixStream::connect(self.socket()).is_err() {
            if let Some(ended) = started.child.try_wait().map_err(|e| wrong(e.to_string()))? {
                return Err(wrong(format!("it ended before it listened: {ended}")));
            }
            if start.elapsed() > STARTING {
                return Err(wrong(format!("it does not listen after {STARTING:?}")));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(started)
    }
}

/// The plugin, running. It is told to stop when this is dropped.
pub struct Started {
    child: Child,
    folder: PathBuf,
}

impl Started {
    /// The number of its process.
    pub fn id(&self) -> u32 {
        self.child.id()
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        // One that has ended and was not waited for still has its number.
        if let Ok(None) = self.child.try_wait() {
            kill_process(Pid::from_child(&self.child), Signal::TERM).ok();
        }
        let start = Instant::now();
        while let Ok(None) = self.child.try_wait() {
            if start.elapsed() > ENDING {
                log::error!("the plugin does not stop, and is killed");
                self.child.kill().ok();
                self.child.wait().ok();
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        std::fs::remove_dir_all(&self.folder).ok();
    }
}
