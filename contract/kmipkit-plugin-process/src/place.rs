//! Where the plugin listens, and who may connect.

use std::fs::{
    DirBuilder, File, Metadata, OpenOptions, Permissions, TryLockError, symlink_metadata,
};
use std::io::ErrorKind;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};

use rustix::fs::Mode;
use rustix::process::{geteuid, umask};

/// The user the kernel names when it cannot name one: that of a process of
/// another user namespace, whoever it is.
const NOBODY: u32 = 65_534;

/// The Unix socket a plugin listens at, and the user of the server, the only
/// one it serves.
///
/// It is a path, and there is no other way to say where: no address, no port
/// and no abstract socket. Keys travel in the clear in it, and never over a
/// network (decision 0029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    socket: PathBuf,
    server: u32,
}

impl Place {
    /// The socket at the path `socket`, for a server that runs as the user
    /// with the number `server`. It looks at nothing on the disk.
    pub fn new(socket: impl Into<PathBuf>, server: u32) -> Result<Place, String> {
        let socket = socket.into();
        let mut parts = socket.components();
        let whole = parts.next() == Some(Component::RootDir)
            && parts.clone().count() >= 2
            && parts.all(|part| matches!(part, Component::Normal(_)));
        if !whole {
            return Err(
                "the socket must be a whole path, from the root, in a folder of its own and with \
                 no .."
                    .to_owned(),
            );
        }
        SocketAddr::from_pathname(&socket).map_err(|error| format!("the socket: {error}"))?;
        match server {
            0 => Err("the user of the server: a server does not run as root".to_owned()),
            NOBODY => Err(format!(
                "the user of the server: {NOBODY} is what the kernel says of any user it cannot \
                 name"
            )),
            _ => Ok(Place { socket, server }),
        }
    }

    /// Where the socket is.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// The user of the server.
    pub fn server(&self) -> u32 {
        self.server
    }

    /// Makes the folder if it is not there, and the socket in it, for this
    /// user and its group from the first instant.
    pub(crate) fn listen(&self) -> Result<Listening, String> {
        let me = geteuid().as_raw();
        if me == 0 {
            return Err("a plugin does not run as root: the server would refuse it".to_owned());
        }
        // `new` has seen that there is one.
        let folder = self.socket.parent().unwrap_or(Path::new("/"));
        let wrong = |error: std::io::Error| format!("{}: {error}", folder.display());
        // Before anything is made: where others can write, what is changed
        // may not be what was made.
        self.check_above(folder, me)?;
        match DirBuilder::new().mode(0o750).create(folder) {
            // The umask may have taken the group away. It is new and empty.
            Ok(()) => std::fs::set_permissions(folder, Permissions::from_mode(0o750)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error),
        }
        .map_err(wrong)?;
        check_own(folder, me)?;

        // One process in a folder. The kernel lets go of it when the process
        // ends, however it ends. Not the folder itself: whoever can open a
        // file can lock it, and the group of the socket can open the folder.
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(folder.join(".lock"))
            .map_err(wrong)?;
        lock.try_lock().map_err(|error| match error {
            TryLockError::WouldBlock => format!(
                "{}: another plugin runs there. Each has a folder of its own",
                folder.display()
            ),
            TryLockError::Error(error) => wrong(error),
        })?;
        self.take_away_the_old_one(me)?;

        // The kernel makes the socket with this mode: there is no moment at
        // which others could connect.
        let before = umask(Mode::from_raw_mode(0o117));
        let bound = UnixListener::bind(&self.socket);
        umask(before);
        let listener = bound.map_err(|error| format!("{}: {error}", self.socket.display()))?;
        Ok(Listening { listener, lock })
    }

    /// Whether only root, this user and that of the server can change what is
    /// above the folder. Each is of one of the three, and nobody else writes
    /// there, but for a folder as `/tmp`, where nobody can take away what is
    /// another's. None is a symbolic link.
    fn check_above(&self, own: &Path, me: u32) -> Result<(), String> {
        for folder in own.ancestors().skip(1) {
            let what = look(folder)?;
            let wrong = |why: &str| Err(format!("{}: {why}", folder.display()));
            if !what.is_dir() {
                return wrong("it is not a folder");
            }
            if ![0, me, self.server].contains(&what.uid()) {
                return wrong("it belongs to a user who is not root, the plugin's or the server's");
            }
            if what.mode() & 0o022 != 0 && what.mode() & 0o1000 == 0 {
                return wrong("others than its owner can write in it");
            }
        }
        Ok(())
    }

    /// Removes the socket of a process that is no more. Anything else that is
    /// there stays, and is an error. Only this user can write in the folder,
    /// so what was looked at is what is removed.
    fn take_away_the_old_one(&self, me: u32) -> Result<(), String> {
        let wrong = |why: &str| Err(format!("{}: {why}", self.socket.display()));
        let what = match symlink_metadata(&self.socket) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            what => what.map_err(|error| format!("{}: {error}", self.socket.display()))?,
        };
        if !what.file_type().is_socket() || what.uid() != me {
            return wrong("what is there is not a socket of this user, and is not removed");
        }
        match UnixStream::connect(&self.socket) {
            Err(error) if error.kind() == ErrorKind::ConnectionRefused => {}
            Ok(_) => return wrong("another process listens there"),
            Err(error) => return wrong(&format!("somebody may listen there: {error}")),
        }
        std::fs::remove_file(&self.socket)
            .map_err(|error| format!("{}: {error}", self.socket.display()))
    }
}

/// The socket, while the plugin has it.
#[derive(Debug)]
pub(crate) struct Listening {
    pub(crate) listener: UnixListener,
    /// So that no other plugin takes the folder.
    pub(crate) lock: File,
}

/// Whether the folder of the socket is of this user, who alone writes in it,
/// and others do not enter.
fn check_own(folder: &Path, me: u32) -> Result<(), String> {
    let what = look(folder)?;
    let wrong = |why: &str| Err(format!("{}: {why}", folder.display()));
    if !what.is_dir() {
        return wrong("it is not a folder");
    }
    if what.uid() != me {
        return wrong("it must belong to the user of the plugin");
    }
    if what.mode() & 0o027 != 0 {
        return wrong(
            "it must be private: only its owner writes in it, and others do not enter (chmod \
             750, or 700)",
        );
    }
    Ok(())
}

/// What is there, and not what it leads to.
fn look(path: &Path) -> Result<Metadata, String> {
    let wrong = |why: String| format!("{}: {why}", path.display());
    let what = symlink_metadata(path).map_err(|error| wrong(error.to_string()))?;
    match what.is_symlink() {
        true => Err(wrong(
            "a symbolic link: write the path it leads to".to_owned(),
        )),
        false => Ok(what),
    }
}
