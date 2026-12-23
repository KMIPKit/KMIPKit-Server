//! Where the plugin is, and who may be there.

use std::fs::{Metadata, symlink_metadata};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::SocketAddr;
use std::path::{Component, Path, PathBuf};

use tokio::net::UnixStream;

/// The user the kernel names when it cannot name one: that of a process of
/// another user namespace, whoever it is.
const NOBODY: u32 = 65_534;

/// The Unix socket of a plugin, and the user the plugin runs as.
///
/// It is a path, and there is no other way to say where a plugin is: no
/// address, no port and no name of a machine. The messages have keys in
/// the clear, and never go over a network (decision 0029).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    path: PathBuf,
    user: u32,
}

impl Socket {
    /// The socket at `path`, of a plugin that runs as the user with this
    /// number. It looks at the text of the path and at nothing else: the
    /// plugin may not have started yet.
    pub fn new(path: impl Into<PathBuf>, user: u32) -> Result<Socket, String> {
        let path = path.into();
        let mut parts = path.components();
        // An abstract socket has no path, and nobody owns it: whoever comes
        // first has it.
        if parts.next() != Some(Component::RootDir)
            || !parts
                .clone()
                .all(|part| matches!(part, Component::Normal(_)))
            || parts.count() < 2
        {
            return Err(
                "socket: it must be the whole path of a socket in a folder, from the root and with \
                 no .."
                    .to_owned(),
            );
        }
        SocketAddr::from_pathname(&path).map_err(|error| format!("socket: {error}"))?;
        match user {
            0 => Err("user_id: a plugin does not run as root".to_owned()),
            NOBODY => Err(format!(
                "user_id: {NOBODY} is what the kernel says of any user it cannot name: give the plugin a \
                 user of its own"
            )),
            _ => Ok(Socket { path, user }),
        }
    }

    /// Where the socket is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The user the plugin runs as.
    pub fn user(&self) -> u32 {
        self.user
    }

    /// Whether the plugin runs as the user of this process, so that nothing
    /// keeps one from the memory and the files of the other.
    pub fn is_of_this_user(&self) -> bool {
        self.user == rustix::process::geteuid().as_raw()
    }

    /// Whether only root, the plugin and the server can put a socket there.
    ///
    /// Every folder from the root down belongs to one of the three, and
    /// nobody else can write in it, but for a folder as `/tmp`, where nobody
    /// can take away what is another's. The folder of the socket is private:
    /// it lets in its owner and its group, and only its owner writes. The
    /// socket is of the plugin and is not for others either. No part of the
    /// path is a symbolic link, so none leads to the folder of somebody
    /// else.
    ///
    /// Nobody else can change the path between this and the connection,
    /// which is what makes looking first worth it.
    fn check(&self) -> Result<(), String> {
        let trusted = [0, self.user, rustix::process::geteuid().as_raw()];
        let mut folders: Vec<&Path> = self.path.ancestors().skip(1).collect();
        folders.reverse();
        let own = folders.len() - 1;
        for (number, folder) in folders.into_iter().enumerate() {
            let what = look(folder)?;
            let wrong = |why: String| Err(format!("{}: {why}", folder.display()));
            if !what.is_dir() {
                return wrong("it is not a folder".to_owned());
            }
            if !trusted.contains(&what.uid()) {
                return wrong(format!(
                    "it belongs to the user {}, who is not root, nor the plugin's, nor the \
                     server's",
                    what.uid()
                ));
            }
            let mode = what.mode();
            if number == own && mode & 0o027 != 0 {
                return wrong(
                    "it must be private: only its owner writes in it, and nobody but its owner \
                     and its group enters it (chmod 750, or 700)"
                        .to_owned(),
                );
            }
            if mode & 0o022 != 0 && mode & 0o1000 == 0 {
                return wrong("others than its owner can write in it".to_owned());
            }
        }
        let what = look(&self.path)?;
        let wrong = |why: String| Err(format!("{}: {why}", self.path.display()));
        if !what.file_type().is_socket() {
            return wrong("it is not a socket".to_owned());
        }
        if what.uid() != self.user {
            return wrong(format!(
                "it belongs to the user {}, and the plugin is of {}",
                what.uid(),
                self.user
            ));
        }
        if what.mode() & 0o007 != 0 {
            return wrong("anybody can connect to it (chmod 660, or 600)".to_owned());
        }
        Ok(())
    }

    /// Connects, once the path has been looked at, and gives nothing to the
    /// other end until the kernel has said who it is.
    pub(crate) async fn connect(&self) -> Result<UnixStream, String> {
        self.check()?;
        self.reach().await
    }

    /// The process that listens at the path, if it is of the user of the
    /// plugin. It is the kernel that says it (`SO_PEERCRED`), of the process
    /// that called `listen`, as it was then.
    async fn reach(&self) -> Result<UnixStream, String> {
        let stream = UnixStream::connect(&self.path)
            .await
            .map_err(|error| format!("{}: {error}", self.path.display()))?;
        let peer = stream
            .peer_cred()
            .map_err(|error| format!("the kernel does not say who is at the other end: {error}"))?;
        if peer.uid() != self.user {
            return Err(format!(
                "a process of the user {} listens at {}, and the plugin is of {}",
                peer.uid(),
                self.path.display(),
                self.user
            ));
        }
        Ok(stream)
    }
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

#[cfg(test)]
pub(crate) mod tests {
    use std::fs::{DirBuilder, Permissions, set_permissions};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;

    use super::*;

    pub(crate) fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    /// A private folder of a test, in `/tmp`: the path of a socket is
    /// short.
    pub(crate) struct Folder(PathBuf);

    impl Folder {
        pub(crate) fn new(name: &str) -> Folder {
            let folder = PathBuf::from(format!("/tmp/kmipkit-{name}-{}", std::process::id()));
            DirBuilder::new().mode(0o700).create(&folder).unwrap();
            Folder(folder)
        }
        /// A socket somebody listens at, for its owner alone.
        pub(crate) fn listener(&self) -> (UnixListener, PathBuf) {
            let path = self.0.join("plugin.sock");
            let listener = UnixListener::bind(&path).unwrap();
            set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
            (listener, path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }

    fn refused(socket: &Socket, why: &str) {
        let said = socket.check().unwrap_err();
        assert!(said.contains(why), "{said}");
    }

    #[test]
    fn only_the_whole_path_of_a_socket_says_where_a_plugin_is() {
        for wrong in [
            "",
            "plugin.sock",
            "./plugin.sock",
            "/",
            "/plugin.sock",
            "/run/../tmp/plugin.sock",
            "@kmipkit/plugin",
            "\0kmipkit/plugin",
            "/run/kmipkit\0/plugin.sock",
            "127.0.0.1:5696",
            "http://127.0.0.1/plugin",
            "tcp:/run/kmipkit/plugin.sock",
        ] {
            assert!(Socket::new(wrong, 990).is_err(), "{wrong:?}");
        }
        let long = format!("/run/{}/plugin.sock", "a".repeat(100));
        assert!(Socket::new(long, 990).is_err());
        let good = "/run/kmipkit-acme/plugin.sock";
        assert_eq!(Socket::new(good, 990).unwrap().path(), Path::new(good));
        for nobody in [0, NOBODY] {
            assert!(Socket::new(good, nobody).is_err());
        }
    }

    #[test]
    fn a_place_others_can_change_is_not_used() {
        let folder = Folder::new("place");
        let (_listener, path) = folder.listener();
        let socket = Socket::new(&path, me()).unwrap();
        assert_eq!(socket.check(), Ok(()));

        // The folder of the socket.
        for mode in [0o701, 0o704, 0o720, 0o770, 0o777, 0o1777] {
            set_permissions(&folder.0, Permissions::from_mode(mode)).unwrap();
            refused(&socket, "it must be private");
        }
        set_permissions(&folder.0, Permissions::from_mode(0o750)).unwrap();
        assert_eq!(socket.check(), Ok(()));
        // The socket.
        set_permissions(&path, Permissions::from_mode(0o666)).unwrap();
        refused(&socket, "anybody can connect");
        set_permissions(&path, Permissions::from_mode(0o660)).unwrap();
        assert_eq!(socket.check(), Ok(()));
        // A folder above.
        let inner = folder.0.join("inner");
        DirBuilder::new().mode(0o700).create(&inner).unwrap();
        let below = Socket::new(inner.join("plugin.sock"), me()).unwrap();
        set_permissions(&folder.0, Permissions::from_mode(0o770)).unwrap();
        refused(&below, "others than its owner can write");
        set_permissions(&folder.0, Permissions::from_mode(0o700)).unwrap();
        refused(&below, "No such file");
        // What is there and is not a socket.
        std::fs::write(inner.join("plugin.sock"), "").unwrap();
        refused(&below, "not a socket");
        let through = Socket::new(path.join("plugin.sock"), me()).unwrap();
        refused(&through, "not a folder");
        // The socket of another user.
        let of_another = Socket::new(&path, me() + 1).unwrap();
        refused(&of_another, "it belongs to the user");
    }

    #[test]
    fn a_symbolic_link_is_not_followed_wherever_it_is() {
        let folder = Folder::new("links");
        let (_listener, path) = folder.listener();
        let other = Folder::new("links-other");
        symlink(&path, other.0.join("plugin.sock")).unwrap();
        symlink(&folder.0, other.0.join("folder")).unwrap();
        for link in ["plugin.sock", "folder/plugin.sock"] {
            let socket = Socket::new(other.0.join(link), me()).unwrap();
            refused(&socket, "a symbolic link");
        }
    }

    /// The path may be right and the process not: what decides is what the
    /// kernel says of who listens. The path is not looked at here: with one
    /// user it would be refused first.
    #[test]
    fn a_process_of_another_user_is_not_the_plugin() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
            .unwrap();
        let folder = Folder::new("peer");
        let (_listener, path) = folder.listener();
        runtime.block_on(async {
            let socket = |user| Socket::new(&path, user).unwrap();
            assert!(socket(me()).reach().await.is_ok());
            let said = socket(me() + 1).reach().await.unwrap_err();
            assert!(said.contains("a process of the user"), "{said}");
        });
    }
}
