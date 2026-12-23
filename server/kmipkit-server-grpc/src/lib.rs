//! The core's side of a plugin that runs in a process of its own: a
//! [`Plugin`] and its [`Backend`] that pass each call over a Unix socket,
//! as the messages of `kmipkit-plugin-grpc`.
//!
//! The core sees a plugin like any other. What this adds is what a process
//! apart needs, and nothing of the contract: who may be at the other end
//! ([`Socket`]), a greeting on every connection, a deadline that is kept
//! whatever the plugin does, a size and a cost for every message, and what
//! happens when the plugin is gone (`remote`). Decision 0030 has the
//! reasons, and `docs/configuration.md` what the operator writes.
//!
//! ```no_run
//! use std::time::Duration;
//!
//! use kmipkit_plugin::{Config, Plugin};
//! use kmipkit_server_grpc::{PluginProcess, Socket};
//!
//! let socket = Socket::new("/run/kmipkit-acme/plugin.sock", 990)?;
//! let plugin = PluginProcess::find(socket, Duration::from_secs(30))?;
//! assert_eq!(plugin.info().name, "acme");
//! let backend = plugin.open(&Config::new("{}"))?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # The threads
//!
//! The core is synchronous (decision 0003), and `tokio` stays in here. One
//! thread moves the bytes. A call waits, and is written and read, in the
//! thread that makes it.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kmipkit_plugin::{
    Backend, BackendError, Config, ContractVersion, ErrorKind, Plugin, PluginInfo, checked,
};
use kmipkit_plugin_grpc::{SPOKEN, agree, proto};
use tokio::runtime::Runtime;

use crate::channel::{Connection, Failed};
use crate::remote::Remote;

mod channel;
mod remote;
mod socket;
#[cfg(feature = "testing")]
pub mod testing;

pub use socket::Socket;

/// A plugin that runs in a process of its own, and was there when it was
/// looked for.
pub struct PluginProcess {
    end: End,
    info: PluginInfo,
}

/// The other end: what a new connection needs.
#[derive(Clone)]
struct End {
    socket: Socket,
    /// How long opening the backend, and closing it, may take.
    timeout: Duration,
    runtime: Arc<Runtime>,
}

impl PluginProcess {
    /// Connects to the plugin and greets it, to know who it is. `timeout`
    /// is how long that may take, and then opening its backend.
    ///
    /// Fails with [`Unavailable`](ErrorKind::Unavailable) if nobody is
    /// there, or somebody else, or a plugin that speaks another contract.
    pub fn find(socket: Socket, timeout: Duration) -> Result<PluginProcess, BackendError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("plugin")
            .enable_io()
            .enable_time()
            .build()
            .map_err(|error| unavailable(format!("the thread of the plugin: {error}")))?;
        let end = End {
            socket,
            timeout,
            runtime: Arc::new(runtime),
        };
        let (_, info, _) = end.greet(0, Instant::now() + timeout)?;
        Ok(PluginProcess { end, info })
    }
}

impl Plugin for PluginProcess {
    /// What the plugin said when it was found.
    fn info(&self) -> PluginInfo {
        self.info.clone()
    }

    /// Opens the backend, on a connection of its own.
    fn open(&self, config: &Config) -> Result<Box<dyn Backend>, BackendError> {
        let remote = Remote::open(self.end.clone(), self.info.name.clone(), config.clone())?;
        Ok(checked(Box::new(remote)))
    }
}

impl End {
    /// A new connection with a plugin that speaks our contract, who it is,
    /// and the version of the contract the two speak.
    fn greet(
        &self,
        number: u64,
        deadline: Instant,
    ) -> Result<(Connection, PluginInfo, ContractVersion), BackendError> {
        let connected = self.runtime.block_on(async {
            let connection = Connection::new(&self.socket, number);
            let connected = tokio::time::timeout_at(deadline.into(), connection).await;
            connected.unwrap_or_else(|_| Err("no connection before the deadline".to_owned()))
        });
        let connection = connected.map_err(unavailable)?;
        let request = proto::GreetRequest::new().map_err(|error| unavailable(error.to_string()))?;
        let answer = connection.call(
            "/kmipkit.plugin.Plugin/Greet",
            request,
            kmipkit_plugin_grpc::largest_message(0),
            deadline,
        );
        let answer: proto::GreetReply = self.runtime.block_on(answer).map_err(|failed| {
            let (Failed::NotSent(why) | Failed::NoAnswer(why)) = failed;
            unavailable(format!("it does not answer the greeting: {why}"))
        })?;
        let mut info = answer
            .read()
            .map_err(|error| unavailable(format!("its greeting cannot be read: {error}")))?;
        let contract = agree(&SPOKEN, &info.contract)
            .map_err(|error| unavailable(line(&error.to_string())))?;
        for text in [&mut info.name, &mut info.vendor, &mut info.version] {
            *text = line(text);
        }
        Ok((connection, info, contract))
    }
}

/// The backend cannot be reached, and nothing changed in it.
fn unavailable(why: impl Into<String>) -> BackendError {
    BackendError::new(ErrorKind::Unavailable, why)
}

/// A text the other end wrote, for one line of the log: it cannot begin
/// another, nor fill the disk.
fn line(text: &str) -> String {
    let printed = |c: char| if c.is_control() { ' ' } else { c };
    text.chars().take(500).map(printed).collect()
}
