//! The core of the server: requests, attributes, states, the journal and the `Store` interface.
//!
//! The [`door`] listens, knows the clients and answers the requests that
//! need nothing else; the [`core`] performs the operations; the [`gate`]
//! is the way to the plugin; and the [`store`] is the catalogue as the
//! core sees it.

pub mod core;
pub mod door;
pub mod gate;
pub mod store;
