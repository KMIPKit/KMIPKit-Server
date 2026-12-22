//! The core of the server: requests, attributes, states, the journal and the `Store` interface.
//!
//! For now it has the [`door`], which listens, knows the clients and
//! answers the requests that need nothing else, and the [`store`], the
//! catalogue as the core sees it. The rest of the core arrives in later
//! pull requests.

pub mod core;
pub mod door;
pub mod gate;
pub mod store;
