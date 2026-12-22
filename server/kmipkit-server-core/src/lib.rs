//! The core of the server: requests, attributes, states, the journal and the `Store` interface.
//!
//! For now it has the [`store`]: the catalogue as the core sees it. The rest
//! of the core arrives in later pull requests.

pub mod store;
