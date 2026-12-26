//! What the plugins of KMIPKit-Server have in common, and write once.
//!
//! - [`signature`]: which signature a request means, its digest, and the
//!   verification, which needs no secret and OpenSSL does (decision 0033).
//! - [`secret`]: a PIN or a password, read from its file.
//! - [`streams`]: long data between two of its pieces.
//!
//! It is for the plugins of this repository, not for those of others: what a
//! plugin needs of us is in `contract/`, and this package may change with no
//! notice.

pub mod secret;
pub mod signature;
pub mod streams;

use kmipkit_plugin::{BackendError, ErrorKind};

fn error(kind: ErrorKind, detail: impl Into<String>) -> BackendError {
    BackendError::new(kind, detail)
}
