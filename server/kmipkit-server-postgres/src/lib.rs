//! The catalogue of the server on PostgreSQL: `Store` and its schema changes.
//!
//! [`PgStore`] implements the interface of the core,
//! `kmipkit_server_core::store`, and nothing outside this package writes
//! SQL. `docs/catalogue.md` describes the tables, the settings and how to
//! run the tests, which need a PostgreSQL.
//!
//! The package writes no log. What it has to say is in the errors it
//! answers, and no error holds the password, a reference of a key or a
//! value of a row.

mod chain;
mod config;
mod schema;
mod sql;
mod store;
#[cfg(feature = "testing")]
pub mod testing;

pub use config::PostgresConfig;
pub use store::PgStore;
