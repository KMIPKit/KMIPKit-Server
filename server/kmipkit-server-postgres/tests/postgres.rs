//! What is of PostgreSQL and not of every `Store`: the schema changes, the
//! connection, and what an error says.

use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use kmipkit_server_core::store::{Store, StoreError};
use kmipkit_server_postgres::PgStore;
use kmipkit_server_postgres::testing::{TestCatalogue, client};

/// What must never be read in an error or in a `Debug`.
const PASSWORD: &str = "hunter2-MARK";

/// Keeps every record the libraries log, at every level.
struct Records(Mutex<Vec<String>>);

static RECORDS: Records = Records(Mutex::new(Vec::new()));

impl log::Log for Records {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        let mut records = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        records.push(format!("{} {}", record.target(), record.args()));
    }

    fn flush(&self) {}
}

fn refused(outcome: Result<PgStore, StoreError>) -> StoreError {
    match outcome {
        Err(error) => error,
        Ok(_) => panic!("the catalogue opened"),
    }
}

#[test]
fn the_first_opening_makes_the_tables_and_the_next_changes_nothing() {
    let catalogue = TestCatalogue::new();
    drop(catalogue.open("software").expect("the first opening"));
    let tables = |client: &mut postgres::Client| -> Vec<String> {
        client
            .query(
                "SELECT tablename::text FROM pg_tables WHERE schemaname = current_schema() \
                 ORDER BY tablename",
                &[],
            )
            .expect("the tables")
            .iter()
            .map(|row| row.get(0))
            .collect()
    };
    let mut client = catalogue.client();
    let expected = [
        "attributes",
        "audit",
        "journal",
        "meta",
        "objects",
        "schema_migrations",
    ];
    assert_eq!(tables(&mut client), expected);
    let applied = |client: &mut postgres::Client| -> Vec<(i64, String, String)> {
        client
            .query(
                "SELECT version, name, applied_at::text FROM schema_migrations ORDER BY version",
                &[],
            )
            .expect("the changes")
            .iter()
            .map(|row| (row.get(0), row.get(1), row.get(2)))
            .collect()
    };
    let first = applied(&mut client);
    assert_eq!(first.len(), 1);
    assert_eq!((first[0].0, first[0].1.as_str()), (1, "0001_catalogue"));

    drop(catalogue.open("software").expect("the second opening"));
    assert_eq!(tables(&mut client), expected);
    assert_eq!(applied(&mut client), first);
}

#[test]
fn a_schema_newer_than_the_program_is_refused() {
    let catalogue = TestCatalogue::new();
    drop(catalogue.open("software").expect("the first opening"));
    let mut client = catalogue.client();
    client
        .execute(
            "INSERT INTO schema_migrations (version, name) VALUES (2, '0002_from_the_future')",
            &[],
        )
        .expect("a change this program does not know");
    assert_eq!(
        refused(catalogue.open("software")),
        StoreError::NewerSchema {
            catalogue: 2,
            program: 1
        }
    );
    // And it was not touched.
    let changes: i64 = client
        .query_one("SELECT count(*) FROM schema_migrations", &[])
        .expect("the changes")
        .get(0);
    assert_eq!(changes, 2);
}

#[test]
fn the_name_of_the_schema_never_reaches_a_statement_unchecked() {
    let catalogue = TestCatalogue::new();
    let mut config = catalogue.config().clone();
    config.schema = "x\"; DROP SCHEMA public CASCADE; --".to_owned();
    assert!(matches!(
        refused(PgStore::open(&config, "software")),
        StoreError::Invalid(_)
    ));
}

#[test]
fn the_password_is_in_no_error_and_in_no_log() {
    // From here on, for the whole program of these tests.
    log::set_logger(&RECORDS).expect("the only logger of these tests");
    log::set_max_level(log::LevelFilter::Trace);
    let catalogue = TestCatalogue::new();
    let good = catalogue.config();
    let says_nothing = |what: &str, error: StoreError| {
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("hunter2"), "{what}: {text}");
        }
    };

    // The server refuses the password.
    let mut wrong = good.clone();
    wrong.password = PASSWORD.into();
    assert!(!format!("{wrong:?}").contains("hunter2"));
    let error = refused(PgStore::open(&wrong, "software"));
    assert!(matches!(error, StoreError::Unavailable(_)), "{error}");
    says_nothing("a wrong password", error);

    // Nobody listens there.
    let mut nowhere = wrong.clone();
    nowhere.port = 1;
    nowhere.connect_timeout = Duration::from_secs(2);
    says_nothing(
        "a closed port",
        refused(PgStore::open(&nowhere, "software")),
    );

    // Settings that are refused before connecting.
    let mut bad_schema = wrong.clone();
    bad_schema.schema = "No".to_owned();
    says_nothing(
        "a bad schema",
        refused(PgStore::open(&bad_schema, "software")),
    );
    let mut no_ca = wrong.clone();
    no_ca.ca_file = Some("/nonexistent/ca.pem".into());
    says_nothing(
        "a CA file that is not there",
        refused(PgStore::open(&no_ca, "software")),
    );

    // A text that PostgreSQL refuses, in the middle of a transaction.
    let store = catalogue.open("software").expect("opening");
    let mut transaction = store.begin().expect("begin");
    let error = transaction
        .find_objects("default\0", &[])
        .expect_err("a tenant no text of PostgreSQL holds");
    assert!(matches!(error, StoreError::Invalid(_)), "{error}");
    says_nothing("a failed statement", error);
    drop(transaction);
    store
        .begin()
        .and_then(|transaction| transaction.commit())
        .expect("a transaction with the right password");

    // Nor in what the libraries logged meanwhile, here and in the tests
    // that ran at the same time: not this one, and not the real one.
    let records = RECORDS.0.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(
        records.iter().any(|record| record.contains("FROM objects")),
        "the libraries logged nothing: this test reads nothing"
    );
    for record in records.iter() {
        assert!(!record.contains("hunter2"), "{record}");
        assert!(
            !record.contains(good.password.as_str()),
            "a record has the real password"
        );
    }
}

/// With the PostgreSQL of `scripts/test-postgres.sh`, which has TLS and a
/// certificate for the name `localhost`.
#[test]
fn a_server_that_is_not_local_is_reached_over_tls_and_checked() {
    let catalogue = TestCatalogue::new();
    let mut plain = catalogue.client();
    let tls: String = plain
        .query_one("SELECT current_setting('ssl')", &[])
        .expect("the setting")
        .get(0);
    assert_eq!(
        tls, "on",
        "the PostgreSQL of the tests has no TLS: start it with scripts/test-postgres.sh"
    );
    let encrypted = |client: &mut postgres::Client| -> bool {
        client
            .query_one(
                "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
                &[],
            )
            .expect("the state of the connection")
            .get(0)
    };
    // By its loopback address the server is local, and needs no TLS.
    assert!(!encrypted(&mut plain));

    // By a name it is not local, whatever the name resolves to. Its
    // certificate is signed by nobody the system knows: refused.
    let mut by_name = catalogue.config().clone();
    by_name.host = "localhost".to_owned();
    let error = refused(PgStore::open(&by_name, "software"));
    assert!(
        matches!(&error, StoreError::Unavailable(why) if why.contains("certificate")),
        "{error}"
    );

    // With its certificate as the authority, the connection is made, and
    // is encrypted.
    let certificate: String = plain
        .query_one("SELECT pg_read_file('server.crt')", &[])
        .expect("the certificate of the server")
        .get(0);
    let ca_file = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{}.pem", catalogue.config().schema));
    std::fs::write(&ca_file, certificate).expect("writing the certificate");
    by_name.ca_file = Some(ca_file.clone());
    let store = PgStore::open(&by_name, "software").expect("opening over TLS");
    store
        .begin()
        .and_then(|transaction| transaction.commit())
        .expect("a transaction over TLS");
    assert!(encrypted(
        &mut client(&by_name).expect("connecting over TLS")
    ));

    // The certificate is for the name `localhost` and for nothing else:
    // not for the address, which asks for TLS because it has a CA file.
    by_name.host = "127.0.0.1".to_owned();
    let error = refused(PgStore::open(&by_name, "software"));
    assert!(
        matches!(&error, StoreError::Unavailable(why) if why.contains("certificate")),
        "{error}"
    );
    let _ = std::fs::remove_file(ca_file);
}

/// Ends the connections of the store of this catalogue, as a restart of
/// the database would, and waits until they are gone.
fn end_connections(catalogue: &TestCatalogue) {
    let mut client = catalogue.client();
    let name = format!("kmipkit-server/{}", catalogue.config().schema);
    let others = "FROM pg_stat_activity WHERE application_name = $1 AND pid <> pg_backend_pid()";
    client
        .query(
            &format!("SELECT pg_terminate_backend(pid) {others}"),
            &[&name],
        )
        .expect("ending the connections");
    for _ in 0..100 {
        let left: i64 = client
            .query_one(&format!("SELECT count(*) {others}"), &[&name])
            .expect("counting the connections")
            .get(0);
        if left == 0 {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("the connections did not end");
}

#[test]
fn a_connection_that_died_is_replaced() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("software").expect("opening");
    let works = || {
        store
            .begin()
            .and_then(|transaction| transaction.commit())
            .expect("a transaction on a new connection");
    };

    // While nobody used it.
    end_connections(&catalogue);
    works();

    // In the middle of a transaction: that one fails, saying so and not
    // more, and the next one works.
    let mut transaction = store.begin().expect("begin");
    end_connections(&catalogue);
    let error = transaction
        .find_objects("default", &[])
        .expect_err("the connection is gone");
    assert!(matches!(error, StoreError::Unavailable(_)), "{error}");
    assert_eq!(transaction.commit(), Err(StoreError::Aborted));
    works();
}
