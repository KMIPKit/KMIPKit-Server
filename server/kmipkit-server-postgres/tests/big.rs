//! A search in a big catalogue: how long each kind takes with a million
//! objects (docs/decisions/0021-locate-a-search-in-the-catalogue.md has
//! the numbers of the day it was decided).
//!
//! It is not run with the others: it fills the catalogue for a minute and
//! takes two gigabytes of the database.
//!
//! ```text
//! cargo test -p kmipkit-server-postgres --test big -- --ignored --nocapture
//! ```
//!
//! `KMIPKIT_SERVER_TEST_BIG` is how many objects, a million without it.

use std::time::{Duration, Instant};

use kmipkit::spec::{Enumeration, ObjectType, State, Tag};
use kmipkit_server_core::store::{Condition, Match, Search, StateAt, Store};
use kmipkit_server_postgres::testing::TestCatalogue;

/// Up to how many objects a search is counted: one more than the default
/// of the server.
const COUNTED: u32 = 10_001;

/// The mask of an object, and its algorithm, by its number.
const MASK: &str = "CASE WHEN i % 50 = 0 THEN 3 ELSE 12 END";
const ALGORITHM: &str = "CASE WHEN i % 1000 = 5 THEN 2 ELSE 3 END";

/// The time of the catalogue: half of its Activation Dates have come.
fn now(objects: i64) -> i64 {
    objects / 2
}

/// Objects numbered from 1, three of four of `alice` and the others of
/// `bob`, each with seven attributes: a name of its own, a group of a
/// thousand, its Activation Date, which is its number, a mask, another
/// date, a comment and an algorithm, which is the same for all but one in
/// a thousand. One in a hundred thousand is a certificate; seven in ten
/// are Pre-Active, two Active and one Destroyed, and one in two hundred
/// and fifty thousand Compromised.
fn fill(catalogue: &TestCatalogue, objects: i64) {
    let number = |state: State| i64::from(state.value());
    let mut client = catalogue.client();
    let filled = client.execute(
        &format!(
            "INSERT INTO objects (tenant, id, object_type, state, owner, activation_date, \
            usage_mask) \
         SELECT 'default', 'big-' || i, \
            CASE WHEN i % 100000 = 7 THEN $2::bigint ELSE $3::bigint END, \
            CASE WHEN i % 250000 = 1 THEN $4::bigint WHEN i % 10 < 7 THEN $5::bigint \
                WHEN i % 10 < 9 THEN $6::bigint ELSE $7::bigint END, \
            CASE WHEN i % 4 = 0 THEN 'bob' ELSE 'alice' END, i, {MASK} \
         FROM generate_series(1, $1::bigint) AS i"
        ),
        &[
            &objects,
            &i64::from(ObjectType::Certificate.value()),
            &i64::from(ObjectType::SymmetricKey.value()),
            &number(State::Compromised),
            &number(State::PreActive),
            &number(State::Active),
            &number(State::Destroyed),
        ],
    );
    assert_eq!(filled.unwrap(), objects as u64);
    for (position, name, text, number) in [
        (0_i64, "Name", "'key-' || i", "NULL"),
        (1, "x:group", "'group-' || (i % 1000)", "NULL"),
        (2, Tag::ActivationDate.name(), "NULL", "i"),
        (3, "Cryptographic Usage Mask", "NULL", MASK),
        (4, "Initial Date", "NULL", "i"),
        (5, "Comment", "NULL", "NULL"),
        (6, "Cryptographic Algorithm", "NULL", ALGORITHM),
    ] {
        // The two columns are texts of this file, not values of anybody.
        let statement = format!(
            "INSERT INTO attributes (tenant, object_id, position, name, value, text_key, \
                number_key) \
             SELECT 'default', 'big-' || i, $2::bigint, $3::text, convert_to('value ' || i, 'UTF8'), {text}, \
                {number} \
             FROM generate_series(1, $1::bigint) AS i"
        );
        client
            .execute(&statement, &[&objects, &position, &name])
            .unwrap();
    }
    client
        .batch_execute("ANALYZE objects; ANALYZE attributes")
        .unwrap();
}

#[test]
#[ignore = "fills a catalogue with a million objects: see the top of the file"]
fn a_search_in_a_big_catalogue() {
    let objects: i64 = match std::env::var("KMIPKIT_SERVER_TEST_BIG") {
        Ok(objects) => objects.parse().expect("a number of objects"),
        Err(_) => 1_000_000,
    };
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("big").unwrap();
    let begun = Instant::now();
    fill(&catalogue, objects);
    println!(
        "{objects} objects, {} rows of attributes: filled in {:.0?}",
        objects * 7,
        begun.elapsed()
    );

    let alice = |change: &dyn Fn(&mut Search)| {
        let mut search = Search {
            owners: vec!["alice".to_owned()],
            limit: 1000,
            ..Search::default()
        };
        change(&mut search);
        search
    };
    let by = |name: &str, matches: Match| Condition {
        name: name.to_owned(),
        matches,
    };
    let state = |state| StateAt {
        state,
        now: now(objects),
        protect_stop: true,
    };
    let last = objects - 1 - (objects - 1) % 4 + 1; // Of alice: not a multiple of four.
    let searches: Vec<(&str, Search, Option<usize>)> = vec![
        (
            "by a name one object has",
            alice(&|s| s.conditions = vec![by("Name", Match::Text(format!("key-{last}")))]),
            Some(1),
        ),
        (
            "by a name nobody has",
            alice(&|s| s.conditions = vec![by("Name", Match::Text("nobody".to_owned()))]),
            Some(0),
        ),
        (
            "by the name of an object of another",
            alice(&|s| s.conditions = vec![by("Name", Match::Text("key-4".to_owned()))]),
            Some(0),
        ),
        (
            "by a vendor attribute a thousand have",
            alice(&|s| s.conditions = vec![by("x:group", Match::Text("group-7".to_owned()))]),
            None,
        ),
        (
            "with no attribute, the first page",
            alice(&|_| ()),
            Some(1000),
        ),
        (
            "with no attribute, after a hundred thousand",
            alice(&|s| s.offset = 100_000),
            None,
        ),
        (
            "on-line objects alone, the first page",
            alice(&|s| {
                s.left_in = Some(vec![State::PreActive, State::Active, State::Compromised]);
            }),
            Some(1000),
        ),
        (
            "by the state Active, which most are in",
            alice(&|s| s.state_at = Some(state(State::Active))),
            Some(1000),
        ),
        (
            "by the state Pre-Active, which a date ends",
            alice(&|s| s.state_at = Some(state(State::PreActive))),
            Some(1000),
        ),
        (
            "by the state Compromised, which four are in",
            alice(&|s| s.state_at = Some(state(State::Compromised))),
            None,
        ),
        (
            "by a type few objects are of",
            alice(&|s| s.object_type = Some(ObjectType::Certificate.into())),
            None,
        ),
        (
            "by a range of dates with a hundred objects",
            alice(&|s| {
                let (from, to) = (objects / 3, objects / 3 + 99);
                s.conditions = vec![by(Tag::ActivationDate.name(), Match::Between(from, to))];
            }),
            None,
        ),
        (
            "by a mask one object in fifty has",
            alice(&|s| s.usage = Some(3)),
            Some(1000),
        ),
        (
            "by a mask nobody has",
            alice(&|s| s.usage = Some(16)),
            Some(0),
        ),
        (
            "by the algorithm nearly all have",
            alice(&|s| s.conditions = vec![by("Cryptographic Algorithm", Match::Number(3))]),
            Some(1000),
        ),
        (
            "by the algorithm one in a thousand has",
            alice(&|s| s.conditions = vec![by("Cryptographic Algorithm", Match::Number(2))]),
            None,
        ),
        (
            "by that algorithm and the mask most have",
            alice(&|s| {
                s.conditions = vec![by("Cryptographic Algorithm", Match::Number(3))];
                s.usage = Some(4);
            }),
            Some(1000),
        ),
        (
            "by that algorithm, in a group of a thousand",
            alice(&|s| {
                s.conditions = vec![
                    by("Cryptographic Algorithm", Match::Number(3)),
                    by("x:group", Match::Text("group-7".to_owned())),
                ];
            }),
            None,
        ),
        (
            "by a name and a type together",
            alice(&|s| {
                s.conditions = vec![by("Name", Match::Text(format!("key-{last}")))];
                s.object_type = Some(ObjectType::SymmetricKey.into());
            }),
            Some(1),
        ),
    ];
    println!(
        "{:<48} {:>7} {:>10} {:>10} {:>10}",
        "a search", "found", "first", "again", "counted"
    );
    for (what, search, expected) in searches {
        let timed = |work: &dyn Fn() -> usize| -> (usize, Duration) {
            let begun = Instant::now();
            (work(), begun.elapsed())
        };
        let find = || {
            let mut transaction = store.begin().unwrap();
            transaction.find_objects("default", &search).unwrap().len()
        };
        let count = || {
            let mut transaction = store.begin().unwrap();
            transaction
                .count_objects("default", &search, COUNTED)
                .unwrap() as usize
        };
        let (found, first) = timed(&find);
        let (_, again) = timed(&find);
        let (counted, counting) = timed(&count);
        println!(
            "{what:<48} {found:>7} {first:>10.1?} {again:>10.1?} {counting:>10.1?} ({counted})"
        );
        if let Some(expected) = expected {
            assert_eq!(found, expected, "{what}");
        }
        assert!(found <= 1000 && counted <= COUNTED as usize);
    }
}
