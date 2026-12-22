//! The journal, cut in every place it can be cut: what the client is
//! told, what is left, and what the task makes of it.
//!
//! Each test is a row of the table of `docs/journal.md`. The catalogue is
//! a real PostgreSQL (`CONTRIBUTING.md`), behind the store that fails on
//! purpose; the backend is the fake one, behind the backend that fails on
//! purpose. Every test ends with [`Lab::settled`]: when the task has had
//! its passes no row is open, and the keys of the backend are exactly
//! those of the objects of the catalogue. Neither orphan keys nor ghost
//! objects.

use std::sync::Arc;
use std::time::{Duration, Instant};

use kmipkit::Version;
use kmipkit::protocol::Identifier;
use kmipkit::protocol::attributes::Attribute;
use kmipkit::protocol::message::{RequestBatchItem, RequestMessage, ResponseMessage};
use kmipkit::protocol::operations::{
    CreateRequest, CreateResponse, DestroyRequest, Payload, QueryRequest,
};
use kmipkit::spec::{
    CryptographicAlgorithm, CryptographicUsageMask, Enumeration, ObjectType, Operation,
    QueryFunction, ResultReason, ResultStatus, State,
};
use kmipkit::ttlv;
use kmipkit_plugin::{
    Call, Capabilities, Client, Config, Context, ErrorKind, KeyClass, KeyRef, ObjectId, Plugin,
    RequestId, Storage,
};
use kmipkit_plugin_fake::FakePlugin;
use kmipkit_server_core::core::{Core, Settings};
use kmipkit_server_core::door::testing::Desk;
use kmipkit_server_core::door::{Operations, WrittenPermissions};
use kmipkit_server_core::gate::{Cut, Cuts, FailingBackend, Gate};
use kmipkit_server_core::store::{
    FailingStore, JournalEnd, JournalKind, Object, Store, Transaction,
};
use kmipkit_server_postgres::testing::TestCatalogue;

/// A core on a catalogue of its own and a fake backend, both able to fail
/// when told.
struct Lab {
    catalogue: TestCatalogue,
    plugin: FakePlugin,
    settings: Settings,
    store: Arc<FailingStore>,
    cuts: Cuts,
    core: Arc<Core>,
    desk: Desk,
}

/// What a client was answered: the reason of a failure.
type Answer<T> = Result<T, ResultReason>;

impl Lab {
    /// A backend that keeps its keys and labels them.
    fn new() -> Lab {
        Lab::with(FakePlugin::new(), Settings::default())
    }

    /// A backend that declares something else.
    fn declaring(change: impl FnOnce(&mut Capabilities)) -> Lab {
        let mut capabilities = FakePlugin::full_capabilities();
        change(&mut capabilities);
        let plugin = FakePlugin::new().with_capabilities(capabilities);
        Lab::with(plugin, Settings::default())
    }

    fn with(plugin: FakePlugin, settings: Settings) -> Lab {
        let catalogue = TestCatalogue::new();
        let (store, cuts, core, desk) = started(&catalogue, &plugin, &settings);
        Lab {
            catalogue,
            plugin,
            settings,
            store,
            cuts,
            core,
            desk,
        }
    }

    /// The server stops and starts: another core, on the same catalogue
    /// and the same backend. Nothing of the first is left but what they
    /// hold.
    fn restart(&mut self) {
        let (store, cuts, core, desk) = started(&self.catalogue, &self.plugin, &self.settings);
        (self.store, self.cuts, self.core, self.desk) = (store, cuts, core, desk);
    }

    // --- What a client asks ----------------------------------------------------

    fn ask_as(&self, client: &str, request: &RequestMessage) -> ResponseMessage {
        let client = Client::new(client, [7; 32], "CN=a client", "CN=the authority");
        let bytes = ttlv::encode(&request.encode().unwrap()).unwrap();
        let response = self.desk.answer(&client, &bytes);
        ResponseMessage::decode(&ttlv::decode(&response).unwrap()).unwrap()
    }

    /// One item, asked by `client`: the fields of its answer.
    fn one(
        &self,
        client: &str,
        version: Version,
        item: RequestBatchItem,
    ) -> Answer<Vec<ttlv::Ttlv>> {
        let response = self.ask_as(client, &RequestMessage::new(version, vec![item]));
        answer_of(&response, 0)
    }

    fn create_as(&self, client: &str, version: Version) -> Answer<String> {
        let fields = self.one(client, version, create_item(version))?;
        let response = CreateResponse::decode(&fields, version).unwrap();
        assert_eq!(response.object_type, ObjectType::SymmetricKey);
        match response.unique_identifier {
            Identifier::Id(id) => Ok(id),
            other => panic!("not an identifier: {other:?}"),
        }
    }

    fn create(&self) -> Answer<String> {
        self.create_as("lab", Version::V2_1)
    }

    fn destroy_as(&self, client: &str, id: &str) -> Answer<()> {
        let version = Version::V2_1;
        self.one(client, version, destroy_item(version, Some(id)))
            .map(|_| ())
    }

    fn destroy(&self, id: &str) -> Answer<()> {
        self.destroy_as("lab", id)
    }

    // --- What is left ----------------------------------------------------------

    /// The labels of the keys the backend holds.
    fn keys(&self) -> Vec<Option<String>> {
        let backend = self.plugin.open(&Config::new("{}")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let context = Context::new(RequestId([0; 16]), deadline);
        let page = backend.list_keys(&context, None, 1000).unwrap();
        assert!(page.next.is_none());
        let mut labels: Vec<_> = page
            .keys
            .into_iter()
            .map(|key| key.id.map(|id| id.0))
            .collect();
        labels.sort();
        labels
    }

    /// The rows of a query whose columns are all texts.
    fn texts(&self, sql: &str) -> Vec<Vec<Option<String>>> {
        let mut client = self.catalogue.client();
        let rows = client.query(sql, &[]).unwrap();
        rows.iter()
            .map(|row| {
                (0..row.len())
                    .map(|column| row.get::<usize, Option<String>>(column))
                    .collect()
            })
            .collect()
    }

    /// The objects of the catalogue: identifier, state, and whether the
    /// catalogue has a reference to a key.
    fn objects(&self) -> Vec<(String, State, bool)> {
        let sql = "SELECT id, state::text, (key_ref IS NOT NULL)::text FROM objects ORDER BY seq";
        let object = |row: Vec<Option<String>>| {
            let state = row[1].as_ref().unwrap().parse::<u32>().unwrap();
            let state = State::ENTRIES.iter().find(|entry| entry.value == state);
            let has_key = row[2].as_deref() == Some("true");
            (row[0].clone().unwrap(), state.unwrap().item, has_key)
        };
        self.texts(sql).into_iter().map(object).collect()
    }

    /// The rows of the journal, the oldest first: kind, phase, and the
    /// last note.
    fn rows(&self) -> Vec<(String, String, String)> {
        let sql = "SELECT kind, phase, coalesce(last_error, '') FROM journal ORDER BY seq";
        let row = |row: Vec<Option<String>>| {
            let mut texts = row.into_iter().map(Option::unwrap);
            (
                texts.next().unwrap(),
                texts.next().unwrap(),
                texts.next().unwrap(),
            )
        };
        self.texts(sql).into_iter().map(row).collect()
    }

    /// The phase of each row of the journal.
    fn phases(&self) -> Vec<String> {
        self.rows().into_iter().map(|(_, phase, _)| phase).collect()
    }

    /// The audit trail: client, operation, whether it names an object,
    /// and the outcome.
    fn audit(&self) -> Vec<(String, String, bool, String)> {
        let sql = "SELECT coalesce(client, '-'), operation, (object_id IS NOT NULL)::text, \
                   coalesce(outcome, '-') FROM audit ORDER BY seq";
        let line = |row: Vec<Option<String>>| {
            let texts: Vec<String> = row.into_iter().map(Option::unwrap).collect();
            let object = texts[2] == "true";
            (texts[0].clone(), texts[1].clone(), object, texts[3].clone())
        };
        self.texts(sql).into_iter().map(line).collect()
    }

    /// Time passes for the open rows of the journal.
    fn later(&self, seconds: u32) {
        let sql = format!(
            "UPDATE journal SET due_at = due_at - interval '{seconds} seconds', \
             opened_at = opened_at - interval '{seconds} seconds' WHERE phase = 'open'"
        );
        self.catalogue.client().batch_execute(&sql).unwrap();
    }

    /// One pass of the task, when the rows that are open have come due.
    fn pass(&self) {
        self.later(120);
        self.core.pass();
    }

    /// The end of every test: the catalogue and the backend are back, the
    /// task has all the passes and the time it wants, and then no row is
    /// open and the keys of the backend are those of the objects.
    fn settled(&self) {
        self.store.fail_at(0);
        self.store.away(false);
        for _ in 0..4 {
            self.later(1000);
            self.core.pass();
        }
        assert!(
            !self.phases().contains(&"open".to_owned()),
            "{:?}",
            self.rows()
        );
        let mut of_objects: Vec<_> = self
            .objects()
            .into_iter()
            .filter(|(_, _, has_key)| *has_key)
            .map(|(id, _, _)| Some(id))
            .collect();
        of_objects.sort();
        assert_eq!(
            self.keys(),
            of_objects,
            "the keys of the backend, and of the objects"
        );
        for (id, state, has_key) in self.objects() {
            let gone = matches!(state, State::Destroyed | State::DestroyedCompromised);
            assert_eq!(has_key, !gone, "{id} is {state:?}");
        }
    }
}

fn started(
    catalogue: &TestCatalogue,
    plugin: &FakePlugin,
    settings: &Settings,
) -> (Arc<FailingStore>, Cuts, Arc<Core>, Desk) {
    let store = Arc::new(FailingStore::new(Box::new(catalogue.open("fake").unwrap())));
    let backend = plugin.open(&Config::new("{}")).unwrap();
    let (backend, cuts) = FailingBackend::new(backend);
    let shared: Box<dyn Store> = Box::new(Arc::clone(&store));
    let core = Arc::new(Core::new(
        shared,
        Gate::new(Box::new(backend)),
        settings.clone(),
    ));
    let mut permissions = WrittenPermissions::default();
    let all: Vec<Operation> = Operation::ENTRIES.iter().map(|entry| entry.item).collect();
    permissions.allow("lab", all.clone());
    permissions.allow("other", all);
    permissions.allow("reader", vec![Operation::Query]);
    let desk = Desk::new(Box::new(permissions), Box::new(Arc::clone(&core)));
    (store, cuts, core, desk)
}

fn create_item(version: Version) -> RequestBatchItem {
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    create_with(
        version,
        vec![
            Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into()),
            Attribute::CryptographicLength(256),
            Attribute::CryptographicUsageMask(usage),
        ],
    )
}

fn create_with(version: Version, attributes: Vec<Attribute>) -> RequestBatchItem {
    let request = CreateRequest {
        object_type: ObjectType::SymmetricKey.into(),
        attributes,
        protection_storage_masks: None,
    };
    RequestBatchItem::new(Operation::Create, request.encode(version).unwrap())
}

fn destroy_item(version: Version, id: Option<&str>) -> RequestBatchItem {
    let request = DestroyRequest {
        unique_identifier: id.map(|id| Identifier::Id(id.to_owned())),
    };
    RequestBatchItem::new(Operation::Destroy, request.encode(version).unwrap())
}

fn answer_of(response: &ResponseMessage, item: usize) -> Answer<Vec<ttlv::Ttlv>> {
    let item = &response.batch_items[item];
    if item.result_status == ResultStatus::Success {
        return Ok(item.payload.clone().unwrap_or_default());
    }
    Err(item
        .result_reason
        .and_then(|reason| reason.known())
        .unwrap())
}

fn open(phases: &[String]) -> usize {
    phases.iter().filter(|phase| *phase == "open").count()
}

// --- When nothing fails --------------------------------------------------------

#[test]
fn create_and_destroy_leave_a_destroyed_object_and_no_key_in_every_version() {
    let lab = Lab::new();
    for version in Version::ALL {
        let id = lab.create_as("lab", version).unwrap();
        assert_eq!(lab.keys(), [Some(id.clone())]);
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id.clone(), State::PreActive, true)
        );

        let fields = lab
            .one("lab", version, destroy_item(version, Some(&id)))
            .unwrap();
        assert_eq!(fields.len(), 1);
        assert!(lab.keys().is_empty());
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id, State::Destroyed, false)
        );
    }
    assert_eq!(lab.phases(), ["done"; 6]);
    // The intention and the result of each, and nothing else.
    let line = |operation: &str, outcome: &str| {
        (
            "lab".to_owned(),
            operation.to_owned(),
            true,
            outcome.to_owned(),
        )
    };
    let of_one = [
        line("Create", "-"),
        line("Create", "success"),
        line("Destroy", "-"),
        line("Destroy", "success"),
    ];
    assert_eq!(
        lab.audit(),
        [of_one.clone(), of_one.clone(), of_one].concat()
    );
    lab.settled();
}

#[test]
fn what_is_created_is_what_the_catalogue_says() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    let sql = "SELECT name, number_key::text FROM attributes ORDER BY position";
    let kept: Vec<_> = lab
        .texts(sql)
        .into_iter()
        .map(|row| (row[0].clone(), row[1].clone()))
        .collect();
    let attribute = |name: &str, number: u32| (Some(name.to_owned()), Some(number.to_string()));
    assert_eq!(
        kept,
        [
            attribute(
                "Cryptographic Algorithm",
                CryptographicAlgorithm::Aes.value()
            ),
            attribute("Cryptographic Length", 256),
            attribute("Cryptographic Usage Mask", 12),
        ]
    );
    let sql = "SELECT owner, key_class, tenant FROM objects";
    let text = |text: &str| Some(text.to_owned());
    assert_eq!(
        lab.texts(sql),
        [[text("lab"), text("symmetric"), text("default")]]
    );
    assert_eq!(lab.keys(), [Some(id)]);
    lab.settled();
}

#[test]
fn destroy_without_an_identifier_takes_the_object_the_batch_left() {
    let lab = Lab::new();
    for version in [Version::V2_0, Version::V2_1] {
        let items = vec![create_item(version), destroy_item(version, None)];
        let mut request = RequestMessage::new(version, items);
        for (number, item) in request.batch_items.iter_mut().enumerate() {
            item.unique_batch_item_id = Some(vec![number as u8]);
        }
        let response = lab.ask_as("lab", &request);
        answer_of(&response, 0).unwrap();
        answer_of(&response, 1).unwrap();
        assert!(lab.keys().is_empty());
    }
    // With nothing before it there is no object to take.
    let alone = lab.one("lab", Version::V2_1, destroy_item(Version::V2_1, None));
    assert_eq!(alone.unwrap_err(), ResultReason::InvalidField);
    lab.settled();
}

#[test]
fn create_refuses_what_it_would_not_keep() {
    let lab = Lab::new();
    let version = Version::V2_1;
    let aes = Attribute::CryptographicAlgorithm(CryptographicAlgorithm::Aes.into());
    let usage = Attribute::CryptographicUsageMask(CryptographicUsageMask::ENCRYPT);
    let length = Attribute::CryptographicLength(256);
    let all = || vec![aes.clone(), length.clone(), usage.clone()];
    let refused = |attributes: Vec<Attribute>| {
        lab.one("lab", version, create_with(version, attributes))
            .unwrap_err()
    };
    assert_eq!(
        refused(vec![aes.clone(), usage.clone()]),
        ResultReason::InvalidField
    );
    assert_eq!(
        refused([all(), vec![length.clone()]].concat()),
        ResultReason::AttributeSingleValued
    );
    let sensitive = [all(), vec![Attribute::Sensitive(true)]].concat();
    assert_eq!(refused(sensitive), ResultReason::UnsupportedAttribute);
    let no_bits = vec![
        aes.clone(),
        Attribute::CryptographicLength(0),
        usage.clone(),
    ];
    assert_eq!(refused(no_bits), ResultReason::InvalidAttributeValue);

    let request = CreateRequest {
        object_type: ObjectType::SecretData.into(),
        attributes: all(),
        protection_storage_masks: None,
    };
    let item = RequestBatchItem::new(Operation::Create, request.encode(version).unwrap());
    assert_eq!(
        lab.one("lab", version, item).unwrap_err(),
        ResultReason::InvalidObjectType
    );

    // What the backend does not make is its own answer, and a clear one.
    let odd = vec![aes, Attribute::CryptographicLength(200), usage];
    assert!(lab.one("lab", version, create_with(version, odd)).is_err());

    // Nothing was made, and each refusal has its line.
    assert!(lab.keys().is_empty() && lab.objects().is_empty());
    assert_eq!(open(&lab.phases()), 0);
    let refusals = lab
        .audit()
        .iter()
        .filter(|line| line.3.starts_with("failed: "))
        .count();
    assert_eq!(refusals, 6);
    lab.settled();
}

#[test]
fn a_response_that_would_not_fit_is_refused_before_anything_is_made() {
    let lab = Lab::new();
    let version = Version::V2_1;
    let mut request = RequestMessage::new(version, vec![create_item(version)]);
    request.header.maximum_response_size = Some(150);
    let response = lab.ask_as("lab", &request);
    assert_eq!(
        answer_of(&response, 0).unwrap_err(),
        ResultReason::ResponseTooLarge
    );
    assert!(lab.keys().is_empty() && lab.objects().is_empty() && lab.rows().is_empty());

    let id = lab.create().unwrap();
    let mut request = RequestMessage::new(version, vec![destroy_item(version, Some(&id))]);
    request.header.maximum_response_size = Some(150);
    let response = lab.ask_as("lab", &request);
    assert_eq!(
        answer_of(&response, 0).unwrap_err(),
        ResultReason::ResponseTooLarge
    );
    assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
    lab.settled();
}

// --- Create: each place it can be cut ------------------------------------------

/// The writes of a creation: the row and the line of the intention (1, 2)
/// and their commit (3); the object, the line of the result and the end of
/// the row (4, 5, 6) and their commit (7).
const INTENTION: std::ops::RangeInclusive<u64> = 1..=3;
const RESULT: std::ops::RangeInclusive<u64> = 4..=7;

#[test]
fn create_when_the_intention_is_not_saved_the_backend_is_not_called() {
    let lab = Lab::new();
    for write in INTENTION {
        lab.store.fail_at(write);
        assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
        assert!(lab.keys().is_empty() && lab.objects().is_empty() && lab.rows().is_empty());
    }
    lab.settled();
}

#[test]
fn create_when_the_commit_of_the_intention_is_cut_half_way() {
    let lab = Lab::new();
    // Saved, and the answer lost: the catalogue is read again, the row is
    // there, and the creation goes on.
    lab.store.lose_the_answer_at(3);
    let id = lab.create().unwrap();
    assert_eq!(lab.keys(), [Some(id)]);
    assert_eq!(lab.phases(), ["done"]);

    // Saved, and the catalogue gone: nobody knows. The backend is not
    // called, and the row that was left is ended by the task, which looks
    // for a key for as long as it is told before it says there is none.
    lab.store.lose_the_answer_at(3);
    lab.store.and_go_away();
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    lab.store.away(false);
    assert_eq!(lab.keys().len(), 1);
    assert_eq!(lab.phases(), ["done", "open"]);
    lab.pass();
    assert_eq!(lab.phases(), ["done", "open"], "it keeps looking");
    lab.later(400);
    lab.core.pass();
    assert_eq!(lab.phases(), ["done", "failed"]);
    assert_eq!(lab.keys().len(), 1);
    lab.settled();
}

#[test]
fn create_when_the_backend_says_no_the_row_is_ended_at_once() {
    let lab = Lab::new();
    let refusals = [
        (
            ErrorKind::Unavailable,
            ResultReason::ProtectionStorageUnavailable,
        ),
        (ErrorKind::Denied, ResultReason::PermissionDenied),
        (ErrorKind::NoSpace, ResultReason::ServerLimitExceeded),
    ];
    for (kind, reason) in refusals {
        lab.cuts.next("create_key", Cut::Refused(kind));
        assert_eq!(lab.create().unwrap_err(), reason);
    }
    assert_eq!(lab.phases(), ["failed"; 3]);
    assert!(lab.keys().is_empty() && lab.objects().is_empty());
    let last = lab.audit().pop().unwrap();
    assert_eq!(last.3, "failed: ServerLimitExceeded");
    // The detail of the backend is in the journal, for the operator.
    assert!(lab.rows()[0].2.contains("refused on purpose"));
    lab.settled();
}

#[test]
fn create_when_the_object_is_not_saved_the_key_is_destroyed_at_once() {
    let lab = Lab::new();
    for write in RESULT {
        lab.store.fail_at(write);
        assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
        // Before any pass of the task.
        assert!(lab.keys().is_empty(), "write {write}");
        assert!(lab.objects().is_empty());
        assert_eq!(lab.phases().last().unwrap(), "undone");
    }
    let outcomes: Vec<_> = lab.audit().into_iter().map(|line| line.3).collect();
    assert_eq!(outcomes[..2], ["-", "failed: undone"]);
    lab.settled();
}

#[test]
fn create_when_the_object_is_not_saved_and_the_key_cannot_be_destroyed_the_task_does_it() {
    let mut lab = Lab::new();
    lab.store.fail_at(*RESULT.start());
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.keys().len(), 1);
    assert!(lab.objects().is_empty());
    assert_eq!(lab.phases(), ["open"]);

    // And the server falls before it can: the one that starts finds the
    // row, looks for the key by its label, and destroys it.
    lab.restart();
    lab.pass();
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["undone"]);
    lab.settled();
}

#[test]
fn create_when_the_commit_of_the_object_is_cut_half_way() {
    let lab = Lab::new();
    // Saved, and the answer lost: read again, it is there. Success.
    lab.store.lose_the_answer_at(*RESULT.end());
    let first = lab.create().unwrap();
    assert_eq!(lab.objects(), [(first.clone(), State::PreActive, true)]);

    // Saved, and the catalogue gone: nobody knows, so the key is not
    // touched. The client is told it failed, and the object is whole: a
    // success whose answer never arrived.
    lab.store.lose_the_answer_at(*RESULT.end());
    lab.store.and_go_away();
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.keys().len(), 2);
    lab.store.away(false);
    assert_eq!(lab.objects().len(), 2);
    assert_eq!(lab.phases(), ["done", "done"]);

    // Not saved, and the catalogue gone: nobody knows either, the key is
    // not touched, and the task undoes the creation when it can.
    lab.store.fail_at(*RESULT.end());
    lab.store.and_go_away();
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.keys().len(), 3);
    lab.store.away(false);
    assert_eq!(lab.phases(), ["done", "done", "open"]);
    lab.pass();
    assert_eq!(lab.phases(), ["done", "done", "undone"]);
    assert_eq!(lab.keys().len(), 2);
    lab.settled();
}

#[test]
fn create_when_the_catalogue_goes_while_the_key_is_undone() {
    let lab = Lab::new();
    // The object is not saved, the key is destroyed, and the end of the
    // row cannot be written: the task finds nothing to undo.
    lab.store.fail_at(*RESULT.start());
    lab.store.and_go_away();
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    lab.store.away(false);
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["open"]);
    lab.settled();
    assert_eq!(lab.phases(), ["failed"]);
}

#[test]
fn create_when_nobody_knows_what_the_backend_did() {
    let lab = Lab::new();
    let unknown = ResultReason::ProtectionStorageUnavailable;

    // It made the key, and its answer was lost: found by its label, and
    // destroyed.
    lab.cuts.next("create_key", Cut::AnswerLost);
    assert_eq!(lab.create().unwrap_err(), unknown);
    assert_eq!(lab.keys().len(), 1);
    assert_eq!(lab.phases(), ["open"]);
    lab.pass();
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["undone"]);

    // The plugin fell half way.
    lab.cuts.next("create_key", Cut::Panic);
    assert_eq!(lab.create().unwrap_err(), unknown);
    // It made nothing. An empty answer proves nothing at once: the row
    // stays open while the task looks, and is ended when the time is up.
    lab.cuts.next("create_key", Cut::RequestLost);
    assert_eq!(lab.create().unwrap_err(), unknown);
    lab.pass();
    lab.pass();
    assert_eq!(lab.phases(), ["undone", "open", "open"]);
    lab.later(400);
    lab.core.pass();
    assert_eq!(lab.phases(), ["undone", "failed", "failed"]);
    assert!(lab.rows()[2].2.contains("no key with its label appeared"));

    let outcomes: Vec<_> = lab
        .audit()
        .into_iter()
        .map(|line| (line.0, line.3))
        .collect();
    let line = |client: &str, outcome: &str| (client.to_owned(), outcome.to_owned());
    assert_eq!(
        outcomes[..3],
        [
            line("lab", "-"),
            line("lab", "unknown: left to the journal"),
            line(
                "-",
                "failed: undone: the key the backend made was destroyed"
            ),
        ]
    );
    lab.settled();
}

#[test]
fn create_that_arrives_after_the_plugin_gave_up_is_found_later_and_undone() {
    let lab = Lab::new();
    lab.cuts
        .next("create_key", Cut::Late(Duration::from_millis(400)));
    let reason = lab.create().unwrap_err();
    assert_eq!(reason, ResultReason::ProtectionStorageUnavailable);
    // Looked for at once, there is no key. That is not the answer.
    lab.pass();
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["open"]);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(lab.keys().len(), 1);
    lab.pass();
    assert!(lab.keys().is_empty());
    assert_eq!(lab.phases(), ["undone"]);
    lab.settled();
}

#[test]
fn create_is_never_repeated_by_the_journal() {
    let lab = Lab::new();
    lab.cuts.next("create_key", Cut::RequestLost);
    lab.create().unwrap_err();
    // A creation by the journal would be cut here, and would take it.
    lab.cuts.next("create_key", Cut::Panic);
    lab.settled();
    assert!(lab.keys().is_empty());
    lab.create().unwrap_err();
    lab.settled();
}

#[test]
fn create_with_a_label_the_backend_already_has_is_not_a_clear_no() {
    let lab = Lab::new();
    lab.cuts
        .next("create_key", Cut::Refused(ErrorKind::AlreadyExists));
    assert_eq!(lab.create().unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.phases(), ["open"]);
    lab.settled();
}

#[test]
fn the_task_destroys_no_key_that_a_request_of_another_node_saves_meanwhile() {
    let lab = Lab::new();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    let id = lab.keys()[0].clone().unwrap();

    // The task finds the key, and the backend takes its time to say so.
    lab.cuts
        .next("find_key", Cut::Slow(Duration::from_millis(500)));
    lab.later(120);
    std::thread::scope(|scope| {
        scope.spawn(|| lab.core.pass());
        std::thread::sleep(Duration::from_millis(200));
        // Meanwhile the request that opened the row, alive in another node
        // of the server and answered at last, saves its object.
        let object = Object {
            id: ObjectId(id.clone()),
            object_type: ObjectType::SymmetricKey.into(),
            state: State::PreActive.into(),
            owner: "lab".to_owned(),
            key: Some(KeyRef(vec![1])),
            class: Some(KeyClass::Symmetric),
            format: None,
            public: None,
            attributes: Vec::new(),
        };
        let mut transaction = lab.store.begin().unwrap();
        let row = transaction.journal_open_on("default", &object.id).unwrap();
        transaction.insert_object("default", &object).unwrap();
        transaction
            .journal_close("default", row.unwrap().id, JournalEnd::Done, None)
            .unwrap();
        transaction.commit().unwrap();
    });
    // The key the catalogue has come to know is still there.
    assert_eq!(lab.keys(), [Some(id.clone())]);
    assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
    lab.settled();
}

/// What the core relies on to know what became of a commit that was cut
/// half way: a write on a row of the journal is answered only when every
/// transaction in flight that wrote that row is over. Reading would answer
/// at once, and too early.
#[test]
fn a_write_on_a_row_of_the_journal_waits_for_the_transaction_that_has_it() {
    let catalogue = TestCatalogue::new();
    let store = catalogue.open("fake").unwrap();
    let (hour, wait) = (Duration::from_secs(3600), Duration::from_millis(400));
    // The second transaction asks, and says what it was answered and when.
    let second = |ask: &(dyn Fn(&mut dyn Transaction) -> bool + Sync), first: &mut dyn FnMut()| {
        std::thread::scope(|scope| {
            let asking = scope.spawn(|| {
                let asked = Instant::now();
                let answer = ask(&mut *store.begin().unwrap());
                (answer, asked.elapsed())
            });
            std::thread::sleep(wait);
            first();
            let (answer, waited) = asking.join().unwrap();
            assert!(waited >= wait - Duration::from_millis(50), "{waited:?}");
            answer
        })
    };

    for saved in [false, true] {
        // A row that is being opened: the intention of an operation.
        let object = ObjectId(format!("object-{saved}"));
        let mut first = Some(store.begin().unwrap());
        let opening = first.as_mut().unwrap();
        let row = opening
            .journal_open("default", &object, JournalKind::Create, hour)
            .unwrap();
        let opened = second(
            &|second| {
                let kind = JournalKind::Create;
                second.journal_open("default", &object, kind, hour).is_ok()
            },
            &mut || match first.take() {
                Some(first) if saved => first.commit().unwrap(),
                _ => {}
            },
        );
        assert_eq!(
            opened, !saved,
            "a second row opens only if the first was not saved"
        );
        if !saved {
            continue;
        }

        // A row that is being ended: the result of an operation.
        for saved in [false, true] {
            let mut first = Some(store.begin().unwrap());
            let ending = first.as_mut().unwrap();
            ending
                .journal_close("default", row, JournalEnd::Done, None)
                .unwrap();
            let still_open = second(
                &|second| {
                    second
                        .journal_retry("default", row, "waiting", hour)
                        .is_ok()
                },
                &mut || match first.take() {
                    Some(first) if saved => first.commit().unwrap(),
                    _ => {}
                },
            );
            assert_eq!(
                still_open, !saved,
                "the row is open only if its end was not saved"
            );
        }
    }
}

// --- Create: the three kinds of plugin -----------------------------------------

#[test]
fn a_backend_that_keeps_its_keys_in_the_reference_leaves_nothing_to_undo() {
    let lab = Lab::declaring(|capabilities| capabilities.storage = Storage::InReference);
    lab.cuts.next("create_key", Cut::RequestLost);
    lab.create().unwrap_err();
    // The backend is not asked: a look for the key would be cut here.
    lab.cuts.next("find_key", Cut::Panic);
    lab.pass();
    let rows = lab.rows();
    assert_eq!(rows[0].1, "failed");
    assert!(rows[0].2.contains("nothing to undo"), "{rows:?}");
}

/// A backend that keeps its keys and cannot find one by its label.
fn without_labels() -> Lab {
    Lab::declaring(|capabilities| {
        capabilities.labels = false;
        capabilities
            .supports
            .retain(|support| support.call != Call::FindKey);
    })
}

#[test]
fn a_backend_without_labels_undoes_with_the_reference_in_hand() {
    let lab = without_labels();
    for write in RESULT {
        lab.store.fail_at(write);
        lab.create().unwrap_err();
        assert!(lab.keys().is_empty(), "write {write}");
    }
    assert_eq!(lab.phases(), ["undone"; 4]);
    let id = lab.create().unwrap();
    lab.destroy(&id).unwrap();
    assert!(lab.keys().is_empty());
}

#[test]
fn a_backend_without_labels_may_keep_an_orphan_and_the_journal_says_so() {
    let lab = without_labels();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();
    lab.pass();
    // The one case this server cannot repair: the key is there, nothing
    // can find it, and the row says it for whoever reads the report.
    assert_eq!(lab.keys(), [None]);
    assert!(lab.objects().is_empty());
    let rows = lab.rows();
    assert_eq!(rows[0].1, "failed");
    assert!(rows[0].2.starts_with("ORPHAN POSSIBLE"), "{rows:?}");
}

// --- Destroy: each place it can be cut -----------------------------------------

#[test]
fn destroy_when_the_intention_is_not_saved_nothing_changes() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    for write in INTENTION {
        lab.store.fail_at(write);
        assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
        assert_eq!(lab.objects(), [(id.clone(), State::PreActive, true)]);
        assert_eq!(lab.keys(), [Some(id.clone())]);
        assert_eq!(lab.phases(), ["done"]);
    }
    lab.store.fail_at(0);
    lab.destroy(&id).unwrap();
    lab.settled();
}

#[test]
fn destroy_when_the_commit_of_the_intention_is_cut_half_way_is_finished() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.store.lose_the_answer_at(3);
    lab.store.and_go_away();
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
    lab.store.away(false);
    // The row was saved: the client asked, and the key ends up destroyed.
    assert_eq!(lab.phases(), ["done", "open"]);
    lab.pass();
    assert_eq!(lab.objects(), [(id, State::Destroyed, false)]);
    assert!(lab.keys().is_empty());
    lab.settled();
}

#[test]
fn destroy_when_the_backend_says_no_nothing_is_left_to_do() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
    assert_eq!(lab.phases(), ["done", "failed"]);
    assert_eq!(lab.objects(), [(id.clone(), State::PreActive, true)]);
    // Not queued: it is the client that asks again.
    lab.settled();
    assert_eq!(lab.keys(), [Some(id.clone())]);
    lab.destroy(&id).unwrap();
    lab.settled();
}

#[test]
fn destroy_when_the_catalogue_does_not_save_it_is_finished_by_the_task() {
    let lab = Lab::new();
    for write in RESULT {
        let id = lab.create().unwrap();
        lab.store.fail_at(write);
        assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
        // The backend has no key, and the catalogue says it has.
        assert!(lab.keys().is_empty(), "write {write}");
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id.clone(), State::PreActive, true)
        );
        // Repeating the destruction is not an error.
        lab.pass();
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id.clone(), State::Destroyed, false)
        );
        assert_eq!(lab.phases().last().unwrap(), "done");
        assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::ObjectDestroyed);
    }
    let last = lab.audit().into_iter().rfind(|line| line.0 == "-").unwrap();
    assert_eq!(last.1, "journal: Destroy");
    assert_eq!(last.3, "success: finished by the journal");
    lab.settled();
}

#[test]
fn destroy_when_the_commit_is_cut_half_way() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.store.lose_the_answer_at(*RESULT.end());
    lab.destroy(&id).unwrap();
    assert_eq!(lab.objects(), [(id, State::Destroyed, false)]);

    let id = lab.create().unwrap();
    lab.store.lose_the_answer_at(*RESULT.end());
    lab.store.and_go_away();
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
    lab.store.away(false);
    assert_eq!(lab.objects()[1], (id, State::Destroyed, false));
    lab.settled();
}

#[test]
fn destroy_when_nobody_knows_what_the_backend_did_is_finished() {
    let lab = Lab::new();
    for cut in [Cut::AnswerLost, Cut::RequestLost, Cut::Panic] {
        let id = lab.create().unwrap();
        lab.cuts.next("destroy_key", cut);
        assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id.clone(), State::PreActive, true)
        );
        assert_eq!(lab.phases().last().unwrap(), "open");
        // The client was told it failed. It asked to destroy, and the key
        // ends up destroyed.
        lab.pass();
        assert_eq!(
            lab.objects().last().unwrap(),
            &(id, State::Destroyed, false)
        );
        assert!(lab.keys().is_empty());
    }
    lab.settled();
}

#[test]
fn destroy_that_the_backend_refuses_for_good_is_ended_by_the_task() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    lab.cuts.next("destroy_key", Cut::RequestLost);
    lab.destroy(&id).unwrap_err();
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Unavailable));
    lab.pass();
    assert_eq!(
        lab.phases(),
        ["done", "open"],
        "it may be another answer later"
    );
    lab.cuts
        .next("destroy_key", Cut::Refused(ErrorKind::Denied));
    lab.pass();
    assert_eq!(lab.phases(), ["done", "failed"]);
    assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
    lab.settled();
}

// --- Destroy: what the client may do ---------------------------------------------

#[test]
fn destroy_is_for_an_object_that_is_not_in_use() {
    let lab = Lab::new();
    let set = |id: &str, state: State| {
        let sql = format!(
            "UPDATE objects SET state = {} WHERE id = '{id}'",
            state.value()
        );
        lab.catalogue.client().batch_execute(&sql).unwrap();
    };
    let id = lab.create().unwrap();
    set(&id, State::Active);
    assert_eq!(
        lab.destroy(&id).unwrap_err(),
        ResultReason::WrongKeyLifecycleState
    );
    assert_eq!(lab.keys(), [Some(id.clone())]);
    set(&id, State::Deactivated);
    lab.destroy(&id).unwrap();
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::ObjectDestroyed);

    let id = lab.create().unwrap();
    set(&id, State::Compromised);
    lab.destroy(&id).unwrap();
    assert_eq!(lab.objects()[1], (id, State::DestroyedCompromised, false));
    assert!(
        lab.audit()
            .iter()
            .any(|line| line.3 == "failed: WrongKeyLifecycleState")
    );
    lab.settled();
}

#[test]
fn an_object_of_another_client_is_an_object_that_is_not_there() {
    let lab = Lab::new();
    let id = lab.create().unwrap();
    let of_another = lab.destroy_as("other", &id).unwrap_err();
    let of_nobody = lab
        .destroy("11111111-2222-4333-8444-555555555555")
        .unwrap_err();
    assert_eq!(of_another, ResultReason::ObjectNotFound);
    assert_eq!(of_another, of_nobody);
    assert_eq!(lab.objects(), [(id, State::PreActive, true)]);
    assert_eq!(lab.phases(), ["done"]);
    let refused: Vec<_> = lab
        .audit()
        .into_iter()
        .filter(|line| line.3 != "success")
        .collect();
    assert_eq!(refused.last().unwrap().3, "failed: ObjectNotFound");
    lab.settled();
}

#[test]
fn an_object_with_an_operation_open_makes_the_others_wait_and_then_fail() {
    let settings = Settings {
        call_timeout: Duration::from_millis(400),
        ..Settings::default()
    };
    let lab = Lab::with(FakePlugin::new(), settings);
    let id = lab.create().unwrap();
    let object = ObjectId(id.clone());

    // Another node of the server has it.
    let mut transaction = lab.store.begin().unwrap();
    let hour = Duration::from_secs(3600);
    let row = transaction
        .journal_open("default", &object, JournalKind::Destroy, hour)
        .unwrap();
    transaction.commit().unwrap();

    let asked = Instant::now();
    assert_eq!(lab.destroy(&id).unwrap_err(), ResultReason::GeneralFailure);
    assert!(asked.elapsed() >= Duration::from_millis(400));
    assert_eq!(lab.keys(), [Some(id.clone())]);

    // It ends while the request waits: the request goes on.
    std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(100));
            let mut transaction = lab.store.begin().unwrap();
            let failed = JournalEnd::Failed;
            transaction
                .journal_close("default", row, failed, None)
                .unwrap();
            transaction.commit().unwrap();
        });
        lab.destroy(&id).unwrap();
    });
    lab.settled();
}

// --- The backend, and the audit trail ----------------------------------------------

#[test]
fn a_backend_that_is_down_is_not_called_until_the_journal_has_had_its_pass() {
    let lab = Lab::new();
    lab.cuts.next("create_key", Cut::AnswerLost);
    lab.create().unwrap_err();

    lab.cuts.next("health", Cut::RequestLost);
    lab.later(120);
    lab.core.pass();
    assert!(!lab.core.gate().is_open());
    // Nothing is settled against a backend that says it is down.
    assert_eq!(lab.phases(), ["open"]);
    let reason = lab.create().unwrap_err();
    assert_eq!(reason, ResultReason::ProtectionStorageUnavailable);
    assert_eq!(lab.phases(), ["open", "failed"]);
    assert_eq!(lab.keys().len(), 1, "it was not called");

    // It is back: what it left is settled, and then it is used again.
    lab.core.pass();
    assert!(lab.core.gate().is_open());
    assert_eq!(lab.phases(), ["undone", "failed"]);
    lab.create().unwrap();
    lab.settled();
}

#[test]
fn what_the_door_answers_itself_has_its_line_too() {
    let lab = Lab::new();
    let version = Version::V2_1;
    let query = || {
        let request = QueryRequest {
            query_functions: vec![QueryFunction::QueryOperations.into()],
            ..QueryRequest::default()
        };
        RequestBatchItem::new(Operation::Query, request.encode(version).unwrap())
    };
    lab.one("reader", version, query()).unwrap();
    let denied = lab
        .one("reader", version, create_item(version))
        .unwrap_err();
    assert_eq!(denied, ResultReason::PermissionDenied);
    let line = |operation: &str, outcome: &str| {
        (
            "reader".to_owned(),
            operation.to_owned(),
            false,
            outcome.to_owned(),
        )
    };
    assert_eq!(
        lab.audit(),
        [
            line("Query", "success"),
            line("Create", "failed: PermissionDenied"),
        ]
    );

    // What cannot be audited is refused.
    lab.store.away(true);
    let unaudited = lab.one("reader", version, query()).unwrap_err();
    assert_eq!(unaudited, ResultReason::GeneralFailure);
    lab.store.away(false);
    assert_eq!(lab.audit().len(), 2);
    lab.settled();
}

#[test]
fn query_offers_what_the_backend_declares() {
    let offered = |lab: &Lab| lab.core.list().to_vec();
    assert_eq!(
        offered(&Lab::new()),
        [Operation::Create, Operation::Destroy]
    );
    let cannot_create = Lab::declaring(|capabilities| {
        capabilities
            .supports
            .retain(|support| support.call != Call::CreateKey);
    });
    assert_eq!(offered(&cannot_create), [Operation::Destroy]);
    let later = Lab::declaring(|capabilities| {
        capabilities.destroy = kmipkit_plugin::DestroyKind::Scheduled;
    });
    assert_eq!(offered(&later), [Operation::Create]);
}
