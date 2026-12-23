//! The executable, as an operator runs it: the configuration file it
//! takes and refuses, what it says when it starts, and how it stops.

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use kmipkit::protocol::attributes::WithAttributes;
use kmipkit::spec::{CryptographicAlgorithm, CryptographicUsageMask, QueryFunction, ResultReason};
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};
use kmipkit_server_core::door::testing::{Authority, Identity};
use kmipkit_server_core::store::StoreError;
use kmipkit_server_postgres::testing::TestCatalogue;

/// The password of the catalogue in these tests: what no output may hold.
const SECRET: &str = "a-secret-of-the-catalogue";

/// A folder with everything a configuration file names, each test its
/// own.
struct Folder {
    path: PathBuf,
    authority: Authority,
    lab: Identity,
}

impl Folder {
    fn new() -> Folder {
        static NUMBER: AtomicUsize = AtomicUsize::new(0);
        let number = NUMBER.fetch_add(1, Ordering::SeqCst);
        let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("server-{}-{number}", std::process::id()));
        std::fs::create_dir_all(path.join("clients")).unwrap();
        let authority = Authority::new("the authority");
        std::fs::write(path.join("clients-ca.pem"), authority.pem()).unwrap();
        authority.issue("the server").write(&path, "server");
        let lab = authority.issue("lab");
        let app = authority.issue("app");
        std::fs::write(path.join("clients/app.pem"), app.certificate_pem()).unwrap();
        let folder = Folder {
            path,
            authority,
            lab,
        };
        folder.write("catalogue-password", &format!("{SECRET}\n"), 0o600);
        folder
    }

    fn write(&self, name: &str, text: &str, mode: u32) {
        let path = self.path.join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A configuration the server starts with: [`configuration`] with
    /// this catalogue, which is there, and a master key made by the
    /// command of the server.
    ///
    /// [`configuration`]: Folder::configuration
    fn served(&self, catalogue: &TestCatalogue) -> String {
        let at = catalogue.config();
        self.write(
            "catalogue-password",
            &format!("{}\n", at.password.as_str()),
            0o600,
        );
        let made = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"))
            .arg("create-master-key")
            .arg(self.path.join("master-1.key"))
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        let nowhere = "  host: 127.0.0.1\n  port: 1\n  database: kmipkit\n  user: kmipkit\n";
        let there = format!(
            "  host: {}\n  port: {}\n  database: {}\n  user: {}\n  schema: {}\n",
            at.host, at.port, at.database, at.user, at.schema
        );
        let configuration = self.configuration();
        assert!(configuration.contains(nowhere));
        configuration.replace(nowhere, &there)
    }

    /// Starts the server and reads what it says until it listens: the
    /// server, the rest of what it will say, what it said, and its port.
    fn start(&self, configuration: &str) -> (Running, BufReader<ChildStderr>, String, u16) {
        let mut server = self.command("run", configuration);
        let mut server = Running(server.stderr(Stdio::piped()).spawn().unwrap());
        let mut said = BufReader::new(server.0.stderr.take().unwrap());
        let mut log = String::new();
        let port = loop {
            let mut line = String::new();
            assert_ne!(said.read_line(&mut line).unwrap(), 0, "it ended: {log}");
            log.push_str(&line);
            if let Some((_, address)) = line.split_once("listening on 127.0.0.1:") {
                break address.trim().parse::<u16>().unwrap();
            }
        };
        (server, said, log, port)
    }

    /// A configuration that is valid: the client `lab`, enrolled by its
    /// fingerprint, a catalogue nobody listens at, and the software plugin
    /// with a master key that is not made.
    fn configuration(&self) -> String {
        format!(
            "listen:
  address: 127.0.0.1:0
  certificate_file: server.pem
  key_file: server.key
  client_ca_file: clients-ca.pem
clients:
  - name: lab
    certificate_sha256: {}
    operations: {OPERATIONS}
catalogue:
  host: 127.0.0.1
  port: 1
  database: kmipkit
  user: kmipkit
  password_file: catalogue-password
plugin:
  name: software
  settings:
    master_keys:
      - number: 1
        file: master-1.key
    seal_with: 1
log_level: trace
",
            self.lab.fingerprint()
        )
    }

    fn command(&self, command: &str, configuration: &str) -> Command {
        self.write("server.yaml", configuration, 0o644);
        let mut server = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        server.arg(command).arg(self.path.join("server.yaml"));
        server
    }

    /// What `validate` says of a configuration: nothing if it is valid.
    fn validate(&self, configuration: &str) -> Option<String> {
        let output = self.command("validate", configuration).output().unwrap();
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(!said.contains(SECRET), "{said}");
        match output.status.code() {
            Some(0) => None,
            Some(1) => Some(said),
            code => panic!("{code:?}: {said}"),
        }
    }

    /// The error of a configuration that is not valid, which names `key`.
    fn refused(&self, configuration: &str, key: &str) -> String {
        let error = self.validate(configuration).expect("it is not valid");
        assert!(error.contains(key), "{error}");
        error
    }
}

/// A server of a test. A test that fails before it stops its server does
/// not leave it running: it is killed here.
struct Running(Child);

impl Running {
    fn id(&self) -> u32 {
        self.0.id()
    }

    fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.0.wait()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        // One that has ended already is not there to kill.
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.path).ok();
    }
}

/// What the client of the tests may ask for: every operation the server
/// performs.
const OPERATIONS: &str = "[DiscoverVersions, Query, Interop, Log, Create, Register, Get, \
    GetAttributes, GetAttributeList, AddAttribute, ModifyAttribute, SetAttribute, \
    AdjustAttribute, DeleteAttribute, Check, Locate, Activate, Revoke, Destroy, Obliterate]";

/// The example of `docs/configuration.md`, as it is written there.
fn example() -> String {
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/configuration.md");
    let page = std::fs::read_to_string(page).unwrap();
    let (_, rest) = page.split_once("```yaml\n").unwrap();
    rest.split_once("```").unwrap().0.to_owned()
}

#[test]
fn the_example_of_the_documentation_is_valid_and_complete() {
    let folder = Folder::new();
    let example = example();
    assert_eq!(folder.validate(&example), None);
    assert_eq!(folder.validate(&folder.configuration()), None);
    // Every setting is in it: the tables of the page name no other.
    let page = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/configuration.md");
    let page = std::fs::read_to_string(page).unwrap();
    for row in page.lines().filter(|line| line.starts_with("| `")) {
        let setting = row.split('`').nth(1).unwrap();
        assert!(example.contains(&format!("{setting}:")), "{setting}");
    }
}

#[test]
fn a_key_that_is_not_a_setting_is_an_error_wherever_it_is() {
    let folder = Folder::new();
    let valid = folder.configuration();
    for (after, key, named) in [
        ("log_level: trace\n", "colour: blue\n", "colour"),
        (
            "  address: 127.0.0.1:0\n",
            "  adress: 0.0.0.0:1\n",
            "listen.adress",
        ),
        ("  - name: lab\n", "    admin: true\n", "clients[0].admin"),
        (
            "  port: 1\n",
            "  password: in the file\n",
            "catalogue.password",
        ),
    ] {
        let configuration = valid.replace(after, &format!("{after}{key}"));
        folder.refused(&configuration, &format!("{named}: is not a setting"));
    }
    let limits = format!("{valid}limits:\n  max_conections: 3\n");
    folder.refused(&limits, "limits.max_conections: is not a setting");
    // And what YAML allows that the file does not.
    folder.refused(&format!("{valid}log_level: info\n"), "written twice");
    folder.refused(&format!("{valid}---\nlog_level: info\n"), "second document");
    let anchored = valid.replace("user: kmipkit", "user: &name kmipkit");
    folder.refused(&anchored, "anchors, aliases and tags");
    folder.refused("", "empty");
    folder.refused("- a list\n", "must be a map");
    folder.refused("listen: [", "line");
}

#[test]
fn what_a_setting_cannot_be_is_an_error_that_names_it() {
    let folder = Folder::new();
    let valid = folder.configuration();
    for (limit, most) in [
        ("max_connections", None),
        ("max_connections_per_client", None),
        ("max_request_bytes", Some("4294967296")),
        ("max_batch_items", None),
        ("max_depth", Some("129")),
        ("handshake_timeout_seconds", Some("86401")),
        ("idle_timeout_seconds", None),
        ("shutdown_timeout_seconds", None),
    ] {
        assert_eq!(
            folder.validate(&format!("{valid}limits:\n  {limit}: 7\n")),
            None
        );
        for wrong in ["0", "-1", "1.5", "many", "\"7\"", "[7]"]
            .into_iter()
            .chain(most)
        {
            let configuration = format!("{valid}limits:\n  {limit}: {wrong}\n");
            folder.refused(
                &configuration,
                &format!("limits.{limit}: must be a whole number"),
            );
        }
    }
    let without = |line: &str| valid.replace(line, "");
    folder.refused(
        &without("  address: 127.0.0.1:0\n"),
        "listen.address: is missing",
    );
    folder.refused(
        &without("  database: kmipkit\n"),
        "catalogue.database: is missing",
    );
    folder.refused(&valid.replace("trace", "loud"), "log_level");
    folder.refused(
        &valid.replace("server.key", "no-such.key"),
        "listen.key_file",
    );
    folder.refused(
        &valid.replace("clients-ca.pem", "none.pem"),
        "listen.client_ca_file",
    );

    // The clients.
    let client = |lines: &str| {
        let fingerprint = format!("    certificate_sha256: {}\n", folder.lab.fingerprint());
        valid.replace(&fingerprint, lines)
    };
    folder.refused(&client(""), "clients[0].name: give certificate_sha256 or");
    folder.refused(
        &client("    certificate_sha256: ABCD\n"),
        "64 hexadecimal digits",
    );
    let fingerprint = folder.lab.fingerprint();
    let both = format!(
        "    certificate_sha256: {fingerprint}\n    issuer_and_subject_of: clients/app.pem\n"
    );
    folder.refused(
        &client(&both),
        "clients[0].name: give certificate_sha256 or",
    );
    assert_eq!(
        folder.validate(&client("    issuer_and_subject_of: clients/app.pem\n")),
        None
    );
    let missing = client("    issuer_and_subject_of: clients/none.pem\n");
    folder.refused(&missing, "clients[0].issuer_and_subject_of");
    // A certificate that no authority of the listener signed.
    let stranger = Authority::new("a stranger").issue("app");
    std::fs::write(
        folder.path.join("clients/stranger.pem"),
        stranger.certificate_pem(),
    )
    .unwrap();
    let unsigned = client("    issuer_and_subject_of: clients/stranger.pem\n");
    folder.refused(&unsigned, "no authority of the listener signed it");
    folder.refused(
        &valid.replace("Query,", "Querry,"),
        "clients[0].operations: not an operation",
    );
    let twice = valid.replace(
        "catalogue:",
        "  - name: lab\n    certificate_sha256: AB\ncatalogue:",
    );
    folder.refused(&twice, "clients[1]");
    let again = format!("  - name: other\n    certificate_sha256: {fingerprint}\ncatalogue:");
    folder.refused(&valid.replace("catalogue:", &again), "written twice");
}

#[test]
fn a_file_with_a_secret_that_others_can_open_is_refused() {
    let folder = Folder::new();
    let valid = folder.configuration();
    for mode in [0o640, 0o604, 0o620, 0o644, 0o666] {
        folder.write("catalogue-password", SECRET, mode);
        let error = folder.refused(&valid, "catalogue.password_file: others than its owner");
        assert!(error.contains("chmod 600"));
    }
    folder.write("catalogue-password", SECRET, 0o400);
    assert_eq!(folder.validate(&valid), None);

    let key = std::fs::read_to_string(folder.path.join("server.key")).unwrap();
    for mode in [0o640, 0o604, 0o644] {
        folder.write("server.key", &key, mode);
        folder.refused(&valid, "listen.key_file: others than its owner");
    }
    folder.write("server.key", &key, 0o600);
    assert_eq!(folder.validate(&valid), None);
}

#[test]
fn a_secret_is_in_no_error() {
    // `validate` and `refused` look for the secret in everything said.
    let folder = Folder::new();
    let valid = folder.configuration();
    // A file of the password that is not one line.
    for text in [
        format!("{SECRET}\n{SECRET}\n"),
        String::new(),
        "\n".to_owned(),
    ] {
        folder.write("catalogue-password", &text, 0o600);
        folder.refused(&valid, "catalogue.password_file: it must hold one line");
    }
    folder.write("catalogue-password", SECRET, 0o600);
    // The password where it does not go: the error names the key and does
    // not quote what is in it.
    for (line, wrong) in [
        ("  port: 1\n", format!("  port: {SECRET}\n")),
        ("  port: 1\n", format!("  port: 1\n  schema: [{SECRET}]\n")),
        (
            "  user: kmipkit\n",
            format!("  user: {{password: {SECRET}}}\n"),
        ),
        ("log_level: trace\n", format!("log_level: {SECRET}\n")),
        (
            "  address: 127.0.0.1:0\n",
            format!("  address:\n    - {SECRET}\n"),
        ),
    ] {
        assert!(folder.validate(&valid.replace(line, &wrong)).is_some());
    }
}

/// A connection of the client `lab`.
fn connect(folder: &Folder, port: u16) -> Client {
    let tls = TlsConfig::new()
        .ca_pem(folder.authority.pem())
        .identity_pem(folder.lab.certificate_pem(), folder.lab.key_pem());
    let client = Client::builder("127.0.0.1").port(port).tls(tls);
    client.connect().unwrap()
}

fn tell_to_stop(server: &Running) {
    let kill = Command::new("kill")
        .arg("-TERM")
        .arg(server.id().to_string())
        .status();
    assert!(kill.unwrap().success());
}

/// Tells the server to stop, and reads the rest of what it says.
fn stop(mut server: Running, mut said: BufReader<ChildStderr>, log: &mut String) {
    tell_to_stop(&server);
    said.read_to_string(log).unwrap();
    assert!(server.wait().unwrap().success(), "{log}");
}

#[test]
fn the_server_says_it_is_not_for_production_serves_and_stops_when_told() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let (server, said, mut log, port) = folder.start(&folder.served(&catalogue));

    let mut client = connect(&folder, port);
    let answer = client
        .query([QueryFunction::QueryOperations])
        .send()
        .unwrap();
    // Its own four, the two of the plugin and the fourteen of the
    // catalogue.
    assert_eq!(answer.operations.len(), 20);
    client
        .log("a line\nERROR and a second, forged")
        .send()
        .unwrap();
    // An operation that is not written for the client is denied.
    let refused = |result| match result {
        Err(Error::Server { reason, .. }) => reason.and_then(|reason| reason.known()),
        _ => panic!("it was not refused"),
    };
    let not_written = client.rng_retrieve(16).send();
    assert_eq!(
        refused(not_written.map(drop)),
        Some(ResultReason::PermissionDenied)
    );

    // Told to stop with a connection open, it ends, and well.
    stop(server, said, &mut log);

    assert!(
        log.starts_with("KMIPKit-Server is NOT FOR PRODUCTION"),
        "{log}"
    );
    assert!(log.contains("the plugin software is open"), "{log}");
    assert!(log.contains("stopped"), "{log}");
    // What the client asked to log is there, on one line of the server's.
    assert!(
        log.contains(r#"log of "lab": "a line\nERROR and a second, forged""#),
        "{log}"
    );
    assert!(!log.lines().any(|line| line.starts_with("ERROR")), "{log}");
    // With the log at its most, the secret is not in it.
    assert!(!log.contains(&*catalogue.config().password), "{log}");
}

#[test]
fn a_key_is_created_and_destroyed_and_the_catalogue_says_so_after_a_restart() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    let (server, said, mut log, port) = folder.start(&configuration);
    let usage = CryptographicUsageMask::ENCRYPT | CryptographicUsageMask::DECRYPT;
    let create = |client: &mut Client| {
        let key = client.create_symmetric_key(CryptographicAlgorithm::Aes, 256);
        let created = key.cryptographic_usage_mask(usage).send().unwrap();
        created.unique_identifier
    };
    let mut client = connect(&folder, port);
    let (first, second) = (create(&mut client), create(&mut client));
    assert_ne!(first, second);
    client.destroy(first.clone()).send().unwrap();
    stop(server, said, &mut log);

    // Another run of the server, on the same catalogue and the same
    // master key: what the first left is there.
    let (server, said, mut again, port) = folder.start(&configuration);
    let mut client = connect(&folder, port);
    let gone = client.destroy(first).send();
    let reason = |error| match error {
        Error::Server { reason, .. } => reason.and_then(|reason| reason.known()),
        other => panic!("{other}"),
    };
    assert_eq!(
        gone.map(drop).map_err(reason),
        Err(Some(ResultReason::ObjectDestroyed))
    );
    client.destroy(second).send().unwrap();
    stop(server, said, &mut again);
    log.push_str(&again);

    let mut sql = catalogue.client();
    let mut count = |query: &str| -> i64 { sql.query_one(query, &[]).unwrap().get(0) };
    assert_eq!(count("SELECT count(*) FROM objects WHERE state = 5"), 2);
    assert_eq!(
        count("SELECT count(*) FROM objects WHERE key_ref IS NOT NULL"),
        0
    );
    assert_eq!(
        count("SELECT count(*) FROM journal WHERE phase <> 'done'"),
        0
    );
    // The audit trail of the two runs: two lines for each operation that
    // changed something, and one for each of the others.
    let lines = "SELECT string_agg(operation || ' ' || coalesce(outcome, '-'), ', ' ORDER BY seq) \
                 FROM audit WHERE client = 'lab'";
    let audit: String = sql.query_one(lines, &[]).unwrap().get(0);
    let create = "Create -, Create success";
    let destroy = "Destroy -, Destroy success";
    let found = "Discover Versions success";
    assert_eq!(
        audit,
        format!(
            "{found}, {create}, {create}, {destroy}, {found}, Destroy failed: ObjectDestroyed, \
             {destroy}"
        )
    );
    let mut count = |query: &str| -> i64 { sql.query_one(query, &[]).unwrap().get(0) };
    assert_eq!(
        count("SELECT count(*) FROM meta WHERE plugin = 'software'"),
        1
    );

    // Neither the password of the catalogue nor the master key is in what
    // the server said, with the log at its most.
    let master = std::fs::read_to_string(folder.path.join("master-1.key")).unwrap();
    assert!(!log.contains(master.trim()), "{log}");
    assert!(!log.contains(&*catalogue.config().password), "{log}");
    assert!(!log.lines().any(|line| line.starts_with("ERROR")), "{log}");
}

/// The OASIS cases the server passes, of the profiles of KMIP 2.0, 2.1 and
/// 3.0, played by `kmipkit-oasis-player` against the server with the
/// software plugin: the Baseline Server but what registers a private key
/// (BL-M-7, 9, 11 and 13) and what undoes a batch (BL-M-2); the twelve
/// formats of a symmetric key, SKFF-M; and its life, SKLC-M.
///
/// A name that ends in `{}` is played in each version, and another in its
/// own. **SKFF-M-9-30 is not here**: it expects the answer of *Get
/// Attribute List* in one order and SKFF-M-10-30, 11 and 12 in another,
/// the player compares in order, and the server answers the order of the
/// three (decision 0022).
///
/// The player and the cases are of the repository of KMIPKit, and neither
/// is copied here: `KMIPKIT_OASIS_PLAYER` is the program, built there, and
/// `KMIPKIT_OASIS_CASES` its folder `tests/vectors/oasis`. The job `oasis`
/// of the continuous integration sets both (`CONTRIBUTING.md`).
const CASES: [&str; 25] = [
    "BL-M-1-{}",
    "BL-M-3-{}",
    "BL-M-4-{}",
    "BL-M-5-{}",
    "BL-M-6-{}",
    "BL-M-8-{}",
    "BL-M-10-{}",
    "BL-M-12-{}",
    "BL-M-14-30",
    "SKFF-M-1-{}",
    "SKFF-M-2-{}",
    "SKFF-M-3-{}",
    "SKFF-M-4-{}",
    "SKFF-M-5-{}",
    "SKFF-M-6-{}",
    "SKFF-M-7-{}",
    "SKFF-M-8-{}",
    "SKFF-M-9-20",
    "SKFF-M-9-21",
    "SKFF-M-10-{}",
    "SKFF-M-11-{}",
    "SKFF-M-12-{}",
    "SKLC-M-1-{}",
    "SKLC-M-2-{}",
    "SKLC-M-3-{}",
];

/// Plays the mandatory cases of each version whose names have one of
/// `only`, against a server of the test: what the player said of each
/// version, the catalogue to look at, and the log of the server.
fn played(only: &[String]) -> (Vec<String>, TestCatalogue, String) {
    let variable = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("{name} is not set"));
    let (player, cases) = (
        variable("KMIPKIT_OASIS_PLAYER"),
        variable("KMIPKIT_OASIS_CASES"),
    );
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    // Each version is played by a client of its own, as on a server of its
    // own: a case that leaves an object behind (BL-M-4 does) leaves it to
    // nobody that comes after, and a search of the next version does not
    // find it.
    let versions = [
        ("2.0/kmip-profiles-v2.0-os", "2.0"),
        ("2.1/kmip-profiles-v2.1-os", "2.1"),
        ("3.0/kmip-profiles-v3.0", "3.0"),
    ];
    let mut configuration = folder.served(&catalogue);
    let mut players = Vec::new();
    for (_, version) in versions {
        let name = format!("player-{version}");
        let player = folder.authority.issue(&name);
        let enrolled = format!(
            "  - name: {name}\n    certificate_sha256: {}\n    operations: {OPERATIONS}\ncatalogue:\n",
            player.fingerprint()
        );
        configuration = configuration.replace("catalogue:\n", &enrolled);
        players.push(player.write(&folder.path, &name));
    }
    let (mut server, mut said, mut log, port) = folder.start(&configuration);
    // The log is read while the cases are played: with nobody reading, the
    // server waits at the first line that no longer fits in the pipe.
    let reading = std::thread::spawn(move || {
        let mut rest = String::new();
        said.read_to_string(&mut rest).unwrap();
        rest
    });

    let mut reports = Vec::new();
    for ((profiles, version), (certificate, key)) in versions.into_iter().zip(&players) {
        let mandatory = format!("{cases}/{profiles}/test-cases/kmip-v{version}/mandatory");
        let mut play = Command::new(&player);
        play.args(["--host", "127.0.0.1", "--port", &port.to_string()]);
        play.arg("--ca").arg(folder.path.join("clients-ca.pem"));
        play.arg("--cert").arg(certificate).arg("--key").arg(key);
        play.args(["--cases", &mandatory]);
        for case in only {
            play.args(["--only", &case.replace("{}", &version.replace('.', ""))]);
        }
        let played = play.output().unwrap();
        let report = String::from_utf8_lossy(&played.stdout);
        let errors = String::from_utf8_lossy(&played.stderr);
        reports.push(format!("KMIP {version}:\n{report}{errors}"));
    }
    // The server is stopped before anything is said of the cases: one left
    // running would keep the output of the test open.
    tell_to_stop(&server);
    log.push_str(&reading.join().unwrap());
    assert!(server.wait().unwrap().success(), "{log}");
    (reports, catalogue, log)
}

#[test]
#[ignore = "needs kmipkit-oasis-player and the OASIS cases, of the repository of KMIPKit"]
fn the_oasis_cases_of_a_symmetric_key_pass() {
    let (reports, catalogue, log) = played(&CASES.map(str::to_owned));
    for (report, version) in reports.iter().zip(["20", "21", "30"]) {
        println!("{report}");
        let of_it = |case: &&&str| case.ends_with("{}") || case.ends_with(version);
        let cases = CASES.iter().filter(of_it).count();
        let all = format!("{cases} cases: {cases} passed, 0 failed");
        assert!(report.contains(&all), "{report}");
    }
    assert!(!log.lines().any(|line| line.starts_with("ERROR")), "{log}");

    // Nothing is left half done. (Several cases of the Baseline Server
    // end with their object alive, or compromised: what is left of each
    // is not counted.)
    let mut sql = catalogue.client();
    let mut count = |query: &str| -> i64 { sql.query_one(query, &[]).unwrap().get(0) };
    assert_eq!(
        count("SELECT count(*) FROM journal WHERE phase <> 'done'"),
        0
    );
}

/// Not a test: the table of what the server passes today of the
/// mandatory cases of the first stage (the Baseline Server and the
/// symmetric keys), for whoever writes the next piece. It prints, and
/// fails for nothing. Run it as the test above, with `--nocapture`.
#[test]
#[ignore = "needs kmipkit-oasis-player and the OASIS cases, of the repository of KMIPKit"]
fn the_oasis_cases_of_the_first_stage_are_played_and_listed() {
    let families = ["BL-M-*", "SKLC-M-*", "SKFF-M-*", "CS-BC-M-*"];
    let (reports, _, _) = played(&families.map(str::to_owned));
    for report in reports {
        println!("{report}");
    }
}

/// What the server says when it does not start.
fn does_not_start(folder: &Folder, configuration: &str) -> String {
    let output = folder.command("run", configuration).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    String::from_utf8(output.stderr).unwrap()
}

#[test]
fn a_catalogue_of_another_plugin_stops_the_server_before_its_plugin_is_opened() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    // The catalogue was made by a server with another plugin.
    drop(catalogue.open("another").unwrap());
    // And the master key is not there: opening the plugin would say so.
    std::fs::remove_file(folder.path.join("master-1.key")).unwrap();

    let said = does_not_start(&folder, &configuration);
    assert!(
        said.contains("the catalogue was made with the plugin \"another\""),
        "{said}"
    );
    assert!(said.contains("configured with \"software\""), "{said}");
    assert!(!said.contains("master"), "{said}");
    assert!(!said.contains("listening"), "{said}");
    // It is still the catalogue of the other.
    let wrong = catalogue.open("software").map(drop);
    assert!(matches!(wrong, Err(StoreError::WrongPlugin { .. })));
}

#[test]
fn a_master_key_is_made_on_purpose_and_never_when_the_server_starts() {
    let (folder, catalogue) = (Folder::new(), TestCatalogue::new());
    let configuration = folder.served(&catalogue);
    let file = folder.path.join("master-1.key");
    let key = std::fs::read_to_string(&file).unwrap();
    assert_eq!(key.len(), 65);
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    // Made again over a file that is there: refused, and the file is as
    // it was.
    let again = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
    let again = { again }
        .arg("create-master-key")
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(again.status.code(), Some(1));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), key);
    let said = String::from_utf8(again.stdout).unwrap() + &String::from_utf8_lossy(&again.stderr);
    assert!(!said.contains(key.trim()), "{said}");

    // Without its master key the server does not start, and makes none.
    std::fs::remove_file(&file).unwrap();
    let said = does_not_start(&folder, &configuration);
    assert!(said.contains("the plugin software:"), "{said}");
    assert!(!file.exists());
    // Nor with one that others can read.
    folder.write("master-1.key", &key, 0o644);
    let said = does_not_start(&folder, &configuration);
    assert!(said.contains("the plugin software:"), "{said}");
    assert!(!said.contains(key.trim()), "{said}");
}

#[test]
fn the_plugin_and_the_journal_are_settings_like_any_other() {
    let folder = Folder::new();
    let valid = folder.configuration();
    let without = |from: &str, to: &str| {
        let (start, end) = (valid.find(from).unwrap(), valid.find(to).unwrap());
        format!("{}{}", &valid[..start], &valid[end..])
    };
    folder.refused(&without("plugin:", "log_level:"), "plugin: is missing");
    folder.refused(
        &valid.replace("name: software", "name: hsm"),
        "plugin.name: this server has no such plugin",
    );
    folder.refused(
        &valid.replace("  name: software\n", ""),
        "plugin.name: is missing",
    );
    // The settings are the plugin's to check, and the error names them.
    let no_settings = without("  settings:", "log_level:");
    folder.refused(
        &no_settings,
        "plugin.settings: the settings of the software plugin: \"master_keys\" is missing",
    );
    folder.refused(
        &valid.replace("seal_with: 1", "seal_with: 2"),
        "plugin.settings:",
    );
    let unknown = valid.replace("    seal_with: 1\n", "    seal_with: 1\n    colour: blue\n");
    folder.refused(
        &unknown,
        "plugin.settings: the settings of the software plugin: \"colour\" is not a setting",
    );
    let text = valid.replace("number: 1", "number: \"1\"");
    folder.refused(&text, "plugin.settings:");
    folder.refused(
        &valid.replace("plugin:\n", "plugin:\n  colour: blue\n"),
        "plugin.colour: is not a setting",
    );

    for (block, setting) in [
        ("plugin", "timeout_seconds"),
        ("journal", "interval_seconds"),
        ("journal", "look_for_seconds"),
    ] {
        let with = |value: &str| match block {
            "plugin" => valid.replace("plugin:\n", &format!("plugin:\n  {setting}: {value}\n")),
            _ => format!("{valid}{block}:\n  {setting}: {value}\n"),
        };
        assert_eq!(folder.validate(&with("7")), None);
        for wrong in ["0", "-1", "1.5", "soon", "86401"] {
            folder.refused(
                &with(wrong),
                &format!("{block}.{setting}: must be a whole number"),
            );
        }
    }
    folder.refused(
        &format!("{valid}journal:\n  colour: blue\n"),
        "journal.colour: is not a setting",
    );
    // A *Lease Time* is an Interval of KMIP: thirty-two bits.
    let leased = |value: &str| format!("{valid}objects:\n  lease_time_seconds: {value}\n");
    assert_eq!(folder.validate(&leased("60")), None);
    folder.refused(
        &leased("4294967296"),
        "objects.lease_time_seconds: must be a whole number",
    );
}

#[test]
fn anything_else_on_the_command_line_is_how_to_use_it() {
    for arguments in [
        vec![],
        vec!["run"],
        vec!["serve", "a.yaml"],
        vec!["run", "a", "b"],
        vec!["create-master-key"],
    ] {
        let server = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let output = { server }.args(&arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).starts_with("usage: kmipkit-server"));
    }
}
