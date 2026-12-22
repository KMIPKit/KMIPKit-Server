//! The executable, as an operator runs it: the configuration file it
//! takes and refuses, what it says when it starts, and how it stops.

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use kmipkit::spec::{QueryFunction, ResultReason};
use kmipkit::transport::tls::TlsConfig;
use kmipkit::{Client, Error};
use kmipkit_server_core::door::testing::{Authority, Identity};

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

    /// A configuration that is valid: the client `lab`, enrolled by its
    /// fingerprint, and a catalogue nobody listens at.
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
    operations: [DiscoverVersions, Query, Log]
catalogue:
  host: 127.0.0.1
  port: 1
  database: kmipkit
  user: kmipkit
  password_file: catalogue-password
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

impl Drop for Folder {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.path).ok();
    }
}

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

#[test]
fn the_server_says_it_is_not_for_production_serves_and_stops_when_told() {
    let folder = Folder::new();
    let mut server = folder.command("run", &folder.configuration());
    let mut server = server.stderr(Stdio::piped()).spawn().unwrap();
    let mut said = BufReader::new(server.stderr.take().unwrap());
    let mut log = String::new();
    let port = loop {
        let mut line = String::new();
        assert_ne!(said.read_line(&mut line).unwrap(), 0, "it ended: {log}");
        log.push_str(&line);
        if let Some((_, address)) = line.split_once("listening on 127.0.0.1:") {
            break address.trim().parse::<u16>().unwrap();
        }
    };

    let tls = TlsConfig::new()
        .ca_pem(folder.authority.pem())
        .identity_pem(folder.lab.certificate_pem(), folder.lab.key_pem());
    let mut client = Client::builder("127.0.0.1")
        .port(port)
        .tls(tls)
        .connect()
        .unwrap();
    let answer = client
        .query([QueryFunction::QueryOperations])
        .send()
        .unwrap();
    assert_eq!(answer.operations.len(), 4);
    client
        .log("a line\nERROR and a second, forged")
        .send()
        .unwrap();
    // Written for it, and not performed; not written, and denied.
    let refused = |result| match result {
        Err(Error::Server { reason, .. }) => reason.and_then(|reason| reason.known()),
        _ => panic!("it was not refused"),
    };
    let interop = client
        .interop(kmipkit::spec::InteropFunction::Begin, "a test")
        .send();
    assert_eq!(
        refused(interop.map(drop)),
        Some(ResultReason::PermissionDenied)
    );

    // Told to stop with a connection open, it ends, and well.
    let kill = Command::new("kill")
        .arg("-TERM")
        .arg(server.id().to_string())
        .status();
    assert!(kill.unwrap().success());
    said.read_to_string(&mut log).unwrap();
    assert!(server.wait().unwrap().success(), "{log}");

    assert!(
        log.starts_with("KMIPKit-Server is NOT FOR PRODUCTION"),
        "{log}"
    );
    assert!(log.contains("is not opened"), "{log}");
    assert!(log.contains("stopped"), "{log}");
    // What the client asked to log is there, on one line of the server's.
    assert!(
        log.contains(r#"log of "lab": "a line\nERROR and a second, forged""#),
        "{log}"
    );
    assert!(!log.lines().any(|line| line.starts_with("ERROR")), "{log}");
    // With the log at its most, the secret is not in it.
    assert!(!log.contains(SECRET), "{log}");
}

#[test]
fn anything_else_on_the_command_line_is_how_to_use_it() {
    for arguments in [
        vec![],
        vec!["run"],
        vec!["serve", "a.yaml"],
        vec!["run", "a", "b"],
    ] {
        let server = Command::new(env!("CARGO_BIN_EXE_kmipkit-server"));
        let output = { server }.args(&arguments).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).starts_with("usage: kmipkit-server"));
    }
}
