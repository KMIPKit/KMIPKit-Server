//! The audit trail once it is written: the task that chains its lines and
//! sends them out of the catalogue, and the command that checks them
//! (docs/audit.md).

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kmipkit_server_core::store::chain::{self, Chained, Unverified, microseconds};
use kmipkit_server_core::store::{Store, StoreError};
use kmipkit_server_postgres::PgStore;
use serde_json::{Value, json};

use crate::config;

/// How many lines are chained, sent or compared at once.
const PIECE: u32 = 1000;

/// How long the task rests when it has nothing left to do: for about that
/// long a line is in the catalogue and not yet in the chain.
const REST: Duration = Duration::from_secs(1);

/// The longest line of a file that is compared, which bounds what is read at
/// once. The longest the server writes is shorter: six fields of 1024 bytes,
/// each of which JSON may write with six.
const LONGEST: u64 = 64 << 10;

/// What `audit verify` ends with when the chain, or a file, is not what the
/// server wrote. 1 is a mistake in the settings, and 2 in the command.
const BROKEN: u8 = 3;
/// And when it could not be read, so nobody knows.
const UNREAD: u8 = 4;

/// Where the lines are sent.
pub enum Outside {
    /// The standard output, which has nothing else of the server.
    Stdout,
    /// A file, which is opened each time: whoever rotates it only has to
    /// move it.
    File(PathBuf),
}

impl Outside {
    fn append(&self, lines: &[u8]) -> std::io::Result<()> {
        let path = match self {
            Outside::File(path) => path,
            Outside::Stdout => {
                let mut stdout = std::io::stdout().lock();
                return stdout.write_all(lines).and_then(|()| stdout.flush());
            }
        };
        let mut options = OpenOptions::new();
        options.read(true).append(true).create(true).mode(0o600);
        let mut file = options.open(path)?;
        // A line that was cut half way, by a full disk or a fall, is not
        // the start of the next: it is sent again, whole.
        if file.seek(SeekFrom::End(0))? > 0 {
            let mut last = [0];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                file.write_all(b"\n")?;
            }
        }
        file.write_all(lines)?;
        file.sync_data()?;
        // And the name of a file that is new.
        File::open(path.parent().unwrap_or(Path::new("/")))?.sync_all()
    }
}

/// A line as it is sent.
fn json(line: &Chained) -> Value {
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let audited = &line.audited;
    json!({
        "version": 1,
        "place": line.place,
        "number": line.number,
        "at_microseconds": microseconds(audited.at),
        "tenant": line.tenant,
        "request": hex(&audited.line.request.0),
        "client": audited.line.client,
        "operation": audited.line.operation,
        "object": audited.line.object.as_ref().map(|object| &object.0),
        "outcome": audited.line.outcome,
        "line_hash": hex(&line.line_hash),
        "hash": hex(&line.hash),
    })
}

/// The task of the audit trail.
pub struct Trail<'a> {
    store: &'a dyn Store,
    outside: Option<Outside>,
    /// Why the last pass failed: said once, and not every second.
    failure: Option<String>,
}

impl<'a> Trail<'a> {
    pub fn new(store: &'a dyn Store, outside: Option<Outside>) -> Trail<'a> {
        Trail {
            store,
            outside,
            failure: None,
        }
    }

    /// Until `stop` is set. `sent` is told each time the outside took what
    /// there was for it.
    pub fn run(&mut self, stop: &AtomicBool, sent: impl Fn()) {
        while !stop.load(Ordering::SeqCst) {
            if !self.pass(&sent) {
                std::thread::park_timeout(REST);
            }
        }
    }

    /// Chains some lines and sends some: whether there may be more. What
    /// fails is in the log, and is tried again in the next pass.
    pub fn pass(&mut self, sent: impl Fn()) -> bool {
        match self.piece() {
            Ok(more) => {
                sent();
                if self.failure.take().is_some() {
                    log::info!("the audit trail is chained and sent out again");
                }
                more
            }
            Err(why) => {
                if self.failure.as_ref() != Some(&why) {
                    log::error!("the audit trail waits in the catalogue: {why}");
                }
                self.failure = Some(why);
                false
            }
        }
    }

    fn piece(&self) -> Result<bool, String> {
        let said = |error: StoreError| error.to_string();
        let chained = self.store.chain_audit(PIECE).map_err(said)?;
        let Some(outside) = &self.outside else {
            return Ok(chained == PIECE);
        };
        let head = self.store.audit_head().map_err(said)?;
        if head.sent > head.place {
            return Err(format!(
                "its chain ends at line {} and line {} was sent out: somebody cut it",
                head.place, head.sent
            ));
        }
        let lines = self.store.audit_chained((head.sent, i64::MAX), PIECE);
        let lines = lines.map_err(said)?;
        let Some(last) = lines.last() else {
            return Ok(chained == PIECE);
        };
        let text: String = lines
            .iter()
            .map(|line| format!("{}\n", json(line)))
            .collect();
        outside
            .append(text.as_bytes())
            .map_err(|error| format!("it cannot be sent out: {error}"))?;
        // Cut here, they are sent again: at least once, and the place of each
        // says which it is.
        self.store.audit_sent(last.place).map_err(said)?;
        Ok(chained == PIECE || lines.len() == PIECE as usize)
    }
}

/// `kmipkit-server audit verify`: reads and changes nothing.
pub fn verify(file: &Path, sent: &[&str]) -> ExitCode {
    let config = match config::load_catalogue(file) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("kmipkit-server: {error}");
            return ExitCode::FAILURE;
        }
    };
    let checked = || -> Result<(), Unverified> {
        let store = PgStore::look(&config)?;
        let head = chain::verify(&store, &config.audit_key)?;
        let hash: String = head.hash.iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "the chain fits: {} lines, and its last hash is {hash}",
            head.place
        );
        println!("{} more lines wait for their place in it", head.waiting);
        if !config.audit_key.is_there() {
            println!(
                "it has no key: whoever can write the catalogue can make another that fits, and \
                 only what was sent out says so"
            );
        }
        if sent.is_empty() {
            println!("not compared with what was sent out: no file was named");
            return Ok(());
        }
        let compared = compare(&store, sent)?;
        println!(
            "what was sent out fits: lines {} to {}, and the server sent up to {}",
            compared.first, compared.last, head.sent
        );
        if compared.others > 0 {
            println!(
                "{} lines of the files are not of the audit trail",
                compared.others
            );
        }
        Ok(())
    };
    match checked() {
        Ok(()) => ExitCode::SUCCESS,
        Err(Unverified::Broken(why)) => {
            eprintln!("kmipkit-server: BROKEN: {why}");
            ExitCode::from(BROKEN)
        }
        Err(Unverified::Unread(why)) => {
            eprintln!("kmipkit-server: not checked: {why}");
            ExitCode::from(UNREAD)
        }
    }
}

/// What was found in the files.
#[derive(Debug, Default, PartialEq, Eq)]
struct Compared {
    first: u64,
    last: u64,
    /// Lines that are not of the audit trail: those of a log it shares its
    /// place with, or one that was cut half way.
    others: u64,
}

/// Compares the lines of the files, from the oldest to the newest, with
/// those of the catalogue. A line may be there twice, and none may be left
/// out between two.
fn compare(store: &dyn Store, files: &[&str]) -> Result<Compared, Unverified> {
    let mut found = Compared::default();
    // Lines whose places follow each other.
    let mut piece: Vec<(u64, Value)> = Vec::new();
    for path in files {
        let unread = |error| Unverified::Unread(format!("{path}: {error}"));
        let mut file = BufReader::new(File::open(path).map_err(unread)?);
        loop {
            let mut line = Vec::new();
            let mut some = file.by_ref().take(LONGEST);
            if some.read_until(b'\n', &mut line).map_err(unread)? == 0 {
                break;
            }
            let line = serde_json::from_slice::<Value>(&line).ok();
            let place = line.as_ref().and_then(|line| line["place"].as_u64());
            let (Some(line), Some(place)) = (line, place.filter(|&place| place > 0)) else {
                found.others += 1;
                continue;
            };
            if found.last > 0 && place > found.last + 1 {
                let why = format!(
                    "line {} is not in the files, and {place} is",
                    found.last + 1
                );
                return Err(Unverified::Broken(why));
            }
            let follows = piece.last().is_some_and(|(last, _)| last + 1 == place);
            if !follows || piece.len() == PIECE as usize {
                same(store, &mut piece)?;
            }
            piece.push((place, line));
            found.last = found.last.max(place);
            found.first = match found.first {
                0 => place,
                first => first.min(place),
            };
        }
    }
    same(store, &mut piece)?;
    match found.last {
        0 => Err(Unverified::Unread(
            "the files have no line of the audit trail".to_owned(),
        )),
        _ => Ok(found),
    }
}

/// Whether the catalogue has these lines, each as it was sent.
fn same(store: &dyn Store, piece: &mut Vec<(u64, Value)>) -> Result<(), Unverified> {
    let Some((first, _)) = piece.first() else {
        return Ok(());
    };
    let lines = store.audit_chained((first - 1, i64::MAX), piece.len() as u32)?;
    let mut lines = lines.iter();
    for (place, sent) in piece.drain(..) {
        let why = match lines.next() {
            Some(line) if line.place == place => match json(line) == sent {
                true => continue,
                false => "is not the one that was sent out: one of the two was changed",
            },
            _ => "was sent out and is not in the catalogue",
        };
        return Err(Unverified::Broken(format!("line {place} {why}")));
    }
    Ok(())
}
