//! The other server of a bridge: this one, on a catalogue of its own and
//! with the fake backend, at a real port with TLS. It fails when it is told.

use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit::transport::Responder;
use kmipkit::transport::listener::{Connection, Listener, ListenerConfig};
use kmipkit_server_core::door::testing::{Authority, Identity};

use super::*;

/// What happens to a request, once.
#[derive(Clone, Copy)]
pub enum Fault {
    /// It is not done, and the connection is closed.
    RequestLost,
    /// It is done, and the connection is closed.
    AnswerLost,
    /// It is done and answered, and then the connection is closed, as
    /// servers do with one that nobody uses.
    Closed,
    /// It is done, and nothing is answered.
    Silence,
    /// It is done, and the answer is changed.
    Answers(fn(&mut ttlv::Ttlv)),
}

#[derive(Default)]
struct Plan {
    faults: Mutex<Vec<(Operation, Fault)>>,
    /// The operation of each request, and its *Client Correlation Value*.
    asked: Mutex<Vec<(Operation, Option<String>)>>,
    away: AtomicBool,
}

pub struct Other {
    pub lab: Arc<Lab>,
    pub authority: Authority,
    folder: PathBuf,
    listener: Arc<Listener>,
    plan: Arc<Plan>,
}

impl Other {
    pub fn new() -> Other {
        let authority = Authority::new("an authority");
        let server = authority.issue("the other server");
        Other::presenting(authority, &server)
    }

    /// One whose certificate is this.
    pub fn presenting(authority: Authority, server: &Identity) -> Other {
        static NUMBER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let number = NUMBER.fetch_add(1, Ordering::SeqCst);
        let folder = format!("kmipkit-other-{}-{number}", std::process::id());
        let folder = std::env::temp_dir().join(folder);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("ca.pem"), authority.pem()).unwrap();
        authority.issue("the bridge").write(&folder, "bridge");

        let config = ListenerConfig::new()
            .identity_pem(server.certificate_pem(), server.key_pem())
            .ca_pem(authority.pem());
        let listener = Arc::new(Listener::bind("127.0.0.1:0", &config).unwrap());
        let (lab, plan) = (Arc::new(Lab::new()), Arc::new(Plan::default()));
        let (accepts, its, theirs) = (listener.clone(), lab.clone(), plan.clone());
        std::thread::spawn(move || {
            while let Ok(incoming) = accepts.incoming() {
                if theirs.away.load(Ordering::SeqCst) {
                    continue;
                }
                let (lab, plan) = (its.clone(), theirs.clone());
                std::thread::spawn(move || {
                    if let Ok(connection) = incoming.handshake() {
                        serve(connection, &lab, &plan);
                    }
                });
            }
        });
        Other {
            lab,
            authority,
            folder,
            listener,
            plan,
        }
    }

    /// The settings of a bridge to it, with some changed.
    pub fn settings(&self, more: &[(&str, &str)]) -> String {
        let file = |name: &str| format!("\"{}\"", self.folder.join(name).display());
        let mut settings = vec![
            ("host", "\"127.0.0.1\"".to_owned()),
            (
                "port",
                self.listener.local_addr().unwrap().port().to_string(),
            ),
            ("server_ca_file", file("ca.pem")),
            ("certificate_file", file("bridge.pem")),
            ("key_file", file("bridge.key")),
        ];
        for (name, value) in more {
            settings.retain(|(had, _)| had != name);
            settings.push((name, (*value).to_owned()));
        }
        let lines = settings
            .iter()
            .map(|(name, value)| format!("\"{name}\": {value}"));
        format!("{{{}}}", lines.collect::<Vec<_>>().join(", "))
    }

    /// Writes files the settings can name: `<name>.pem` and `<name>.key`.
    pub fn write(&self, identity: &Identity, name: &str) {
        identity.write(&self.folder, name);
    }

    /// What happens to the next request of this operation.
    pub fn next(&self, operation: Operation, fault: Fault) {
        self.plan.faults.lock().unwrap().push((operation, fault));
    }

    /// Nobody answers, and what was open is closed.
    pub fn away(&self, away: bool) {
        self.plan.away.store(away, Ordering::SeqCst);
    }

    /// What it was asked since the last time.
    pub fn asked(&self) -> Vec<(Operation, Option<String>)> {
        assert!(
            self.plan.faults.lock().unwrap().is_empty(),
            "a fault did not happen"
        );
        std::mem::take(&mut self.plan.asked.lock().unwrap())
    }

    /// Its objects that are not destroyed: each half of a pair is one.
    pub fn there(&self) -> usize {
        let gone = |state| matches!(state, State::Destroyed | State::DestroyedCompromised);
        let objects = self.lab.objects();
        objects.iter().filter(|object| !gone(object.1)).count()
    }

    /// The identifier its object with this name has.
    pub fn named(&self, name: &str) -> String {
        let name = Attribute::Name(Name::new(name));
        let mut found = self.lab.locate(Version::V2_1, vec![name]);
        found.retain(|id| {
            !matches!(
                self.lab.state(id),
                State::Destroyed | State::DestroyedCompromised
            )
        });
        assert_eq!(found.len(), 1);
        found.remove(0)
    }
}

impl Drop for Other {
    fn drop(&mut self) {
        self.listener.close();
        std::fs::remove_dir_all(&self.folder).ok();
    }
}

fn serve(mut connection: Connection, lab: &Lab, plan: &Plan) {
    let client = Client::new("lab", [7; 32], "CN=the bridge", "CN=an authority");
    while let Ok(Some(request)) = connection.receive() {
        if plan.away.load(Ordering::SeqCst) {
            return;
        }
        let message = RequestMessage::decode(&ttlv::decode(&request).unwrap()).unwrap();
        let operation = message.batch_items[0].operation.known().unwrap();
        let correlation = message.header.client_correlation_value.clone();
        plan.asked.lock().unwrap().push((operation, correlation));
        let fault = {
            let mut faults = plan.faults.lock().unwrap();
            let place = faults.iter().position(|(of, _)| *of == operation);
            place.map(|place| faults.remove(place).1)
        };
        if matches!(fault, Some(Fault::RequestLost)) {
            return;
        }
        let mut answer = lab.desk.answer(&client, &request);
        match fault {
            Some(Fault::AnswerLost) => return,
            // Until the bridge closes it.
            Some(Fault::Silence) => continue,
            Some(Fault::Answers(change)) => {
                let mut message = ttlv::decode(&answer).unwrap();
                change(&mut message);
                answer = ttlv::encode(&message).unwrap();
            }
            _ => {}
        }
        let closes = matches!(fault, Some(Fault::Closed));
        if connection.reply(&answer).is_err() || closes {
            return;
        }
    }
}

/// Changes every item of a message.
pub fn each(item: &mut ttlv::Ttlv, change: &mut dyn FnMut(&mut ttlv::Ttlv)) {
    change(item);
    if let ttlv::Value::Structure(items) = &mut item.value {
        items.iter_mut().for_each(|item| each(item, change));
    }
}

/// Changes the items with this tag, and takes away those `change` says no
/// to.
pub fn with_tag(message: &mut ttlv::Ttlv, tag: Tag, change: fn(&mut ttlv::Value) -> bool) {
    each(message, &mut |item| {
        if let ttlv::Value::Structure(items) = &mut item.value {
            items.retain_mut(|item| item.tag != tag || change(&mut item.value));
        }
    });
}
