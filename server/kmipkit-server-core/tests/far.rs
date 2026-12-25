//! The core with its plugin at the other end of a socket, which is lost:
//! what the journal holds open is settled before anything new is sent.
//! `kmipkit-server-grpc` has the tests of the socket itself.

mod lab;

use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use kmipkit_plugin::Health;
use kmipkit_server_grpc::testing::{Fault, Served};
use kmipkit_server_grpc::{PluginProcess, Socket};
use lab::*;

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let folder = PathBuf::from(format!("/tmp/kmipkit-{name}-{}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700).create(&folder).unwrap();
        Folder(folder)
    }
    fn serve(&self, fake: &Arc<FakePlugin>) -> Served {
        let plugin: Arc<dyn Plugin> = fake.clone();
        Served::new(plugin, &self.0.join("plugin.sock")).unwrap()
    }
    /// The fake backend, its process, and a core that reaches it.
    fn far(&self, settings: Settings) -> (Arc<FakePlugin>, Served, Lab) {
        let fake = Arc::new(FakePlugin::new());
        let served = self.serve(&fake);
        let me = std::fs::metadata(&self.0).unwrap().uid();
        let socket = Socket::new(self.0.join("plugin.sock"), me).unwrap();
        let plugin = PluginProcess::find(socket, Duration::from_secs(5)).unwrap();
        let lab = Lab::reaching(Arc::clone(&fake), &plugin, settings, None);
        served.calls();
        (fake, served, lab)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

const AGAIN: [&str; 5] = ["Greet", "Close", "Open", "Capabilities", "Health"];

/// A key is made and the plugin is cut before it says so. No client gets to
/// the backend before the journal has destroyed it, though the plugin falls
/// again while it looks. No time passes for the row: it is due at once.
#[test]
fn nothing_new_is_sent_before_what_was_left_open_is_settled() {
    let folder = Folder::new("open");
    let (_, served, lab) = folder.far(Settings::default());
    let refused = || {
        let reason = lab.create().unwrap_err();
        assert_eq!(reason, ResultReason::ProtectionStorageUnavailable);
    };
    served.next("CreateKey", Fault::Cuts);
    refused();
    refused();
    assert!(matches!(lab.core.pass(), Health::Down(_)));
    assert!(!lab.core.gate().is_open());
    refused();
    assert_eq!(served.calls(), ["CreateKey"]);
    assert_eq!(lab.keys().len(), 1);

    // It is back, and it falls when the journal asks for the key.
    served.next("FindKey", Fault::Cuts);
    lab.core.pass();
    assert!(!lab.core.gate().is_open());
    assert_eq!(served.calls(), [&AGAIN[..], &["FindKey"]].concat());
    refused();
    assert_eq!(served.calls(), Vec::<String>::new());

    // And back again, after a wait: it fell as soon as it was back.
    let start = Instant::now();
    while lab.core.pass() != Health::Ok {
        assert!(start.elapsed() < Duration::from_secs(10));
        refused();
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(lab.core.gate().is_open());
    let undone = ["FindKey", "DescribeKey", "DestroyKey"];
    let settled = [&AGAIN[..], &undone].concat();
    assert_eq!(served.calls(), settled);
    assert!(lab.keys().is_empty());
    lab.create().unwrap();
    lab.settled();
}

/// A key the plugin falls on each time it is asked to destroy it. Its row
/// has its attempts, and then the clients are not kept waiting for it.
#[test]
fn a_key_that_makes_the_plugin_fall_each_time_does_not_stop_the_server() {
    let folder = Folder::new("poison");
    let (_, served, lab) = folder.far(Settings::default());
    let id = lab.create().unwrap();
    // The client's, and the three the row has at once.
    for _ in 0..4 {
        served.next("DestroyKey", Fault::Cuts);
    }
    lab.destroy(&id).unwrap_err();
    lab.core.pass();
    assert!(!lab.core.gate().is_open());
    let start = Instant::now();
    while !lab.core.gate().is_open() {
        assert!(start.elapsed() < Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(50));
        lab.core.pass();
    }
    // Used again, with the row still there for later.
    assert_eq!(lab.phases(), ["done", "open"]);
    lab.create().unwrap();
    lab.settled();
}

/// A request that waited for its object has the whole time of a call when
/// it calls: with what is left of its wait, a plugin that is well would be
/// taken for lost.
#[test]
fn a_request_that_waited_for_its_object_has_the_time_of_a_call() {
    let folder = Folder::new("busy");
    let settings = Settings {
        call_timeout: Duration::from_secs(2),
        ..Settings::default()
    };
    let (_, served, lab) = folder.far(settings);
    let id = lab.create().unwrap();
    let taken = lab.core.take(&ObjectId(id.clone()));
    std::thread::scope(|scope| {
        let destroyed = scope.spawn(|| lab.destroy(&id));
        served.next("DestroyKey", Fault::Late(Duration::from_secs(1)));
        std::thread::sleep(Duration::from_millis(1500));
        drop(taken);
        destroyed.join().unwrap().unwrap();
    });
    lab.settled();
}

/// Clients that do not stop, and a plugin that falls again and again under
/// them, with the task of the server at work: what each was answered is
/// true, and no key is left without its object.
#[test]
fn a_plugin_that_falls_again_and_again_leaves_nothing_behind() {
    let folder = Folder::new("again");
    let settings = Settings {
        journal_interval: Duration::from_millis(20),
        ..Settings::default()
    };
    let (fake, served, lab) = folder.far(settings);
    let (stop, rest) = (AtomicBool::new(false), AtomicBool::new(false));
    let mut made = Vec::new();
    std::thread::scope(|scope| {
        scope.spawn(|| lab.core.run(&stop));
        let clients: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    let mut made = Vec::new();
                    while !rest.load(Ordering::SeqCst) {
                        made.extend(lab.create().ok());
                    }
                    made
                })
            })
            .collect();
        let mut served = Some(served);
        for _ in 0..3 {
            std::thread::sleep(Duration::from_millis(300));
            drop(served.take());
            std::thread::sleep(Duration::from_millis(50));
            served = Some(folder.serve(&fake));
            let start = Instant::now();
            // It is seen to be down, and then to be back.
            while lab.core.gate().is_open() && start.elapsed() < Duration::from_secs(1) {
                std::thread::yield_now();
            }
            while !lab.core.gate().is_open() {
                assert!(start.elapsed() < Duration::from_secs(20));
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        rest.store(true, Ordering::SeqCst);
        for client in clients {
            made.extend(client.join().unwrap());
        }
        stop.store(true, Ordering::SeqCst);
        // Kept until the end: the journal has its last passes below.
        std::mem::forget(served);
    });
    assert!(made.len() > 4, "{}", made.len());
    lab.settled();
    let objects: Vec<String> = lab.objects().into_iter().map(|(id, _, _)| id).collect();
    assert!(made.iter().all(|id| objects.contains(id)));
}
