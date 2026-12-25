//! Long data in pieces: the table of what is half way.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kmipkit_plugin::{BackendError, ErrorKind, StreamRef};

use crate::error;

/// The bytes of the reference of a long data: random, so that nobody
/// continues the long data of another.
const NAME: usize = 16;

/// The name of a long data that was taken out of the table, to put it back.
///
/// While it lives the place of the long data is its own: a piece that is
/// under way counts among the most there may be, or as many more would begin
/// as pieces are under way.
#[derive(Debug)]
pub struct Name {
    name: [u8; NAME],
    out: Arc<AtomicUsize>,
}

impl Drop for Name {
    fn drop(&mut self) {
        self.out.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Stream<W> {
    work: W,
    /// The key it began with: the identifier of its object, or the public
    /// key itself of a signature that is verified.
    of: Vec<u8>,
    /// When its last piece came.
    touched: Instant,
}

/// The long data that are half way, each with what is being done to it.
pub struct Streams<W> {
    table: Mutex<HashMap<[u8; NAME], Stream<W>>>,
    /// How many are out of the table, their piece under way. It only grows
    /// with the table held.
    out: Arc<AtomicUsize>,
    most: usize,
    idle: Duration,
}

impl<W> Streams<W> {
    /// An empty table: at most `most` at the same time, each forgotten when
    /// its next piece takes longer than `idle`.
    pub fn new(most: u32, idle: Duration) -> Streams<W> {
        Streams {
            table: Mutex::new(HashMap::new()),
            out: Arc::default(),
            most: most as usize,
            idle,
        }
    }

    /// The table, with what waited too long forgotten. A panic elsewhere
    /// must not take the table with it.
    fn table(&self) -> MutexGuard<'_, HashMap<[u8; NAME], Stream<W>>> {
        let mut table = self.table.lock().unwrap_or_else(PoisonError::into_inner);
        table.retain(|_, stream| stream.touched.elapsed() < self.idle);
        table
    }

    /// Forgets what waited too long, now and not with the next piece.
    pub fn expire(&self) {
        drop(self.table());
    }

    /// Forgets everything.
    pub fn clear(&self) {
        self.table().clear();
    }

    /// Takes long data out of the table, to go on with it. It is put back
    /// if its piece ends well: a piece that is refused ends the long data,
    /// but not one about another key, which has nothing to do with it.
    /// Its caller looks at what was being done with it ([`other_use`]).
    pub fn take(&self, stream: &StreamRef, of: &[u8]) -> Result<(Name, W), BackendError> {
        let gone = || {
            error(
                ErrorKind::BadParameters,
                "no long data has this reference: it ended, it waited too long, or it never began",
            )
        };
        let name = <[u8; NAME]>::try_from(stream.0.as_slice()).map_err(|_| gone())?;
        let mut table = self.table();
        if table.get(&name).ok_or_else(gone)?.of != of {
            return Err(other_use());
        }
        let stream = table.remove(&name).ok_or_else(gone)?;
        self.out.fetch_add(1, Ordering::SeqCst);
        let name = Name {
            name,
            out: Arc::clone(&self.out),
        };
        drop(table);
        Ok((name, stream.work))
    }

    /// Puts long data in the table, under a new name if it has none.
    pub fn put(&self, name: Option<Name>, of: &[u8], work: W) -> Result<StreamRef, BackendError> {
        let mut table = self.table();
        let half_way = table.len() + self.out.load(Ordering::SeqCst);
        let named = match &name {
            Some(name) => name.name,
            None if half_way >= self.most => {
                return Err(error(
                    ErrorKind::NoSpace,
                    format!(
                        "{half_way} long data are half way already, the most the settings allow"
                    ),
                ));
            }
            None => {
                let mut name = [0; NAME];
                openssl::rand::rand_bytes(&mut name)
                    .map_err(|_| error(ErrorKind::Internal, "OpenSSL gave no random bytes"))?;
                name
            }
        };
        let stream = Stream {
            work,
            of: of.to_vec(),
            touched: Instant::now(),
        };
        table.insert(named, stream);
        // With the table held: it is never counted twice.
        drop(name);
        Ok(StreamRef(named.to_vec()))
    }
}

/// The refusal of a piece that goes on with something else.
pub fn other_use() -> BackendError {
    error(
        ErrorKind::BadParameters,
        "the long data began with another key, or to do something else",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_data_is_of_its_key_of_one_piece_at_a_time_and_does_not_wait_for_ever() {
        let streams = Streams::new(1, Duration::from_millis(50));
        let first = streams.put(None, b"key", 1).unwrap();
        let full = streams.put(None, b"key", 2).unwrap_err();
        assert_eq!(full.kind, ErrorKind::NoSpace);
        let (name, work) = streams.take(&first, b"key").unwrap();
        assert_eq!(work, 1);
        assert!(streams.take(&first, b"key").is_err(), "it was taken");
        assert_eq!(streams.put(Some(name), b"key", 3).unwrap(), first);

        // Of another key: refused, and the long data is still there.
        assert_eq!(
            streams.take(&first, b"other").unwrap_err().kind,
            ErrorKind::BadParameters
        );
        assert_eq!(streams.take(&first, b"key").unwrap().1, 3);

        let idle = streams.put(None, b"key", 4).unwrap();
        std::thread::sleep(Duration::from_millis(80));
        assert!(streams.take(&idle, b"key").is_err());
        streams.put(None, b"key", 5).unwrap();
    }

    #[test]
    fn a_long_data_whose_piece_is_under_way_keeps_its_place() {
        let streams = Streams::new(2, Duration::from_secs(60));
        let first = streams.put(None, b"key", 1).unwrap();
        let second = streams.put(None, b"key", 2).unwrap();
        // The piece of one is under way, and that of the other.
        let (name, _) = streams.take(&first, b"key").unwrap();
        let (ended, _) = streams.take(&second, b"key").unwrap();
        let full = streams.put(None, b"key", 3).unwrap_err();
        assert_eq!(full.kind, ErrorKind::NoSpace, "both are still there");
        // One goes on and the other ends, or is refused: one place is free.
        streams.put(Some(name), b"key", 1).unwrap();
        drop(ended);
        streams.put(None, b"key", 3).unwrap();
        let full = streams.put(None, b"key", 4).unwrap_err();
        assert_eq!(full.kind, ErrorKind::NoSpace);
        assert_eq!(
            full.detail,
            "2 long data are half way already, the most the settings allow"
        );

        // A piece of another key is refused, and the long data keeps its place.
        assert!(streams.take(&first, b"other").is_err());
        let full = streams.put(None, b"key", 4).unwrap_err();
        assert_eq!(full.kind, ErrorKind::NoSpace);
    }
}
