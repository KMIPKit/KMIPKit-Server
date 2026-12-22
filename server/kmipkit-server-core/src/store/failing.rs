//! A catalogue that fails on purpose, to test what a failure leaves behind.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::{
    AuditLine, Audited, Condition, JournalEnd, JournalEntry, JournalId, JournalKind, Object,
    ObjectId, Store, StoreError, Stored, Transaction,
};

/// A [`Store`] around another one, which fails the write it is told to.
///
/// It counts the writes of every transaction: each call that changes
/// something, and each `commit`. Reading is not counted. The write that
/// fails does not reach the catalogue, and its transaction is over, as a
/// real failure leaves it.
pub struct FailingStore {
    inner: Box<dyn Store>,
    fail_at: AtomicU64,
    written: AtomicU64,
}

impl FailingStore {
    /// Around `inner`, failing nothing yet.
    pub fn new(inner: Box<dyn Store>) -> FailingStore {
        FailingStore {
            inner,
            fail_at: AtomicU64::new(0),
            written: AtomicU64::new(0),
        }
    }

    /// Counts again from here: the write number `number` fails, the next
    /// one being 1. With 0, none fails.
    pub fn fail_at(&self, number: u64) {
        self.written.store(0, Ordering::SeqCst);
        self.fail_at.store(number, Ordering::SeqCst);
    }

    /// How many writes there have been since the last
    /// [`fail_at`](FailingStore::fail_at), the failed one included.
    pub fn writes(&self) -> u64 {
        self.written.load(Ordering::SeqCst)
    }
}

impl Store for FailingStore {
    fn begin(&self) -> Result<Box<dyn Transaction + '_>, StoreError> {
        Ok(Box::new(FailingTransaction {
            store: self,
            inner: Some(self.inner.begin()?),
        }))
    }
}

struct FailingTransaction<'a> {
    store: &'a FailingStore,
    /// `None` once a write has failed: the real transaction is dropped
    /// then, which saves nothing.
    inner: Option<Box<dyn Transaction + 'a>>,
}

impl<'a> FailingTransaction<'a> {
    fn read(&mut self) -> Result<&mut (dyn Transaction + 'a), StoreError> {
        self.inner.as_deref_mut().ok_or(StoreError::Aborted)
    }

    /// Counts a write, and fails it if it is the one.
    fn count(&mut self) -> Result<(), StoreError> {
        if self.inner.is_none() {
            return Err(StoreError::Aborted);
        }
        let number = self.store.written.fetch_add(1, Ordering::SeqCst) + 1;
        if number == self.store.fail_at.load(Ordering::SeqCst) {
            self.inner = None;
            return Err(StoreError::Unavailable(format!(
                "write {number} failed on purpose"
            )));
        }
        Ok(())
    }

    fn write(&mut self) -> Result<&mut (dyn Transaction + 'a), StoreError> {
        self.count()?;
        self.read()
    }
}

impl Transaction for FailingTransaction<'_> {
    fn insert_object(&mut self, tenant: &str, object: &Object) -> Result<(), StoreError> {
        self.write()?.insert_object(tenant, object)
    }

    fn object(&mut self, tenant: &str, id: &ObjectId) -> Result<Option<Stored>, StoreError> {
        self.read()?.object(tenant, id)
    }

    fn replace_object(
        &mut self,
        tenant: &str,
        version: u64,
        object: &Object,
    ) -> Result<(), StoreError> {
        self.write()?.replace_object(tenant, version, object)
    }

    fn delete_object(
        &mut self,
        tenant: &str,
        version: u64,
        id: &ObjectId,
    ) -> Result<(), StoreError> {
        self.write()?.delete_object(tenant, version, id)
    }

    fn find_objects(
        &mut self,
        tenant: &str,
        conditions: &[Condition],
    ) -> Result<Vec<ObjectId>, StoreError> {
        self.read()?.find_objects(tenant, conditions)
    }

    fn journal_open(
        &mut self,
        tenant: &str,
        object: &ObjectId,
        kind: JournalKind,
        deadline: Duration,
    ) -> Result<JournalId, StoreError> {
        self.write()?.journal_open(tenant, object, kind, deadline)
    }

    fn journal_close(
        &mut self,
        tenant: &str,
        entry: JournalId,
        end: JournalEnd,
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        self.write()?.journal_close(tenant, entry, end, error)
    }

    fn journal_retry(
        &mut self,
        tenant: &str,
        entry: JournalId,
        error: &str,
        again: Duration,
    ) -> Result<(), StoreError> {
        self.write()?.journal_retry(tenant, entry, error, again)
    }

    fn journal_open_on(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Option<JournalEntry>, StoreError> {
        self.read()?.journal_open_on(tenant, object)
    }

    fn journal_due_all_tenants(&mut self, limit: u32) -> Result<Vec<JournalEntry>, StoreError> {
        self.read()?.journal_due_all_tenants(limit)
    }

    fn audit(&mut self, tenant: &str, lines: &[AuditLine]) -> Result<(), StoreError> {
        self.write()?.audit(tenant, lines)
    }

    fn audit_of_object(
        &mut self,
        tenant: &str,
        object: &ObjectId,
    ) -> Result<Vec<Audited>, StoreError> {
        self.read()?.audit_of_object(tenant, object)
    }

    fn commit(mut self: Box<Self>) -> Result<(), StoreError> {
        self.count()?;
        self.inner.take().ok_or(StoreError::Aborted)?.commit()
    }
}
