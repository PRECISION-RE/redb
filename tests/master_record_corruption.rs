//! A malformed master record on disk is refused as a storage corruption when the database opens, never a panic.

use redb::{Database, DatabaseError, StorageBackend, StorageError, TableDefinition, TableHandle};
use std::sync::{Arc, RwLock};

const TABLE: TableDefinition<u64, u64> = TableDefinition::new("rows");

// A backend backed by a shared Vec<u8>, so the test can patch the stored bytes of the master record.
#[derive(Clone, Debug, Default)]
struct PatchBackend {
    inner: Arc<RwLock<Vec<u8>>>,
}

impl PatchBackend {
    // Overwrite the first byte after the first occurrence of `name`, the type byte of its stored definition.
    // Returns whether the name was found.
    fn corrupt_definition_after(&self, name: &[u8], byte: u8) -> bool {
        let mut guard = self.inner.write().unwrap();
        let Some(start) = guard.windows(name.len()).position(|window| window == name) else {
            return false;
        };
        let Some(slot) = guard.get_mut(start + name.len()) else {
            return false;
        };
        *slot = byte;
        true
    }
}

impl StorageBackend for PatchBackend {
    fn len(&self) -> Result<u64, redb::BackendError> {
        Ok(self.inner.read().unwrap().len() as u64)
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), redb::BackendError> {
        let offset = usize::try_from(offset).unwrap();
        let guard = self.inner.read().unwrap();
        if offset + out.len() > guard.len() {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        out.copy_from_slice(&guard[offset..offset + out.len()]);
        Ok(())
    }
    fn set_len(&self, len: u64) -> Result<(), redb::BackendError> {
        self.inner
            .write()
            .unwrap()
            .resize(len.try_into().unwrap(), 0);
        Ok(())
    }
    fn sync_data(&self) -> Result<(), redb::BackendError> {
        Ok(())
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), redb::BackendError> {
        let offset = usize::try_from(offset).unwrap();
        let mut guard = self.inner.write().unwrap();
        if offset + data.len() > guard.len() {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        guard[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }
}

/// A table type byte no table kind uses: the stored definition does not validate.
const INVALID_TABLE_KIND: u8 = 0xFF;

#[test]
fn a_malformed_master_record_is_refused_when_the_database_opens_without_a_panic() {
    let backend = PatchBackend::default();
    {
        let db = Database::builder()
            .create_with_backend(backend.clone())
            .unwrap();
        let txn = db.begin_write().unwrap();
        txn.open_table(TABLE).unwrap().insert(&1u64, &2u64).unwrap();
        txn.commit().unwrap();
    }
    assert!(
        backend.corrupt_definition_after(TABLE.name().as_bytes(), INVALID_TABLE_KIND),
        "could not locate the stored definition of the table"
    );

    // The open walks the master records through their typed decoding: a malformed one is a storage refusal.
    let reopened = Database::builder().create_with_backend(backend.clone());
    assert!(
        matches!(
            reopened,
            Err(DatabaseError::Storage(StorageError::Corrupted(_)))
        ),
        "the open refuses the malformed record as corruption"
    );
}
