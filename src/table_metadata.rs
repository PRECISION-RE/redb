use crate::tree_store::BtreeHeader;
use crate::{Key, StorageError, Value};
use core::fmt;
use core::str::Utf8Error;

/// The physical kind of a table.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum TableKind {
    Normal,
    Multimap,
}

/// The byte range containing invalid metadata.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum MetadataField {
    Name,
    Definition,
    KeyType,
    ValueType,
}

/// Failure while inspecting table metadata without owned decoding.
#[derive(Debug)]
pub enum TableMetadataError {
    Storage(StorageError),
    Truncated {
        offset: usize,
        requested: usize,
        available: usize,
    },
    InvalidTag {
        field: MetadataField,
        offset: usize,
        value: u8,
    },
    InvalidUtf8 {
        field: MetadataField,
        offset: usize,
        source: Utf8Error,
    },
    KindMismatch {
        actual: TableKind,
    },
    KeyTypeMismatch,
    ValueTypeMismatch,
    KeyWidthMismatch {
        actual: Option<usize>,
        expected: Option<usize>,
    },
    ValueWidthMismatch {
        actual: Option<usize>,
        expected: Option<usize>,
    },
    AlignmentMismatch {
        field: MetadataField,
        actual: usize,
    },
    TableOpen,
    TransactionPoisoned,
    MetadataLockPoisoned,
}

impl From<StorageError> for TableMetadataError {
    fn from(source: StorageError) -> Self {
        Self::Storage(source)
    }
}

impl fmt::Display for TableMetadataError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(_) => f.write_str("table metadata storage failure"),
            Self::Truncated {
                offset,
                requested,
                available,
            } => write!(
                f,
                "metadata at byte {offset} needs {requested} bytes, with {available} available"
            ),
            Self::InvalidTag {
                field,
                offset,
                value,
            } => write!(f, "invalid {field:?} tag {value} at byte {offset}"),
            Self::InvalidUtf8 { field, offset, .. } => {
                write!(f, "invalid UTF-8 in {field:?} at byte {offset}")
            }
            Self::KindMismatch { actual } => write!(f, "expected a normal table, found {actual:?}"),
            Self::KeyTypeMismatch => f.write_str("table key type mismatch"),
            Self::ValueTypeMismatch => f.write_str("table value type mismatch"),
            Self::KeyWidthMismatch { actual, expected } => {
                write!(f, "table key width {actual:?} differs from {expected:?}")
            }
            Self::ValueWidthMismatch { actual, expected } => {
                write!(f, "table value width {actual:?} differs from {expected:?}")
            }
            Self::AlignmentMismatch { field, actual } => {
                write!(f, "unsupported {field:?} alignment {actual}")
            }
            Self::TableOpen => f.write_str("a mutable table handle prevents inspection"),
            Self::TransactionPoisoned => f.write_str("write transaction is poisoned"),
            Self::MetadataLockPoisoned => f.write_str("transaction metadata lock is poisoned"),
        }
    }
}

impl core::error::Error for TableMetadataError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Storage(source) => Some(source),
            Self::InvalidUtf8 { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Guard-held bytes; obtaining their lengths does not decode names or type identities.
#[derive(Copy, Clone)]
pub struct RawTableMetadata<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) definition: &'a [u8],
    pub(crate) staged: Option<(Option<BtreeHeader>, u64)>,
}

impl<'a> RawTableMetadata<'a> {
    /// The original table-name bytes, before UTF-8 validation.
    pub fn name_bytes(&self) -> &'a [u8] {
        self.name
    }

    /// The original serialized definition, before framing or type validation.
    pub fn definition_bytes(&self) -> &'a [u8] {
        self.definition
    }

    /// Validate the framing and borrow type identities without allocating.
    pub fn validate(&self) -> Result<TableMetadata<'a>, TableMetadataError> {
        let name = text(self.name, MetadataField::Name, 0)?;
        let mut cursor = MetadataCursor {
            bytes: self.definition,
            offset: 0,
        };
        let kind = match cursor.array::<1>()?[0] {
            3 => TableKind::Normal,
            4 => TableKind::Multimap,
            value => {
                return Err(TableMetadataError::InvalidTag {
                    field: MetadataField::Definition,
                    offset: 0,
                    value,
                });
            }
        };
        let mut length = u64::from_le_bytes(cursor.array()?);
        let root_present = cursor.flag()?;
        let root_bytes = cursor.array::<{ BtreeHeader::serialized_size() }>()?;
        let mut root = root_present.then(|| BtreeHeader::from_le_bytes(root_bytes));
        let key_fixed = cursor.flag()?;
        let key_width = u32::from_le_bytes(cursor.array()?) as usize;
        let value_fixed = cursor.flag()?;
        let value_width = u32::from_le_bytes(cursor.array()?) as usize;
        let key_alignment = u32::from_le_bytes(cursor.array()?) as usize;
        let value_alignment = u32::from_le_bytes(cursor.array()?) as usize;
        let key_type_len = u32::from_le_bytes(cursor.array()?) as usize;
        let key_type_offset = cursor.offset;
        let key_type = cursor.take(key_type_len)?;
        let value_type_offset = cursor.offset;
        let value_type = cursor.take(cursor.bytes.len() - cursor.offset)?;
        validate_type(key_type, MetadataField::KeyType, key_type_offset)?;
        validate_type(value_type, MetadataField::ValueType, value_type_offset)?;
        if let Some((staged_root, staged_length)) = self.staged {
            root = staged_root;
            length = staged_length;
        }
        Ok(TableMetadata {
            name,
            kind,
            length,
            root,
            key_width: key_fixed.then_some(key_width),
            value_width: value_fixed.then_some(value_width),
            key_alignment,
            value_alignment,
            key_type,
            value_type,
        })
    }
}

/// Validated table framing with borrowed serialized type identities.
#[derive(Copy, Clone)]
pub struct TableMetadata<'a> {
    name: &'a str,
    kind: TableKind,
    length: u64,
    pub(crate) root: Option<BtreeHeader>,
    key_width: Option<usize>,
    value_width: Option<usize>,
    key_alignment: usize,
    value_alignment: usize,
    key_type: &'a [u8],
    value_type: &'a [u8],
}

impl<'a> TableMetadata<'a> {
    /// The validated physical table name.
    pub fn name(&self) -> &'a str {
        self.name
    }
    /// The normal or multimap kind.
    pub fn kind(&self) -> TableKind {
        self.kind
    }
    /// The effective row count, including closed-handle staged changes.
    pub fn len(&self) -> u64 {
        self.length
    }
    /// Whether the effective table has no rows.
    pub fn is_empty(&self) -> bool {
        self.length == 0
    }
    /// The key type's classification byte and UTF-8 name.
    pub fn key_type_bytes(&self) -> &'a [u8] {
        self.key_type
    }
    /// The value type's classification byte and UTF-8 name.
    pub fn value_type_bytes(&self) -> &'a [u8] {
        self.value_type
    }
    /// The declared fixed key width.
    pub fn key_width(&self) -> Option<usize> {
        self.key_width
    }
    /// The declared fixed value width.
    pub fn value_width(&self) -> Option<usize> {
        self.value_width
    }

    pub(crate) fn to_definition(self) -> crate::tree_store::InternalTableDefinition {
        use crate::tree_store::InternalTableDefinition;
        let key_type = crate::TypeName::from_bytes(self.key_type);
        let value_type = crate::TypeName::from_bytes(self.value_type);
        match self.kind {
            TableKind::Normal => InternalTableDefinition::Normal {
                table_root: self.root,
                table_length: self.length,
                fixed_key_size: self.key_width,
                fixed_value_size: self.value_width,
                key_alignment: self.key_alignment,
                value_alignment: self.value_alignment,
                key_type,
                value_type,
            },
            TableKind::Multimap => InternalTableDefinition::Multimap {
                table_root: self.root,
                table_length: self.length,
                fixed_key_size: self.key_width,
                fixed_value_size: self.value_width,
                key_alignment: self.key_alignment,
                value_alignment: self.value_alignment,
                key_type,
                value_type,
            },
        }
    }

    pub(crate) fn check_normal<K: Key, V: Value>(&self) -> Result<(), TableMetadataError> {
        if self.kind != TableKind::Normal {
            return Err(TableMetadataError::KindMismatch { actual: self.kind });
        }
        if !K::type_name().matches_serialized(self.key_type) {
            return Err(TableMetadataError::KeyTypeMismatch);
        }
        if !V::type_name().matches_serialized(self.value_type) {
            return Err(TableMetadataError::ValueTypeMismatch);
        }
        if self.key_width != K::fixed_width() {
            return Err(TableMetadataError::KeyWidthMismatch {
                actual: self.key_width,
                expected: K::fixed_width(),
            });
        }
        if self.value_width != V::fixed_width() {
            return Err(TableMetadataError::ValueWidthMismatch {
                actual: self.value_width,
                expected: V::fixed_width(),
            });
        }
        if self.key_alignment != 1 {
            return Err(TableMetadataError::AlignmentMismatch {
                field: MetadataField::KeyType,
                actual: self.key_alignment,
            });
        }
        if self.value_alignment != 1 {
            return Err(TableMetadataError::AlignmentMismatch {
                field: MetadataField::ValueType,
                actual: self.value_alignment,
            });
        }
        Ok(())
    }
}

fn text(bytes: &[u8], field: MetadataField, offset: usize) -> Result<&str, TableMetadataError> {
    core::str::from_utf8(bytes).map_err(|source| TableMetadataError::InvalidUtf8 {
        field,
        offset,
        source,
    })
}

fn validate_type(
    bytes: &[u8],
    field: MetadataField,
    offset: usize,
) -> Result<(), TableMetadataError> {
    let Some((&classification, name)) = bytes.split_first() else {
        return Err(TableMetadataError::Truncated {
            offset,
            requested: 1,
            available: 0,
        });
    };
    if !(1..=4).contains(&classification) {
        return Err(TableMetadataError::InvalidTag {
            field,
            offset,
            value: classification,
        });
    }
    text(name, field, offset + 1)?;
    Ok(())
}

struct MetadataCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> MetadataCursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], TableMetadataError> {
        let available = self.bytes.len() - self.offset;
        if length > available {
            return Err(TableMetadataError::Truncated {
                offset: self.offset,
                requested: length,
                available,
            });
        }
        let end = self.offset + length;
        let bytes = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], TableMetadataError> {
        let mut bytes = [0; N];
        bytes.copy_from_slice(self.take(N)?);
        Ok(bytes)
    }

    fn flag(&mut self) -> Result<bool, TableMetadataError> {
        let offset = self.offset;
        match self.array::<1>()?[0] {
            0 => Ok(false),
            1 => Ok(true),
            value => Err(TableMetadataError::InvalidTag {
                field: MetadataField::Definition,
                offset,
                value,
            }),
        }
    }
}

impl fmt::Debug for RawTableMetadata<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RawTableMetadata")
            .field("name_bytes", &self.name.len())
            .field("definition_bytes", &self.definition.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for TableMetadata<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TableMetadata")
            .field("name_bytes", &self.name.len())
            .field("kind", &self.kind)
            .field("rows", &self.length)
            .field("key_type_bytes", &self.key_type.len())
            .field("value_type_bytes", &self.value_type.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Database, ReadableDatabase, TableDefinition};
    use core::ops::ControlFlow;

    fn definition() -> alloc::vec::Vec<u8> {
        let db = Database::builder()
            .create_with_backend(crate::backends::InMemoryBackend::new())
            .unwrap();
        let txn = db.begin_write().unwrap();
        drop(
            txn.open_table(TableDefinition::<u64, u64>::new("table"))
                .unwrap(),
        );
        txn.commit().unwrap();
        let read = db.begin_read().unwrap();
        let mut encoded = None;
        assert_eq!(
            read.visit_table_metadata(&mut |raw| {
                encoded = Some(raw.definition_bytes().to_vec());
                ControlFlow::Break(())
            })
            .unwrap(),
            ControlFlow::Break(())
        );
        encoded.unwrap()
    }

    #[test]
    fn truncated_framing_reports_the_exact_bounded_range_without_panicking() {
        let encoded = definition();
        let fixed_prefix = 1
            + size_of::<u64>()
            + 1
            + BtreeHeader::serialized_size()
            + 2 * (1 + size_of::<u32>())
            + 3 * size_of::<u32>();
        for length in 0..fixed_prefix {
            let error = RawTableMetadata {
                name: b"table",
                definition: &encoded[..length],
                staged: None,
            }
            .validate()
            .unwrap_err();
            let TableMetadataError::Truncated {
                offset,
                requested,
                available,
            } = error
            else {
                panic!("expected a bounded truncation")
            };
            assert_eq!(offset + available, length);
            assert!(requested > available);
        }
        let mut invalid = encoded.clone();
        let length_offset = fixed_prefix - size_of::<u32>();
        invalid[length_offset..fixed_prefix].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            RawTableMetadata { name: b"table", definition: &invalid, staged: None }.validate(),
            Err(TableMetadataError::Truncated { offset, requested, .. })
                if offset == fixed_prefix && requested == u32::MAX as usize
        ));
    }

    #[test]
    fn invalid_kind_flags_and_utf8_preserve_typed_causes_without_name_copies() {
        let encoded = definition();
        let mut invalid = encoded.clone();
        invalid[0] = 255;
        assert!(matches!(
            RawTableMetadata {
                name: b"table",
                definition: &invalid,
                staged: None
            }
            .validate(),
            Err(TableMetadataError::InvalidTag {
                field: MetadataField::Definition,
                offset: 0,
                value: 255
            })
        ));
        invalid.copy_from_slice(&encoded);
        let flag_offset = 1 + size_of::<u64>();
        invalid[flag_offset] = 2;
        assert!(matches!(
            RawTableMetadata { name: b"table", definition: &invalid, staged: None }.validate(),
            Err(TableMetadataError::InvalidTag { offset, value: 2, .. }) if offset == flag_offset
        ));
        let error = RawTableMetadata {
            name: &[255],
            definition: &encoded,
            staged: None,
        }
        .validate()
        .unwrap_err();
        assert!(matches!(
            error,
            TableMetadataError::InvalidUtf8 {
                field: MetadataField::Name,
                offset: 0,
                ..
            }
        ));
        assert!(
            core::error::Error::source(&error)
                .unwrap()
                .is::<Utf8Error>()
        );
        invalid.copy_from_slice(&encoded);
        *invalid.last_mut().unwrap() = 255;
        assert!(matches!(
            RawTableMetadata {
                name: b"table",
                definition: &invalid,
                staged: None
            }
            .validate(),
            Err(TableMetadataError::InvalidUtf8 {
                field: MetadataField::ValueType,
                ..
            })
        ));
    }

    #[test]
    fn width_and_alignment_refusals_preserve_exact_fields_without_owned_types() {
        let encoded = definition();
        let key_width = 1 + size_of::<u64>() + 1 + BtreeHeader::serialized_size() + 1;
        let value_width = key_width + size_of::<u32>() + 1;
        let key_alignment = value_width + size_of::<u32>();
        let value_alignment = key_alignment + size_of::<u32>();
        for (field, offset, width) in [
            (MetadataField::KeyType, key_width, true),
            (MetadataField::ValueType, value_width, true),
            (MetadataField::KeyType, key_alignment, false),
            (MetadataField::ValueType, value_alignment, false),
        ] {
            let mut invalid = encoded.clone();
            invalid[offset..offset + size_of::<u32>()]
                .copy_from_slice(&if width { 7u32 } else { 2u32 }.to_le_bytes());
            crate::types::OWNED_TYPE_DECODES.with(|count| count.set(0));
            let error = RawTableMetadata {
                name: b"table",
                definition: &invalid,
                staged: None,
            }
            .validate()
            .unwrap()
            .check_normal::<u64, u64>()
            .unwrap_err();
            match (field, width, error) {
                (
                    MetadataField::KeyType,
                    true,
                    TableMetadataError::KeyWidthMismatch {
                        actual: Some(7),
                        expected: Some(8),
                    },
                )
                | (
                    MetadataField::ValueType,
                    true,
                    TableMetadataError::ValueWidthMismatch {
                        actual: Some(7),
                        expected: Some(8),
                    },
                )
                | (
                    MetadataField::KeyType,
                    false,
                    TableMetadataError::AlignmentMismatch {
                        field: MetadataField::KeyType,
                        actual: 2,
                    },
                )
                | (
                    MetadataField::ValueType,
                    false,
                    TableMetadataError::AlignmentMismatch {
                        field: MetadataField::ValueType,
                        actual: 2,
                    },
                ) => {}
                unexpected => panic!("wrong metadata refusal: {unexpected:?}"),
            }
            crate::types::OWNED_TYPE_DECODES.with(|count| assert_eq!(count.get(), 0));
        }
    }

    #[test]
    fn empty_and_invalid_type_classifications_preserve_exact_ranges_without_owned_types() {
        let encoded = definition();
        let key_length_offset = 1
            + size_of::<u64>()
            + 1
            + BtreeHeader::serialized_size()
            + 2 * (1 + size_of::<u32>())
            + 2 * size_of::<u32>();
        let key_offset = key_length_offset + size_of::<u32>();
        let key_length =
            u32::from_le_bytes(encoded[key_length_offset..key_offset].try_into().unwrap()) as usize;
        let value_offset = key_offset + key_length;
        for field in [MetadataField::KeyType, MetadataField::ValueType] {
            for classification in [None, Some(0), Some(u8::MAX)] {
                let mut invalid = encoded.clone();
                let offset = if field == MetadataField::KeyType {
                    key_offset
                } else {
                    value_offset
                };
                if let Some(value) = classification {
                    invalid[offset] = value;
                } else if field == MetadataField::KeyType {
                    drop(invalid.drain(key_offset..value_offset));
                    invalid[key_length_offset..key_offset].copy_from_slice(&0u32.to_le_bytes());
                } else {
                    invalid.truncate(value_offset);
                }
                crate::types::OWNED_TYPE_DECODES.with(|count| count.set(0));
                let error = RawTableMetadata {
                    name: b"table",
                    definition: &invalid,
                    staged: None,
                }
                .validate()
                .unwrap_err();
                if let Some(value) = classification {
                    assert!(matches!(
                        error,
                        TableMetadataError::InvalidTag { field: actual_field, offset: actual_offset, value: actual_value }
                            if actual_field == field && actual_offset == offset && actual_value == value
                    ));
                } else {
                    assert!(matches!(
                        error,
                        TableMetadataError::Truncated { offset: actual_offset, requested: 1, available: 0 }
                            if actual_offset == offset
                    ));
                }
                crate::types::OWNED_TYPE_DECODES.with(|count| assert_eq!(count.get(), 0));
            }
        }
    }

    #[derive(Debug)]
    struct ReadFailureBackend {
        inner: crate::backends::InMemoryBackend,
        fail: alloc::sync::Arc<core::sync::atomic::AtomicBool>,
    }

    impl crate::StorageBackend for ReadFailureBackend {
        fn len(&self) -> Result<u64, crate::BackendError> {
            self.inner.len()
        }
        fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), crate::BackendError> {
            if self.fail.load(core::sync::atomic::Ordering::SeqCst) {
                return Err(crate::BackendError::Other(
                    "injected metadata read failure".into(),
                ));
            }
            self.inner.read(offset, out)
        }
        fn set_len(&self, len: u64) -> Result<(), crate::BackendError> {
            self.inner.set_len(len)
        }
        fn sync_data(&self) -> Result<(), crate::BackendError> {
            self.inner.sync_data()
        }
        fn write(&self, offset: u64, bytes: &[u8]) -> Result<(), crate::BackendError> {
            self.inner.write(offset, bytes)
        }
    }

    #[test]
    fn backend_failure_stays_typed_and_never_reports_successful_empty_metadata() {
        use core::sync::atomic::{AtomicBool, Ordering};
        let fail = alloc::sync::Arc::new(AtomicBool::new(false));
        let mut builder = Database::builder();
        builder.set_cache_size(0);
        let db = builder
            .create_with_backend(ReadFailureBackend {
                inner: crate::backends::InMemoryBackend::new(),
                fail: fail.clone(),
            })
            .unwrap();
        let txn = db.begin_write().unwrap();
        for index in 0..256 {
            drop(
                txn.open_table(TableDefinition::<u64, u64>::new(&format!(
                    "table-{index:04}"
                )))
                .unwrap(),
            );
        }
        txn.commit().unwrap();
        let read = db.begin_read().unwrap();
        fail.store(true, Ordering::SeqCst);
        let mut visits = 0;
        let error = read
            .visit_table_metadata(&mut |_| {
                visits += 1;
                ControlFlow::Continue(())
            })
            .unwrap_err();
        assert!(matches!(error, TableMetadataError::Storage(_)));
        assert!(core::error::Error::source(&error).is_some());
        assert_eq!(visits, 0);
        fail.store(false, Ordering::SeqCst);
    }
}
