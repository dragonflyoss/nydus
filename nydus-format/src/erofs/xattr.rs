//! EROFS extended attributes ([`XattrEntry`]) and Nydus internal xattr keys.
//!
//! Covers the EROFS prefix table (`EROFS_XATTR_INDEX_*`), on-disk ibody sizing
//! and `i_xattr_icount` encoding, canonical entry ordering, and Nydus internal
//! metadata stored under `trusted.nydus.*`.

use crate::erofs::{
    EROFS_XATTR_ENTRY_HEADER_SIZE, EROFS_XATTR_IBODY_HEADER_SIZE, EROFS_XATTR_INDEX_LUSTRE,
    EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
    EROFS_XATTR_INDEX_SECURITY, EROFS_XATTR_INDEX_TRUSTED, EROFS_XATTR_INDEX_USER,
};
use crate::error::{Error, Result};

/// On-disk byte alignment of EROFS xattr entries and `i_xattr_icount` units
/// (`EROFS_XATTR_ALIGN` in the kernel).
const EROFS_XATTR_ALIGNMENT: usize = 4;

/// Built-in EROFS xattr name prefixes indexed by `EROFS_XATTR_INDEX_*`.
const EROFS_XATTR_PREFIXES: [(u8, &[u8]); 6] = [
    (EROFS_XATTR_INDEX_USER, b"user."),
    (
        EROFS_XATTR_INDEX_POSIX_ACL_ACCESS,
        b"system.posix_acl_access",
    ),
    (
        EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
        b"system.posix_acl_default",
    ),
    (EROFS_XATTR_INDEX_TRUSTED, b"trusted."),
    (EROFS_XATTR_INDEX_LUSTRE, b"lustre."),
    (EROFS_XATTR_INDEX_SECURITY, b"security."),
];

/// Suffix prefix behind `trusted.` reserved for Nydus internal xattrs
/// (`trusted.nydus.*`).
pub const NYDUS_XATTR_PREFIX: &[u8] = b"nydus.";

/// High bit of `e_name_index` marking a long xattr name prefix table entry.
pub const EROFS_XATTR_LONG_PREFIX: u8 = 0x80;

/// Mask of the long xattr prefix table index in `e_name_index`.
pub const EROFS_XATTR_LONG_PREFIX_MASK: u8 = 0x7f;

/// Long xattr prefix table index assigned to the ishare fingerprint xattr.
pub const EROFS_FINGERPRINT_XATTR_PREFIX_ID: u8 = 0;

/// Short xattr prefix base index of `trusted.erofs.fingerprint`.
pub const EROFS_FINGERPRINT_XATTR_BASE_INDEX: u8 = EROFS_XATTR_INDEX_TRUSTED;

/// Infix appended to the short `trusted.` prefix for the fingerprint xattr.
pub const EROFS_FINGERPRINT_XATTR_INFIX: &[u8] = b"erofs.fingerprint";

/// Full on-disk name of the EROFS ishare fingerprint xattr.
pub const EROFS_FINGERPRINT_XATTR_NAME: &[u8] = b"trusted.erofs.fingerprint";

/// Size of the SHA-256 fingerprint value.
pub const EROFS_FINGERPRINT_SIZE: usize = 32;

/// Returns whether `name` is the EROFS ishare fingerprint xattr name.
pub fn is_fingerprint_name(name: &[u8]) -> bool {
    name == EROFS_FINGERPRINT_XATTR_NAME
}

/// Returns the built-in short prefix of `name_index`, empty when unknown.
pub fn short_prefix(name_index: u8) -> &'static [u8] {
    EROFS_XATTR_PREFIXES
        .iter()
        .find(|(index, _)| *index == name_index)
        .map_or(&[], |(_, prefix)| *prefix)
}

/// Serializes the single plain long-prefix record for the ishare fingerprint
/// xattr, padded to the 4-byte metadata alignment.
///
/// Kernel `erofs_read_metadata()` reads the leading `__le16` as the payload
/// length: the record is `[le16 len][u8 base_index][infix]`, where `len` is
/// `1 + infix.len()` and excludes both the length field and alignment bytes.
pub fn fingerprint_prefix_record() -> Vec<u8> {
    let payload_len = 1 + EROFS_FINGERPRINT_XATTR_INFIX.len();
    let mut record = Vec::with_capacity(4 + payload_len);
    record.extend_from_slice(&(payload_len as u16).to_le_bytes());
    record.push(EROFS_FINGERPRINT_XATTR_BASE_INDEX);
    record.extend_from_slice(EROFS_FINGERPRINT_XATTR_INFIX);
    while record.len() % EROFS_XATTR_ALIGNMENT != 0 {
        record.push(0);
    }
    record
}

/// Root xattr key listing prefetch blob indices
/// (`trusted.nydus.prefetch.blobs`).
pub const NYDUS_XATTR_PREFETCH_BLOBS: &[u8] = b"prefetch.blobs";

/// Root xattr key marking an image with no user xattrs
/// (`trusted.nydus.no_xattr`).
pub const NYDUS_XATTR_NO_XATTR: &[u8] = b"no_xattr";

/// Key prefix behind `trusted.nydus.` reserved for per-layer merge hints
/// (`trusted.nydus.merge.*`).
///
/// Written by `nydus build --source-type tar`, consumed and stripped by
/// `nydus merge`, and hidden by FUSE.
pub const NYDUS_XATTR_MERGE_PREFIX: &[u8] = b"merge.";

/// Merge hint marking an implicitly synthesized directory
/// (`trusted.nydus.merge.dir.implicit`).
pub const NYDUS_XATTR_MERGE_DIR_IMPLICIT: &[u8] = b"merge.dir.implicit";

/// Merge hint marking an explicit directory promoted from an earlier implicit
/// directory (`trusted.nydus.merge.dir.promoted`, 4-byte LE creation order).
pub const NYDUS_XATTR_MERGE_DIR_PROMOTED: &[u8] = b"merge.dir.promoted";

/// Merge hint marking an implicit whiteout-named directory that also carries a
/// whiteout or opaque event (`trusted.nydus.merge.dir.whiteout`).
pub const NYDUS_XATTR_MERGE_DIR_WHITEOUT: &[u8] = b"merge.dir.whiteout";

/// Merge hint recording a tar member's arrival order
/// (`trusted.nydus.merge.tar.order`, 4-byte LE `u32`).
pub const NYDUS_XATTR_MERGE_TAR_ORDER: &[u8] = b"merge.tar.order";

/// Merge hint recording a cross-directory hardlink's original parent path
/// (`trusted.nydus.merge.link.origin`, `/`-separated relative path, empty for
/// root).
pub const NYDUS_XATTR_MERGE_LINK_ORIGIN: &[u8] = b"merge.link.origin";

/// Merge hint recording explicitly cleared POSIX ACLs
/// (`trusted.nydus.merge.acl.clear`, 1-byte bitmask of [`NYDUS_ACL_ACCESS_BIT`]
/// and [`NYDUS_ACL_DEFAULT_BIT`]).
pub const NYDUS_XATTR_MERGE_ACL_CLEAR: &[u8] = b"merge.acl.clear";

/// Merge hint recording POSIX ACLs synthesized from a same-layer parent default
/// ACL (`trusted.nydus.merge.acl.inherited`, 1-byte bitmask of
/// [`NYDUS_ACL_ACCESS_BIT`] and [`NYDUS_ACL_DEFAULT_BIT`]).
pub const NYDUS_XATTR_MERGE_ACL_INHERITED: &[u8] = b"merge.acl.inherited";

/// Merge hint marking a promoted directory whose tar UID was `-1`
/// (`trusted.nydus.merge.uid.inherit`).
pub const NYDUS_XATTR_MERGE_UID_INHERIT: &[u8] = b"merge.uid.inherit";

/// Merge hint marking an inode whose tar GID was `-1`
/// (`trusted.nydus.merge.gid.inherit`).
pub const NYDUS_XATTR_MERGE_GID_INHERIT: &[u8] = b"merge.gid.inherit";

/// Bit in [`NYDUS_XATTR_MERGE_ACL_CLEAR`] and
/// [`NYDUS_XATTR_MERGE_ACL_INHERITED`] for `system.posix_acl_access`.
pub const NYDUS_ACL_ACCESS_BIT: u8 = 0x01;

/// Bit in [`NYDUS_XATTR_MERGE_ACL_CLEAR`] and
/// [`NYDUS_XATTR_MERGE_ACL_INHERITED`] for `system.posix_acl_default`.
pub const NYDUS_ACL_DEFAULT_BIT: u8 = 0x02;

/// One extended attribute of an EROFS inode: the prefix index, the name suffix
/// after that prefix, and the raw value bytes.
///
/// On disk, inline xattrs follow the inode header as one
/// `erofs_xattr_ibody_header` followed by 4-byte-aligned `erofs_xattr_entry`
/// records:
///
/// ```text
/// erofs_xattr_ibody_header (12 bytes)
///   erofs_xattr_entry (4-byte header + suffix + value, padded to 4 bytes)
///   ...
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XattrEntry {
    /// One of the `EROFS_XATTR_INDEX_*` prefix indices.
    pub name_index: u8,

    /// The xattr name suffix after the indexed prefix.
    pub suffix: Vec<u8>,

    /// The raw xattr value bytes.
    pub value: Vec<u8>,
}

/// Implements EROFS xattr encoding, sizing, ordering, and POSIX ACL helpers.
impl XattrEntry {
    /// Splits the full xattr `name` on the EROFS prefix table.
    ///
    /// Returns [`Error::InvalidParameter`] when no prefix matches, when a
    /// namespace prefix has an empty suffix, or when a POSIX ACL name carries
    /// trailing bytes.
    pub fn new(name: &[u8], value: impl Into<Vec<u8>>) -> Result<Self> {
        let (name_index, suffix) = EROFS_XATTR_PREFIXES
            .iter()
            .find_map(|(name_index, prefix)| Some((*name_index, name.strip_prefix(*prefix)?)))
            .ok_or_else(|| {
                Error::InvalidParameter(format!(
                    "unsupported EROFS xattr name prefix {:?}",
                    String::from_utf8_lossy(name)
                ))
            })?;

        match name_index {
            EROFS_XATTR_INDEX_POSIX_ACL_ACCESS | EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT
                if !suffix.is_empty() =>
            {
                return Err(Error::InvalidParameter(format!(
                    "POSIX ACL xattr name {:?} must not carry a suffix",
                    String::from_utf8_lossy(name)
                )));
            }
            EROFS_XATTR_INDEX_USER
            | EROFS_XATTR_INDEX_TRUSTED
            | EROFS_XATTR_INDEX_LUSTRE
            | EROFS_XATTR_INDEX_SECURITY
                if suffix.is_empty() =>
            {
                return Err(Error::InvalidParameter(format!(
                    "EROFS xattr name {:?} has an empty suffix",
                    String::from_utf8_lossy(name)
                )));
            }
            _ => {}
        }

        Ok(Self {
            name_index,
            suffix: suffix.to_vec(),
            value: value.into(),
        })
    }

    /// Creates a POSIX access ACL xattr entry (`system.posix_acl_access`).
    pub fn new_posix_acl_access(value: impl Into<Vec<u8>>) -> Self {
        Self {
            name_index: EROFS_XATTR_INDEX_POSIX_ACL_ACCESS,
            suffix: Vec::new(),
            value: value.into(),
        }
    }

    /// Creates a POSIX default ACL xattr entry (`system.posix_acl_default`).
    pub fn new_posix_acl_default(value: impl Into<Vec<u8>>) -> Self {
        Self {
            name_index: EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
            suffix: Vec::new(),
            value: value.into(),
        }
    }

    /// Rebuilds the full xattr name from its prefix index and suffix.
    ///
    /// An unknown prefix index contributes no prefix. A long-prefix entry
    /// resolves through the long xattr prefix table when it names the ishare
    /// fingerprint entry, and keeps its suffix otherwise.
    pub fn name(&self) -> Vec<u8> {
        if self.name_index & EROFS_XATTR_LONG_PREFIX != 0 {
            if self.name_index & EROFS_XATTR_LONG_PREFIX_MASK == EROFS_FINGERPRINT_XATTR_PREFIX_ID {
                return EROFS_FINGERPRINT_XATTR_NAME.to_vec();
            }
            return self.suffix.clone();
        }

        let prefix = EROFS_XATTR_PREFIXES
            .iter()
            .find(|(name_index, _)| *name_index == self.name_index)
            .map_or(&[][..], |(_, prefix)| *prefix);

        [prefix, &self.suffix].concat()
    }

    /// Returns the entry's aligned on-disk size: the 4-byte header, suffix,
    /// and value rounded up to [`EROFS_XATTR_ALIGNMENT`].
    pub fn size(&self) -> usize {
        (EROFS_XATTR_ENTRY_HEADER_SIZE + self.suffix.len() + self.value.len())
            .next_multiple_of(EROFS_XATTR_ALIGNMENT)
    }

    /// Returns the inline xattr ibody size of `entries`: the 12-byte ibody
    /// header plus every entry, or zero when `entries` is empty.
    pub fn ibody_size(entries: &[Self]) -> usize {
        if entries.is_empty() {
            return 0;
        }

        EROFS_XATTR_IBODY_HEADER_SIZE + entries.iter().map(Self::size).sum::<usize>()
    }

    /// Returns the `i_xattr_icount` for `entries`, the inverse of
    /// [`super::ErofsInode::xattr_size`].
    pub fn icount(entries: &[Self]) -> u16 {
        match Self::ibody_size(entries) {
            0 => 0,
            size => ((size - EROFS_XATTR_IBODY_HEADER_SIZE) / EROFS_XATTR_ALIGNMENT + 1) as u16,
        }
    }

    /// Sorts xattr entries into canonical EROFS order `(name_index, suffix)`.
    pub fn sort(entries: &mut [Self]) {
        entries.sort_by(|left, right| {
            (left.name_index, &left.suffix).cmp(&(right.name_index, &right.suffix))
        });
    }

    /// Returns whether this entry is `system.posix_acl_access`.
    pub fn is_posix_acl_access(&self) -> bool {
        self.name_index == EROFS_XATTR_INDEX_POSIX_ACL_ACCESS && self.suffix.is_empty()
    }

    /// Returns whether this entry is `system.posix_acl_default`.
    pub fn is_posix_acl_default(&self) -> bool {
        self.name_index == EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT && self.suffix.is_empty()
    }
}

/// Implements the EROFS ishare fingerprint xattr
/// (`trusted.erofs.fingerprint`).
impl XattrEntry {
    /// Creates the ishare fingerprint xattr referencing the long prefix table
    /// entry at [`EROFS_FINGERPRINT_XATTR_PREFIX_ID`].
    pub fn new_fingerprint(value: [u8; EROFS_FINGERPRINT_SIZE]) -> Self {
        Self {
            name_index: EROFS_XATTR_LONG_PREFIX | EROFS_FINGERPRINT_XATTR_PREFIX_ID,
            suffix: Vec::new(),
            value: value.to_vec(),
        }
    }

    /// Returns the fingerprint digest of this entry when it is the ishare
    /// fingerprint xattr, in either its long-prefix or plain encoding.
    pub fn fingerprint_digest(&self) -> Option<[u8; EROFS_FINGERPRINT_SIZE]> {
        if !self.is_erofs_fingerprint() || self.value.len() != EROFS_FINGERPRINT_SIZE {
            return None;
        }

        let mut digest = [0u8; EROFS_FINGERPRINT_SIZE];
        digest.copy_from_slice(&self.value);
        Some(digest)
    }

    /// Resolves a long-prefix entry through the on-disk prefix table, rewriting
    /// it into the plain `(base_index, infix)` encoding when the base is one of
    /// the built-in prefixes. An unknown base keeps the long form with the full
    /// name as its suffix, so [`Self::name`] still answers it.
    pub fn resolve_long_prefix(&mut self, prefixes: &[Vec<u8>]) {
        if self.name_index & EROFS_XATTR_LONG_PREFIX == 0 {
            return;
        }
        let id = usize::from(self.name_index & EROFS_XATTR_LONG_PREFIX_MASK);
        let Some(full) = prefixes.get(id) else {
            return;
        };

        if let Some((base_index, infix)) =
            EROFS_XATTR_PREFIXES.iter().find_map(|(index, prefix)| {
                full.strip_prefix(*prefix)
                    .map(|rest| (*index, rest.to_vec()))
            })
        {
            self.name_index = base_index;
            self.suffix = infix;
            return;
        }

        self.suffix = full.clone();
    }

    /// Returns whether this entry is the long-prefix fingerprint xattr.
    pub fn is_fingerprint(&self) -> bool {
        self.name_index == (EROFS_XATTR_LONG_PREFIX | EROFS_FINGERPRINT_XATTR_PREFIX_ID)
            && self.suffix.is_empty()
            && self.value.len() == EROFS_FINGERPRINT_SIZE
    }

    /// Returns whether this entry is the fingerprint xattr in either its
    /// long-prefix on-disk encoding or a plain `trusted.erofs.fingerprint`
    /// entry, as an input image may carry it.
    pub fn is_erofs_fingerprint(&self) -> bool {
        self.is_fingerprint()
            || (self.name_index == EROFS_FINGERPRINT_XATTR_BASE_INDEX
                && self.suffix == EROFS_FINGERPRINT_XATTR_INFIX)
    }

    /// Returns whether this entry is internal to Nydus/EROFS and must not be
    /// exposed through FUSE or an OCI export, nor count as a user xattr.
    pub fn is_internal(&self) -> bool {
        self.is_nydus() || self.is_erofs_fingerprint()
    }
}

/// Implements Nydus internal xattr construction and inspection.
impl XattrEntry {
    /// Creates a Nydus internal xattr (`trusted.nydus.<key>`) with `value`.
    pub fn new_nydus(key: &[u8], value: impl Into<Vec<u8>>) -> Self {
        Self {
            name_index: EROFS_XATTR_INDEX_TRUSTED,
            suffix: [NYDUS_XATTR_PREFIX, key].concat(),
            value: value.into(),
        }
    }

    /// Returns the key behind `trusted.nydus.` when this entry is a Nydus
    /// internal xattr.
    pub fn nydus_key(&self) -> Option<&[u8]> {
        if self.name_index != EROFS_XATTR_INDEX_TRUSTED {
            return None;
        }

        self.suffix.strip_prefix(NYDUS_XATTR_PREFIX)
    }

    /// Returns whether this entry is a Nydus internal xattr (`trusted.nydus.*`).
    pub fn is_nydus(&self) -> bool {
        self.nydus_key().is_some()
    }

    /// Returns whether this entry is [`NYDUS_XATTR_PREFETCH_BLOBS`].
    pub fn is_nydus_prefetch_blobs(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_PREFETCH_BLOBS)
    }

    /// Returns whether this entry is [`NYDUS_XATTR_NO_XATTR`].
    pub fn is_nydus_no_xattr(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_NO_XATTR)
    }

    /// Returns whether this entry is a per-layer merge hint
    /// (`trusted.nydus.merge.*`).
    pub fn is_nydus_merge(&self) -> bool {
        self.nydus_key()
            .is_some_and(|key| key.starts_with(NYDUS_XATTR_MERGE_PREFIX))
    }

    /// Returns whether this entry is [`NYDUS_XATTR_MERGE_DIR_IMPLICIT`].
    pub fn is_nydus_merge_dir_implicit(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_MERGE_DIR_IMPLICIT)
    }

    /// Returns the 4-byte LE creation order when this entry is
    /// [`NYDUS_XATTR_MERGE_DIR_PROMOTED`].
    pub fn nydus_merge_dir_promoted_order(&self) -> Option<u32> {
        self.nydus_merge_order(NYDUS_XATTR_MERGE_DIR_PROMOTED)
    }

    /// Returns whether this entry is [`NYDUS_XATTR_MERGE_DIR_WHITEOUT`].
    pub fn is_nydus_merge_dir_whiteout(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_MERGE_DIR_WHITEOUT)
    }

    /// Returns the 4-byte LE arrival order when this entry is
    /// [`NYDUS_XATTR_MERGE_TAR_ORDER`].
    pub fn nydus_merge_tar_order(&self) -> Option<u32> {
        self.nydus_merge_order(NYDUS_XATTR_MERGE_TAR_ORDER)
    }

    /// Returns the encoded parent path when this entry is
    /// [`NYDUS_XATTR_MERGE_LINK_ORIGIN`].
    pub fn nydus_merge_link_origin(&self) -> Option<&[u8]> {
        if self.nydus_key() != Some(NYDUS_XATTR_MERGE_LINK_ORIGIN) {
            return None;
        }

        Some(self.value.as_slice())
    }

    /// Returns the 1-byte bitmask when this entry is
    /// [`NYDUS_XATTR_MERGE_ACL_CLEAR`].
    pub fn nydus_merge_acl_clear_mask(&self) -> Option<u8> {
        self.nydus_merge_acl_mask(NYDUS_XATTR_MERGE_ACL_CLEAR)
    }

    /// Returns the 1-byte bitmask when this entry is
    /// [`NYDUS_XATTR_MERGE_ACL_INHERITED`].
    pub fn nydus_merge_acl_inherited_mask(&self) -> Option<u8> {
        self.nydus_merge_acl_mask(NYDUS_XATTR_MERGE_ACL_INHERITED)
    }

    /// Returns whether this entry is [`NYDUS_XATTR_MERGE_UID_INHERIT`].
    pub fn is_nydus_merge_uid_inherit(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_MERGE_UID_INHERIT)
    }

    /// Returns whether this entry is [`NYDUS_XATTR_MERGE_GID_INHERIT`].
    pub fn is_nydus_merge_gid_inherit(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_MERGE_GID_INHERIT)
    }

    /// Decodes a little-endian merge order payload when this entry matches
    /// `key`.
    fn nydus_merge_order(&self, key: &[u8]) -> Option<u32> {
        if self.nydus_key() != Some(key) {
            return None;
        }

        let bytes: [u8; 4] = self.value.as_slice().try_into().ok()?;
        Some(u32::from_le_bytes(bytes))
    }

    /// Decodes a single-byte ACL bitmask payload when this entry matches
    /// `key`.
    fn nydus_merge_acl_mask(&self, key: &[u8]) -> Option<u8> {
        if self.nydus_key() != Some(key) {
            return None;
        }

        let [value] = self.value.as_slice() else {
            return None;
        };

        Some(*value)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::type_complexity)]

    use super::*;

    #[test]
    fn fingerprint_prefix_record_matches_the_kernel_metadata_layout() {
        let record = fingerprint_prefix_record();
        let payload_len = usize::from(u16::from_le_bytes([record[0], record[1]]));
        assert_eq!(payload_len, 1 + EROFS_FINGERPRINT_XATTR_INFIX.len());
        assert_eq!(record[2], EROFS_FINGERPRINT_XATTR_BASE_INDEX);
        assert_eq!(
            &record[3..3 + EROFS_FINGERPRINT_XATTR_INFIX.len()],
            EROFS_FINGERPRINT_XATTR_INFIX
        );
        assert_eq!(record.len() % EROFS_XATTR_ALIGNMENT, 0);
        assert!(record[3 + EROFS_FINGERPRINT_XATTR_INFIX.len()..]
            .iter()
            .all(|byte| *byte == 0));
    }

    #[test]
    fn fingerprint_entry_round_trips_and_resolves_to_its_name() {
        let digest = [0x5au8; EROFS_FINGERPRINT_SIZE];
        let entry = XattrEntry::new_fingerprint(digest);
        assert!(entry.is_fingerprint());
        assert!(entry.is_erofs_fingerprint());
        assert!(entry.is_internal());
        assert_eq!(entry.fingerprint_digest(), Some(digest));
        assert_eq!(entry.name(), EROFS_FINGERPRINT_XATTR_NAME);

        // Resolving through the prefix table turns it into the plain
        // `trusted.erofs.fingerprint` encoding, which stays internal.
        let mut entry = XattrEntry::new_fingerprint(digest);
        entry.resolve_long_prefix(&[EROFS_FINGERPRINT_XATTR_NAME.to_vec()]);
        assert_eq!(entry.name_index, EROFS_FINGERPRINT_XATTR_BASE_INDEX);
        assert!(entry.is_erofs_fingerprint());
        assert_eq!(entry.fingerprint_digest(), Some(digest));

        // A plain entry from an input image is recognized and stripped too.
        let plain = XattrEntry::new(EROFS_FINGERPRINT_XATTR_NAME, vec![0u8; 32]).unwrap();
        assert!(plain.is_erofs_fingerprint());
        assert!(plain.is_internal());
    }

    #[test]
    fn new_splits_full_names_on_the_erofs_prefix_table() {
        let test_cases = vec![
            (
                &b"user.mime"[..],
                Ok((EROFS_XATTR_INDEX_USER, &b"mime"[..])),
            ),
            (
                b"system.posix_acl_access",
                Ok((EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, &b""[..])),
            ),
            (
                b"system.posix_acl_default",
                Ok((EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT, &b""[..])),
            ),
            (
                b"trusted.nydus.no_xattr",
                Ok((EROFS_XATTR_INDEX_TRUSTED, &b"nydus.no_xattr"[..])),
            ),
            (b"lustre.lov", Ok((EROFS_XATTR_INDEX_LUSTRE, &b"lov"[..]))),
            (
                b"security.selinux",
                Ok((EROFS_XATTR_INDEX_SECURITY, &b"selinux"[..])),
            ),
            (
                b"system.posix_acl_access_extra",
                Err(
                    r#"POSIX ACL xattr name "system.posix_acl_access_extra" must not carry a suffix"#,
                ),
            ),
            (
                b"system.posix_acl_default.bak",
                Err(
                    r#"POSIX ACL xattr name "system.posix_acl_default.bak" must not carry a suffix"#,
                ),
            ),
            (
                b"user.",
                Err(r#"EROFS xattr name "user." has an empty suffix"#),
            ),
            (
                b"trusted.",
                Err(r#"EROFS xattr name "trusted." has an empty suffix"#),
            ),
            (
                b"lustre.",
                Err(r#"EROFS xattr name "lustre." has an empty suffix"#),
            ),
            (
                b"security.",
                Err(r#"EROFS xattr name "security." has an empty suffix"#),
            ),
            (
                b"system.other",
                Err(r#"unsupported EROFS xattr name prefix "system.other""#),
            ),
            (
                b"user",
                Err(r#"unsupported EROFS xattr name prefix "user""#),
            ),
            (b"", Err(r#"unsupported EROFS xattr name prefix """#)),
        ];

        for (name, expected) in test_cases {
            let entry = XattrEntry::new(name, b"value");
            assert_eq!(
                entry
                    .as_ref()
                    .map(|entry| (entry.name_index, entry.suffix.as_slice()))
                    .map_err(|err| err.to_string()),
                expected.map_err(String::from),
                "name={name:?}"
            );

            if let Ok(entry) = entry {
                assert_eq!(entry.name(), name);
                assert_eq!(entry.value, b"value");
            }
        }
    }

    #[test]
    fn name_omits_prefix_for_unknown_index() {
        for name_index in [0, 7, u8::MAX] {
            let entry = XattrEntry {
                name_index,
                suffix: b"suffix".to_vec(),
                value: Vec::new(),
            };

            assert_eq!(entry.name(), b"suffix", "name_index={name_index}");
        }
    }

    #[test]
    fn ibody_size_and_icount_align_each_entry_to_four_bytes() {
        let entry = |suffix: &[u8], value: &[u8]| XattrEntry {
            name_index: EROFS_XATTR_INDEX_USER,
            suffix: suffix.to_vec(),
            value: value.to_vec(),
        };

        let test_cases = vec![
            (vec![], 0, 0),
            (vec![entry(b"", b"")], 16, 2),
            (vec![entry(b"a", b"")], 20, 3),
            (vec![entry(b"abcd", b"")], 20, 3),
            (vec![entry(b"abcd", b"v")], 24, 4),
            (vec![entry(b"a", b"v"), entry(b"bcd", b"value")], 32, 6),
        ];

        for (entries, expected_size, expected_icount) in test_cases {
            assert_eq!(XattrEntry::ibody_size(&entries), expected_size);
            assert_eq!(XattrEntry::icount(&entries), expected_icount);
            assert_eq!(
                entries.iter().map(XattrEntry::size).sum::<usize>(),
                expected_size.saturating_sub(EROFS_XATTR_IBODY_HEADER_SIZE)
            );
        }
    }

    #[test]
    fn sort_orders_entries_by_name_index_then_suffix() {
        let access = XattrEntry::new_posix_acl_access(b"\x01");
        let default_acl = XattrEntry::new_posix_acl_default(b"\x02");
        let user_b = XattrEntry::new(b"user.b", b"").unwrap();
        let user_a = XattrEntry::new(b"user.a", b"").unwrap();

        let mut entries = vec![
            default_acl.clone(),
            user_b.clone(),
            access.clone(),
            user_a.clone(),
        ];

        XattrEntry::sort(&mut entries);
        assert_eq!(entries, vec![user_a, user_b, access, default_acl]);
    }

    #[test]
    fn posix_acl_helpers_match_exact_index_and_empty_suffix() {
        let access = XattrEntry::new_posix_acl_access(b"\x01");
        let default_acl = XattrEntry::new_posix_acl_default(b"\x02");
        let non_empty_access = XattrEntry {
            name_index: EROFS_XATTR_INDEX_POSIX_ACL_ACCESS,
            suffix: b".extra".to_vec(),
            value: vec![1],
        };
        let non_empty_default = XattrEntry {
            name_index: EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
            suffix: b".extra".to_vec(),
            value: vec![2],
        };

        assert_eq!(access.name(), b"system.posix_acl_access");
        assert!(access.is_posix_acl_access());
        assert!(!access.is_posix_acl_default());

        assert_eq!(default_acl.name(), b"system.posix_acl_default");
        assert!(default_acl.is_posix_acl_default());
        assert!(!default_acl.is_posix_acl_access());

        assert!(!non_empty_access.is_posix_acl_access());
        assert!(!non_empty_default.is_posix_acl_default());
    }

    #[test]
    fn nydus_predicates_match_trusted_nydus_prefix_only() {
        let test_cases = vec![
            (
                &b"trusted.nydus.prefetch.blobs"[..],
                true,
                true,
                false,
                false,
            ),
            (b"trusted.nydus.no_xattr", true, false, true, false),
            (
                b"trusted.nydus.merge.dir.implicit",
                true,
                false,
                false,
                true,
            ),
            (b"trusted.nydus.merge.future", true, false, false, true),
            (b"trusted.nydus.dir.implicit", true, false, false, false),
            (b"trusted.nydus.other", true, false, false, false),
            (b"trusted.nydus.", true, false, false, false),
            (
                b"trusted.nydus.xnydus.prefetch.blobs",
                true,
                false,
                false,
                false,
            ),
            (b"trusted.other", false, false, false, false),
            (b"user.nydus.prefetch.blobs", false, false, false, false),
            (b"security.nydus.no_xattr", false, false, false, false),
        ];

        for (name, is_nydus, is_prefetch_blobs, is_no_xattr, is_merge) in test_cases {
            let entry = XattrEntry::new(name, b"").unwrap();
            assert_eq!(entry.is_nydus(), is_nydus, "name={name:?}");
            assert_eq!(
                entry.is_nydus_prefetch_blobs(),
                is_prefetch_blobs,
                "name={name:?}"
            );
            assert_eq!(entry.is_nydus_no_xattr(), is_no_xattr, "name={name:?}");
            assert_eq!(entry.is_nydus_merge(), is_merge, "name={name:?}");
        }
    }

    #[test]
    fn nydus_merge_hints_round_trip_and_reject_invalid_payloads() {
        let test_cases: Vec<(XattrEntry, &'static [u8], fn(&XattrEntry))> = vec![
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_DIR_IMPLICIT, b"1"),
                b"trusted.nydus.merge.dir.implicit",
                |entry| assert!(entry.is_nydus_merge_dir_implicit()),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_DIR_PROMOTED, 9u32.to_le_bytes()),
                b"trusted.nydus.merge.dir.promoted",
                |entry| assert_eq!(entry.nydus_merge_dir_promoted_order(), Some(9)),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_DIR_PROMOTED, b"bad"),
                b"trusted.nydus.merge.dir.promoted",
                |entry| assert_eq!(entry.nydus_merge_dir_promoted_order(), None),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_DIR_WHITEOUT, b"1"),
                b"trusted.nydus.merge.dir.whiteout",
                |entry| assert!(entry.is_nydus_merge_dir_whiteout()),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_TAR_ORDER, 7u32.to_le_bytes()),
                b"trusted.nydus.merge.tar.order",
                |entry| assert_eq!(entry.nydus_merge_tar_order(), Some(7)),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_TAR_ORDER, b"12"),
                b"trusted.nydus.merge.tar.order",
                |entry| assert_eq!(entry.nydus_merge_tar_order(), None),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_LINK_ORIGIN, b"a/b"),
                b"trusted.nydus.merge.link.origin",
                |entry| assert_eq!(entry.nydus_merge_link_origin(), Some(&b"a/b"[..])),
            ),
            (
                XattrEntry::new_nydus(
                    NYDUS_XATTR_MERGE_ACL_CLEAR,
                    [NYDUS_ACL_ACCESS_BIT | NYDUS_ACL_DEFAULT_BIT],
                ),
                b"trusted.nydus.merge.acl.clear",
                |entry| assert_eq!(entry.nydus_merge_acl_clear_mask(), Some(0x03)),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_ACL_CLEAR, b""),
                b"trusted.nydus.merge.acl.clear",
                |entry| assert_eq!(entry.nydus_merge_acl_clear_mask(), None),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_ACL_INHERITED, [NYDUS_ACL_ACCESS_BIT]),
                b"trusted.nydus.merge.acl.inherited",
                |entry| assert_eq!(entry.nydus_merge_acl_inherited_mask(), Some(0x01)),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_ACL_INHERITED, b"12"),
                b"trusted.nydus.merge.acl.inherited",
                |entry| assert_eq!(entry.nydus_merge_acl_inherited_mask(), None),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_UID_INHERIT, b"1"),
                b"trusted.nydus.merge.uid.inherit",
                |entry| assert!(entry.is_nydus_merge_uid_inherit()),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_GID_INHERIT, b"1"),
                b"trusted.nydus.merge.gid.inherit",
                |entry| assert!(entry.is_nydus_merge_gid_inherit()),
            ),
        ];

        for (entry, expected_name, assert_fn) in test_cases {
            assert!(entry.is_nydus(), "expected_name={expected_name:?}");
            assert!(entry.is_nydus_merge(), "expected_name={expected_name:?}");
            assert_eq!(entry.name(), expected_name);
            assert_fn(&entry);
        }
    }

    #[test]
    fn nydus_merge_hint_accessors_ignore_mismatched_keys() {
        let tar_order = XattrEntry::new_nydus(NYDUS_XATTR_MERGE_TAR_ORDER, 7u32.to_le_bytes());
        let user_xattr = XattrEntry::new(b"user.nydus.merge.link.origin", b"a/b").unwrap();

        assert_eq!(tar_order.nydus_merge_dir_promoted_order(), None);
        assert_eq!(tar_order.nydus_merge_link_origin(), None);
        assert_eq!(tar_order.nydus_merge_acl_clear_mask(), None);
        assert_eq!(tar_order.nydus_merge_acl_inherited_mask(), None);
        assert!(!tar_order.is_nydus_merge_dir_implicit());
        assert!(!tar_order.is_nydus_merge_dir_whiteout());
        assert!(!tar_order.is_nydus_merge_uid_inherit());
        assert!(!tar_order.is_nydus_merge_gid_inherit());

        assert_eq!(user_xattr.nydus_key(), None);
        assert_eq!(user_xattr.nydus_merge_link_origin(), None);
        assert!(!user_xattr.is_nydus_merge());
    }
}
