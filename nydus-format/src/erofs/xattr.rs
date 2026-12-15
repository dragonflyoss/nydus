//! EROFS extended attributes (`XattrEntry`) and Nydus internal xattr keys.

use crate::erofs::{
    EROFS_XATTR_ENTRY_HEADER_SIZE, EROFS_XATTR_IBODY_HEADER_SIZE, EROFS_XATTR_INDEX_LUSTRE,
    EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
    EROFS_XATTR_INDEX_SECURITY, EROFS_XATTR_INDEX_TRUSTED, EROFS_XATTR_INDEX_USER,
};

/// Xattr name prefixes indexed by `EROFS_XATTR_INDEX_*`.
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

/// Nydus internal xattr suffix prefix behind `trusted.` (`trusted.nydus.*`).
pub const NYDUS_XATTR_SUFFIX_PREFIX: &[u8] = b"nydus.";

/// Root xattr key listing prefetch blob indices (`trusted.nydus.prefetch.blobs`).
pub const NYDUS_XATTR_PREFETCH_BLOBS: &[u8] = b"prefetch.blobs";

/// Root xattr key marking an image with no user xattrs (`trusted.nydus.no_xattr`).
pub const NYDUS_XATTR_NO_XATTR: &[u8] = b"no_xattr";

/// Key prefix behind `trusted.nydus.` reserved for per-layer merge hints
/// (`trusted.nydus.merge.*`). Written by `nydus build --source-type tar`,
/// consumed and stripped by `nydus merge`, and hidden by FUSE.
pub const NYDUS_XATTR_MERGE_PREFIX: &[u8] = b"merge.";

/// Merge hint marking an implicitly synthesized directory (`trusted.nydus.merge.dir.implicit`).
pub const NYDUS_XATTR_MERGE_DIR_IMPLICIT: &[u8] = b"merge.dir.implicit";

/// Merge hint marking an explicit directory promoted from an earlier implicit directory
/// (`trusted.nydus.merge.dir.promoted`, 4-byte LE implicit creation order).
pub const NYDUS_XATTR_MERGE_DIR_PROMOTED: &[u8] = b"merge.dir.promoted";

/// Merge hint marking an implicit whiteout-named directory that also carries a whiteout
/// or opaque event (`trusted.nydus.merge.dir.whiteout`).
pub const NYDUS_XATTR_MERGE_DIR_WHITEOUT: &[u8] = b"merge.dir.whiteout";

/// Merge hint recording a tar member's arrival order (`trusted.nydus.merge.tar.order`,
/// 4-byte LE `u32`).
pub const NYDUS_XATTR_MERGE_TAR_ORDER: &[u8] = b"merge.tar.order";

/// Merge hint recording a cross-directory hardlink's original parent path
/// (`trusted.nydus.merge.link.origin`, `/`-separated relative path, empty for root).
pub const NYDUS_XATTR_MERGE_LINK_ORIGIN: &[u8] = b"merge.link.origin";

/// Merge hint recording explicitly cleared POSIX ACLs (`trusted.nydus.merge.acl.clear`,
/// 1-byte bitmask of [`NYDUS_ACL_ACCESS_BIT`] and [`NYDUS_ACL_DEFAULT_BIT`]).
pub const NYDUS_XATTR_MERGE_ACL_CLEAR: &[u8] = b"merge.acl.clear";

/// Merge hint recording POSIX ACLs synthesized from a same-layer parent default ACL
/// (`trusted.nydus.merge.acl.inherited`, 1-byte bitmask of [`NYDUS_ACL_ACCESS_BIT`]
/// and [`NYDUS_ACL_DEFAULT_BIT`]).
pub const NYDUS_XATTR_MERGE_ACL_INHERITED: &[u8] = b"merge.acl.inherited";

/// Bit in [`NYDUS_XATTR_MERGE_ACL_CLEAR`] and [`NYDUS_XATTR_MERGE_ACL_INHERITED`]
/// for `system.posix_acl_access`.
pub const NYDUS_ACL_ACCESS_BIT: u8 = 0x01;

/// Bit in [`NYDUS_XATTR_MERGE_ACL_CLEAR`] and [`NYDUS_XATTR_MERGE_ACL_INHERITED`]
/// for `system.posix_acl_default`.
pub const NYDUS_ACL_DEFAULT_BIT: u8 = 0x02;

/// Merge hint marking a promoted directory whose tar UID was `-1`
/// (`trusted.nydus.merge.uid.inherit`).
pub const NYDUS_XATTR_MERGE_UID_INHERIT: &[u8] = b"merge.uid.inherit";

/// Merge hint marking an inode whose tar GID was `-1`
/// (`trusted.nydus.merge.gid.inherit`).
pub const NYDUS_XATTR_MERGE_GID_INHERIT: &[u8] = b"merge.gid.inherit";

/// One extended attribute of an inode: the EROFS name-prefix index, the
/// name suffix after that prefix, and the value bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XattrEntry {
    /// One of the `EROFS_XATTR_INDEX_*` prefixes.
    pub name_index: u8,

    /// The name after the prefix.
    pub suffix: Vec<u8>,

    /// The value bytes.
    pub value: Vec<u8>,
}

/// Implements EROFS xattr encoding, sizing, and Nydus key inspection.
impl XattrEntry {
    /// Splits the full xattr `name` on the EROFS prefix table.
    ///
    /// Returns `None` when no prefix matches, when a namespace prefix has an
    /// empty suffix, or when a POSIX ACL name carries trailing bytes.
    pub fn new(name: &[u8], value: Vec<u8>) -> Option<Self> {
        let (name_index, suffix) = EROFS_XATTR_PREFIXES
            .iter()
            .find_map(|(name_index, prefix)| Some((*name_index, name.strip_prefix(*prefix)?)))?;
        let valid = match name_index {
            EROFS_XATTR_INDEX_POSIX_ACL_ACCESS | EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT => {
                suffix.is_empty()
            }
            _ => !suffix.is_empty(),
        };
        if !valid {
            return None;
        }
        Some(Self {
            name_index,
            suffix: suffix.to_vec(),
            value,
        })
    }

    /// Rebuilds the full xattr name from its prefix index and suffix.
    /// An unknown index contributes no prefix.
    pub fn name(&self) -> Vec<u8> {
        let prefix = EROFS_XATTR_PREFIXES
            .iter()
            .find(|(name_index, _)| *name_index == self.name_index)
            .map_or(&[][..], |(_, prefix)| prefix);
        [prefix, &self.suffix].concat()
    }

    /// Returns the entry's on-disk size: the 4-byte header, suffix, and value,
    /// rounded up to 4 bytes.
    pub fn size(&self) -> usize {
        (EROFS_XATTR_ENTRY_HEADER_SIZE + self.suffix.len() + self.value.len()).next_multiple_of(4)
    }

    /// Returns the xattr ibody size of `xattrs`: the 12-byte ibody header plus
    /// every entry, or zero when empty.
    pub fn ibody_size(xattrs: &[Self]) -> usize {
        if xattrs.is_empty() {
            return 0;
        }

        EROFS_XATTR_IBODY_HEADER_SIZE + xattrs.iter().map(Self::size).sum::<usize>()
    }

    /// Returns the `i_xattr_icount` for `xattrs`, the inverse of
    /// [`super::ErofsInode::xattr_size`].
    pub fn icount(xattrs: &[Self]) -> u16 {
        match Self::ibody_size(xattrs) {
            0 => 0,
            size => ((size - EROFS_XATTR_IBODY_HEADER_SIZE) / 4 + 1) as u16,
        }
    }

    /// Sorts xattr entries into canonical EROFS order `(name_index, suffix)`.
    pub fn sort(entries: &mut [Self]) {
        entries.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
    }

    /// Creates a POSIX ACL xattr entry with an empty suffix.
    pub fn posix_acl(name_index: u8, value: Vec<u8>) -> Self {
        Self {
            name_index,
            suffix: Vec::new(),
            value,
        }
    }

    /// Returns whether this entry is the exact POSIX ACL xattr for `name_index`.
    pub fn is_posix_acl(&self, name_index: u8) -> bool {
        self.name_index == name_index && self.suffix.is_empty()
    }

    /// Creates a Nydus internal xattr (`trusted.nydus.<key>`) with `value`.
    pub fn new_nydus(key: &[u8], value: impl Into<Vec<u8>>) -> Self {
        Self {
            name_index: EROFS_XATTR_INDEX_TRUSTED,
            suffix: [NYDUS_XATTR_SUFFIX_PREFIX, key].concat(),
            value: value.into(),
        }
    }

    /// Returns the key behind `trusted.nydus.` if this entry is a Nydus internal xattr.
    pub fn nydus_key(&self) -> Option<&[u8]> {
        (self.name_index == EROFS_XATTR_INDEX_TRUSTED)
            .then(|| self.suffix.strip_prefix(NYDUS_XATTR_SUFFIX_PREFIX))
            .flatten()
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

    /// Returns whether this entry is a per-layer merge hint (`trusted.nydus.merge.*`).
    pub fn is_nydus_merge_internal(&self) -> bool {
        self.nydus_key()
            .is_some_and(|key| key.starts_with(NYDUS_XATTR_MERGE_PREFIX))
    }

    /// Returns whether this entry is [`NYDUS_XATTR_MERGE_DIR_IMPLICIT`].
    pub fn is_nydus_merge_dir_implicit(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_MERGE_DIR_IMPLICIT)
    }

    /// Returns the 4-byte LE order if this entry is [`NYDUS_XATTR_MERGE_DIR_PROMOTED`].
    pub fn nydus_merge_dir_promoted_order(&self) -> Option<u32> {
        self.nydus_u32(NYDUS_XATTR_MERGE_DIR_PROMOTED)
    }

    /// Returns whether this entry is [`NYDUS_XATTR_MERGE_DIR_WHITEOUT`].
    pub fn is_nydus_merge_dir_whiteout(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_MERGE_DIR_WHITEOUT)
    }

    /// Returns the 4-byte LE order if this entry is [`NYDUS_XATTR_MERGE_TAR_ORDER`].
    pub fn nydus_merge_tar_order(&self) -> Option<u32> {
        self.nydus_u32(NYDUS_XATTR_MERGE_TAR_ORDER)
    }

    /// Returns the encoded parent path if this entry is [`NYDUS_XATTR_MERGE_LINK_ORIGIN`].
    pub fn nydus_merge_link_origin(&self) -> Option<&[u8]> {
        (self.nydus_key() == Some(NYDUS_XATTR_MERGE_LINK_ORIGIN)).then_some(self.value.as_slice())
    }

    /// Returns the 1-byte bitmask if this entry is [`NYDUS_XATTR_MERGE_ACL_CLEAR`].
    pub fn nydus_merge_acl_clear_mask(&self) -> Option<u8> {
        self.nydus_u8(NYDUS_XATTR_MERGE_ACL_CLEAR)
    }

    /// Returns the 1-byte bitmask if this entry is [`NYDUS_XATTR_MERGE_ACL_INHERITED`].
    pub fn nydus_merge_acl_inherited_mask(&self) -> Option<u8> {
        self.nydus_u8(NYDUS_XATTR_MERGE_ACL_INHERITED)
    }

    /// Returns whether this entry is [`NYDUS_XATTR_MERGE_UID_INHERIT`].
    pub fn is_nydus_merge_uid_inherit(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_MERGE_UID_INHERIT)
    }

    /// Returns whether this entry is [`NYDUS_XATTR_MERGE_GID_INHERIT`].
    pub fn is_nydus_merge_gid_inherit(&self) -> bool {
        self.nydus_key() == Some(NYDUS_XATTR_MERGE_GID_INHERIT)
    }

    /// Decodes a 4-byte little-endian `u32` payload for `key`.
    fn nydus_u32(&self, key: &[u8]) -> Option<u32> {
        (self.nydus_key() == Some(key))
            .then(|| {
                self.value
                    .as_slice()
                    .try_into()
                    .ok()
                    .map(u32::from_le_bytes)
            })
            .flatten()
    }

    /// Decodes a 1-byte `u8` payload for `key`.
    fn nydus_u8(&self, key: &[u8]) -> Option<u8> {
        (self.nydus_key() == Some(key) && self.value.len() == 1).then(|| self.value[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xattr_entry_new_splits_the_name_on_the_prefix_table() {
        let test_cases = vec![
            (
                &b"user.mime"[..],
                Some((EROFS_XATTR_INDEX_USER, &b"mime"[..])),
            ),
            (
                b"system.posix_acl_access",
                Some((EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, &b""[..])),
            ),
            (
                b"system.posix_acl_default",
                Some((EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT, &b""[..])),
            ),
            (
                b"trusted.nydus.no_xattr",
                Some((EROFS_XATTR_INDEX_TRUSTED, &b"nydus.no_xattr"[..])),
            ),
            (b"lustre.lov", Some((EROFS_XATTR_INDEX_LUSTRE, &b"lov"[..]))),
            (
                b"security.selinux",
                Some((EROFS_XATTR_INDEX_SECURITY, &b"selinux"[..])),
            ),
            (b"system.posix_acl_access_extra", None),
            (b"system.posix_acl_default.bak", None),
            (b"user.", None),
            (b"trusted.", None),
            (b"lustre.", None),
            (b"security.", None),
            (b"system.other", None),
            (b"user", None),
            (b"", None),
        ];

        for (name, expected) in test_cases {
            let entry = XattrEntry::new(name, b"value".to_vec());
            assert_eq!(
                entry
                    .as_ref()
                    .map(|entry| (entry.name_index, entry.suffix.as_slice())),
                expected,
                "name={name:?}"
            );
            if let Some(entry) = entry {
                assert_eq!(entry.name(), name);
                assert_eq!(entry.value, b"value");
            }
        }
    }

    #[test]
    fn xattr_entry_name_drops_an_unknown_prefix_index() {
        for name_index in [0, 7, u8::MAX] {
            let entry = XattrEntry {
                name_index,
                suffix: b"suffix".to_vec(),
                value: Vec::new(),
            };
            assert_eq!(entry.name(), b"suffix");
        }
    }

    #[test]
    fn xattr_entry_ibody_size_rounds_each_entry_to_four_bytes() {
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

        for (xattrs, expected_size, expected_icount) in test_cases {
            assert_eq!(XattrEntry::ibody_size(&xattrs), expected_size);
            assert_eq!(XattrEntry::icount(&xattrs), expected_icount);
            assert_eq!(
                xattrs.iter().map(XattrEntry::size).sum::<usize>(),
                expected_size.saturating_sub(EROFS_XATTR_IBODY_HEADER_SIZE)
            );
        }
    }

    #[test]
    fn xattr_entry_sort_and_posix_acl_helpers_match_canonical_order() {
        let access = XattrEntry::posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, vec![1]);
        let default_acl = XattrEntry::posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT, vec![2]);
        let user_b = XattrEntry::new(b"user.b", vec![]).unwrap();
        let user_a = XattrEntry::new(b"user.a", vec![]).unwrap();

        assert!(access.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_ACCESS));
        assert!(!access.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT));
        assert!(default_acl.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT));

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
    fn xattr_entry_is_nydus_matches_the_trusted_nydus_prefix_only() {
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

        for (name, nydus, prefetch_blobs, no_xattr, merge_internal) in test_cases {
            let entry = XattrEntry::new(name, Vec::new()).unwrap();
            assert_eq!(entry.is_nydus(), nydus, "{name:?}");
            assert_eq!(entry.is_nydus_prefetch_blobs(), prefetch_blobs, "{name:?}");
            assert_eq!(entry.is_nydus_no_xattr(), no_xattr, "{name:?}");
            assert_eq!(entry.is_nydus_merge_internal(), merge_internal, "{name:?}");
        }
    }

    #[test]
    fn xattr_entry_merge_hints_round_trip_and_reject_bad_lengths() {
        type HintCase = (XattrEntry, &'static [u8], fn(&XattrEntry));
        let test_cases: Vec<HintCase> = vec![
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_DIR_IMPLICIT, b"1"),
                b"trusted.nydus.merge.dir.implicit",
                |e| assert!(e.is_nydus_merge_dir_implicit()),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_DIR_PROMOTED, 9u32.to_le_bytes()),
                b"trusted.nydus.merge.dir.promoted",
                |e| assert_eq!(e.nydus_merge_dir_promoted_order(), Some(9)),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_DIR_PROMOTED, b"bad"),
                b"trusted.nydus.merge.dir.promoted",
                |e| assert_eq!(e.nydus_merge_dir_promoted_order(), None),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_DIR_WHITEOUT, b"1"),
                b"trusted.nydus.merge.dir.whiteout",
                |e| assert!(e.is_nydus_merge_dir_whiteout()),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_TAR_ORDER, 7u32.to_le_bytes()),
                b"trusted.nydus.merge.tar.order",
                |e| assert_eq!(e.nydus_merge_tar_order(), Some(7)),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_TAR_ORDER, b"12"),
                b"trusted.nydus.merge.tar.order",
                |e| assert_eq!(e.nydus_merge_tar_order(), None),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_LINK_ORIGIN, b"a/b"),
                b"trusted.nydus.merge.link.origin",
                |e| assert_eq!(e.nydus_merge_link_origin(), Some(&b"a/b"[..])),
            ),
            (
                XattrEntry::new_nydus(
                    NYDUS_XATTR_MERGE_ACL_CLEAR,
                    [NYDUS_ACL_ACCESS_BIT | NYDUS_ACL_DEFAULT_BIT],
                ),
                b"trusted.nydus.merge.acl.clear",
                |e| assert_eq!(e.nydus_merge_acl_clear_mask(), Some(0x03)),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_ACL_CLEAR, b""),
                b"trusted.nydus.merge.acl.clear",
                |e| assert_eq!(e.nydus_merge_acl_clear_mask(), None),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_ACL_INHERITED, [NYDUS_ACL_ACCESS_BIT]),
                b"trusted.nydus.merge.acl.inherited",
                |e| assert_eq!(e.nydus_merge_acl_inherited_mask(), Some(0x01)),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_ACL_INHERITED, b"12"),
                b"trusted.nydus.merge.acl.inherited",
                |e| assert_eq!(e.nydus_merge_acl_inherited_mask(), None),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_UID_INHERIT, b"1"),
                b"trusted.nydus.merge.uid.inherit",
                |e| assert!(e.is_nydus_merge_uid_inherit()),
            ),
            (
                XattrEntry::new_nydus(NYDUS_XATTR_MERGE_GID_INHERIT, b"1"),
                b"trusted.nydus.merge.gid.inherit",
                |e| assert!(e.is_nydus_merge_gid_inherit()),
            ),
        ];

        for (entry, expected_name, assert_fn) in test_cases {
            assert!(entry.is_nydus());
            assert!(entry.is_nydus_merge_internal());
            assert_eq!(entry.name(), expected_name);
            assert_fn(&entry);
        }
    }
}
