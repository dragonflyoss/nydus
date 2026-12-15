//! POSIX.1e ACL v2 helpers shared between tar layer builds and multi-layer merges.
//!
//! Mirrors Linux's `posix_acl_chmod` / `posix_acl_equiv_mode` and parent default
//! ACL inheritance so tar layers and merged EROFS images match `containerd`
//! overlayfs apply semantics.

use nydus_format::erofs::{
    XattrEntry, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
    NYDUS_ACL_ACCESS_BIT, NYDUS_ACL_DEFAULT_BIT, NYDUS_XATTR_MERGE_ACL_INHERITED,
};

/// Full xattr name for a POSIX access ACL.
pub(super) const POSIX_ACL_ACCESS_XATTR: &[u8] = b"system.posix_acl_access";

/// Full xattr name for a POSIX default ACL.
pub(super) const POSIX_ACL_DEFAULT_XATTR: &[u8] = b"system.posix_acl_default";

/// Little-endian header of a POSIX ACL v2 payload (`a_version = 2`).
pub(super) const POSIX_ACL_V2_HEADER: [u8; 4] = 2u32.to_le_bytes();

/// Size of one `posix_acl_xattr_entry` record in bytes.
const POSIX_ACL_ENTRY_SIZE: usize = 8;

/// POSIX ACL tag for the owning user (`ACL_USER_OBJ`).
const ACL_USER_OBJ: u16 = 0x01;

/// POSIX ACL tag for a named user (`ACL_USER`).
const ACL_USER: u16 = 0x02;

/// POSIX ACL tag for the owning group (`ACL_GROUP_OBJ`).
const ACL_GROUP_OBJ: u16 = 0x04;

/// POSIX ACL tag for a named group (`ACL_GROUP`).
const ACL_GROUP: u16 = 0x08;

/// POSIX ACL tag for the maximum group/named permissions (`ACL_MASK`).
const ACL_MASK: u16 = 0x10;

/// POSIX ACL tag for other users (`ACL_OTHER`).
const ACL_OTHER: u16 = 0x20;

/// Outcome of applying Linux `posix_acl_chmod` / `posix_acl_equiv_mode` to a
/// POSIX v2 ACL payload.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum PosixAccessAcl {
    /// Extended ACL updated so `ACL_USER_OBJ`, `ACL_MASK`, and `ACL_OTHER`
    /// match the inode's permission bits.
    Extended(Vec<u8>),

    /// Empty or minimal 3-entry ACL that Linux folds into mode bits and removes
    /// from xattrs.
    Minimal,

    /// Unrecognized or malformed payload; callers leave it untouched.
    Invalid,
}

/// Returns whether `value` represents an explicit POSIX ACL clear (empty bytes
/// or a 0-entry v2 header).
pub(super) fn is_clear_value(value: &[u8]) -> bool {
    value.is_empty() || value == POSIX_ACL_V2_HEADER
}

/// Returns whether `value` is a structurally valid non-empty POSIX ACL v2 payload.
pub(super) fn is_valid_v2_payload(value: &[u8]) -> bool {
    value.len() >= POSIX_ACL_V2_HEADER.len() + POSIX_ACL_ENTRY_SIZE
        && (value.len() - POSIX_ACL_V2_HEADER.len()).is_multiple_of(POSIX_ACL_ENTRY_SIZE)
        && value[..POSIX_ACL_V2_HEADER.len()] == POSIX_ACL_V2_HEADER
}

/// Returns the value of a POSIX ACL xattr (`EROFS_XATTR_INDEX_POSIX_ACL_*`) if present.
pub(super) fn find_acl(xattrs: &[XattrEntry], name_index: u8) -> Option<&[u8]> {
    xattrs
        .iter()
        .find(|entry| entry.is_posix_acl(name_index))
        .map(|entry| entry.value.as_slice())
}

/// Returns the `trusted.nydus.merge.acl.clear` bitmask recorded in `xattrs`, or `0`.
pub(super) fn acl_clear_mask(xattrs: &[XattrEntry]) -> u8 {
    xattrs
        .iter()
        .find_map(XattrEntry::nydus_merge_acl_clear_mask)
        .unwrap_or(0)
}

/// Returns the `trusted.nydus.merge.acl.inherited` bitmask recorded in `xattrs`, or `0`.
pub(super) fn acl_inherited_mask(xattrs: &[XattrEntry]) -> u8 {
    xattrs
        .iter()
        .find_map(XattrEntry::nydus_merge_acl_inherited_mask)
        .unwrap_or(0)
}

/// Replaces or removes the `trusted.nydus.merge.acl.inherited` marker in `xattrs`.
pub(super) fn set_acl_inherited_mask(xattrs: &mut Vec<XattrEntry>, mask: u8) {
    xattrs.retain(|entry| entry.nydus_merge_acl_inherited_mask().is_none());
    if mask != 0 {
        xattrs.push(XattrEntry::new_nydus(
            NYDUS_XATTR_MERGE_ACL_INHERITED,
            [mask],
        ));
    }
}

/// Applies Linux `posix_acl_chmod` and minimal-ACL folding to any
/// `system.posix_acl_access` entry in `xattrs`.
///
/// Returns `true` when a minimal access ACL was folded into mode bits and removed.
pub(super) fn chmod_access_acl_in_xattrs(xattrs: &mut Vec<XattrEntry>, mode: u16) -> bool {
    let Some(idx) = xattrs
        .iter()
        .position(|entry| entry.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_ACCESS))
    else {
        return false;
    };
    match chmod_access_acl(&xattrs[idx].value, mode) {
        PosixAccessAcl::Extended(updated) => {
            xattrs[idx].value = updated;
            false
        }
        PosixAccessAcl::Minimal => {
            xattrs.remove(idx);
            true
        }
        PosixAccessAcl::Invalid => false,
    }
}

/// Synthesizes inherited POSIX default and access ACLs from `parent_default_acl`
/// into `xattrs` when absent and not cleared by `acl_clear`.
///
/// Returns a bitmask of [`NYDUS_ACL_ACCESS_BIT`] / [`NYDUS_ACL_DEFAULT_BIT`] for
/// the ACLs newly inserted.
pub(super) fn apply_inherited_acls(
    xattrs: &mut Vec<XattrEntry>,
    parent_default_acl: &[u8],
    mode: u16,
    is_dir: bool,
    acl_clear: u8,
) -> u8 {
    let mut synthesized = 0u8;
    if is_dir
        && acl_clear & NYDUS_ACL_DEFAULT_BIT == 0
        && find_acl(xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT).is_none()
    {
        xattrs.push(XattrEntry::posix_acl(
            EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
            parent_default_acl.to_vec(),
        ));
        synthesized |= NYDUS_ACL_DEFAULT_BIT;
    }
    if acl_clear & NYDUS_ACL_ACCESS_BIT == 0
        && find_acl(xattrs, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS).is_none()
    {
        if let PosixAccessAcl::Extended(access_acl) = chmod_access_acl(parent_default_acl, mode) {
            xattrs.push(XattrEntry::posix_acl(
                EROFS_XATTR_INDEX_POSIX_ACL_ACCESS,
                access_acl,
            ));
            synthesized |= NYDUS_ACL_ACCESS_BIT;
        }
    }
    synthesized
}

/// Applies Linux `posix_acl_chmod` and minimal-ACL folding to a POSIX v2 ACL payload.
pub(super) fn chmod_access_acl(acl: &[u8], mode: u16) -> PosixAccessAcl {
    if acl.len() < POSIX_ACL_V2_HEADER.len()
        || !(acl.len() - POSIX_ACL_V2_HEADER.len()).is_multiple_of(POSIX_ACL_ENTRY_SIZE)
        || acl[..POSIX_ACL_V2_HEADER.len()] != POSIX_ACL_V2_HEADER
    {
        return PosixAccessAcl::Invalid;
    }
    if acl.len() == POSIX_ACL_V2_HEADER.len() {
        return PosixAccessAcl::Minimal;
    }

    let mut out = acl.to_vec();
    let mut has_extended = false;
    let mut user_obj = 0usize;
    let mut group_obj = 0usize;
    let mut other = 0usize;

    for chunk in out[POSIX_ACL_V2_HEADER.len()..].chunks_exact_mut(POSIX_ACL_ENTRY_SIZE) {
        let tag = u16::from_le_bytes([chunk[0], chunk[1]]);
        match tag {
            ACL_USER_OBJ => {
                user_obj += 1;
                chunk[2..4].copy_from_slice(&((mode >> 6) & 7).to_le_bytes());
            }
            ACL_GROUP_OBJ => {
                group_obj += 1;
            }
            ACL_USER | ACL_GROUP => has_extended = true,
            ACL_MASK => {
                has_extended = true;
                chunk[2..4].copy_from_slice(&((mode >> 3) & 7).to_le_bytes());
            }
            ACL_OTHER => {
                other += 1;
                chunk[2..4].copy_from_slice(&(mode & 7).to_le_bytes());
            }
            _ => return PosixAccessAcl::Invalid,
        }
    }

    if has_extended {
        PosixAccessAcl::Extended(out)
    } else if user_obj == 1 && group_obj == 1 && other == 1 {
        PosixAccessAcl::Minimal
    } else {
        PosixAccessAcl::Invalid
    }
}

#[cfg(test)]
pub(super) fn encode_acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(POSIX_ACL_V2_HEADER.len() + entries.len() * POSIX_ACL_ENTRY_SIZE);
    out.extend_from_slice(&POSIX_ACL_V2_HEADER);
    for &(tag, perm, id) in entries {
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&perm.to_le_bytes());
        out.extend_from_slice(&id.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chmod_access_acl_handles_extended_minimal_and_invalid_payloads() {
        let extended = encode_acl(&[
            (ACL_USER_OBJ, 7, u32::MAX),
            (ACL_USER, 5, 1000),
            (ACL_GROUP_OBJ, 5, u32::MAX),
            (ACL_MASK, 7, u32::MAX),
            (ACL_OTHER, 5, u32::MAX),
        ]);
        let expected_extended = encode_acl(&[
            (ACL_USER_OBJ, 6, u32::MAX),
            (ACL_USER, 5, 1000),
            (ACL_GROUP_OBJ, 5, u32::MAX),
            (ACL_MASK, 4, u32::MAX),
            (ACL_OTHER, 0, u32::MAX),
        ]);
        let minimal = encode_acl(&[
            (ACL_USER_OBJ, 7, u32::MAX),
            (ACL_GROUP_OBJ, 5, u32::MAX),
            (ACL_OTHER, 5, u32::MAX),
        ]);
        let bad_version = {
            let mut v = minimal.clone();
            v[0] = 3;
            v
        };
        let unknown_tag = encode_acl(&[(0x99, 7, u32::MAX)]);
        let duplicate_user_obj = encode_acl(&[
            (ACL_USER_OBJ, 7, u32::MAX),
            (ACL_USER_OBJ, 7, u32::MAX),
            (ACL_GROUP_OBJ, 5, u32::MAX),
            (ACL_OTHER, 5, u32::MAX),
        ]);

        let test_cases = vec![
            (extended, 0o640, PosixAccessAcl::Extended(expected_extended)),
            (minimal, 0o640, PosixAccessAcl::Minimal),
            (POSIX_ACL_V2_HEADER.to_vec(), 0o640, PosixAccessAcl::Minimal),
            (vec![], 0o640, PosixAccessAcl::Invalid),
            (vec![2, 0, 0, 0, 1], 0o640, PosixAccessAcl::Invalid),
            (bad_version, 0o640, PosixAccessAcl::Invalid),
            (unknown_tag, 0o640, PosixAccessAcl::Invalid),
            (duplicate_user_obj, 0o640, PosixAccessAcl::Invalid),
        ];

        for (acl, mode, expected) in test_cases {
            assert_eq!(chmod_access_acl(&acl, mode), expected);
        }
    }

    #[test]
    fn apply_inherited_acls_respects_dir_flag_and_clear_mask() {
        let parent_default = encode_acl(&[
            (ACL_USER_OBJ, 7, u32::MAX),
            (ACL_USER, 5, 1000),
            (ACL_GROUP_OBJ, 5, u32::MAX),
            (ACL_MASK, 7, u32::MAX),
            (ACL_OTHER, 0, u32::MAX),
        ]);

        let mut dir_xattrs = Vec::new();
        let mask = apply_inherited_acls(&mut dir_xattrs, &parent_default, 0o750, true, 0);
        assert_eq!(mask, NYDUS_ACL_ACCESS_BIT | NYDUS_ACL_DEFAULT_BIT);
        assert!(find_acl(&dir_xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT).is_some());
        assert!(find_acl(&dir_xattrs, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS).is_some());

        let mut file_xattrs = Vec::new();
        let mask = apply_inherited_acls(&mut file_xattrs, &parent_default, 0o640, false, 0);
        assert_eq!(mask, NYDUS_ACL_ACCESS_BIT);
        assert!(find_acl(&file_xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT).is_none());
        assert!(find_acl(&file_xattrs, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS).is_some());

        let mut cleared_xattrs = Vec::new();
        let mask = apply_inherited_acls(
            &mut cleared_xattrs,
            &parent_default,
            0o750,
            true,
            NYDUS_ACL_ACCESS_BIT | NYDUS_ACL_DEFAULT_BIT,
        );
        assert_eq!(mask, 0);
        assert!(cleared_xattrs.is_empty());
    }

    #[test]
    fn set_acl_inherited_mask_replaces_and_clears_existing_marker() {
        let mut xattrs = Vec::new();
        set_acl_inherited_mask(&mut xattrs, NYDUS_ACL_ACCESS_BIT);
        assert_eq!(acl_inherited_mask(&xattrs), NYDUS_ACL_ACCESS_BIT);

        set_acl_inherited_mask(&mut xattrs, 0);
        assert_eq!(acl_inherited_mask(&xattrs), 0);
        assert!(xattrs.is_empty());
    }
}
