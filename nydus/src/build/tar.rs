//! Streaming OCI layer conversion: consume one gzip/plain tar layer stream in
//! order and chunk regular-file data into the blob the moment it is read — no
//! rootfs is ever staged on disk. Members are read and resolved by
//! [`super::tar_normalize`] as containerd's `archive.Apply` lands them.
//! Whiteout entries are kept as regular files for `merge` to apply across
//! layers.
//!
//! Directory metadata is kept in a small in-memory tree; when the layer is
//! consumed the tree is flattened through the same [`flatten_tree`] pass as
//! the directory builder, so both sources render identical bootstraps.

use super::tar_normalize::{self as norm, Kind, Member};
use flate2::read::MultiGzDecoder;
use nydus_core::build::blob_chunk::{BlobWriter, ZFileRef};
use nydus_core::build::inode::{
    flatten_tree, InodeData, InodeInfo, NamedChildren, NodeAttrs, TreeNode,
};
use nydus_error::{Context, Error, Result};
use nydus_format::erofs::{
    ErofsChunkAddr, XattrEntry, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS,
    EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT, EROFS_XATTR_INDEX_SECURITY, NYDUS_ACL_CLEAR_ACCESS,
    NYDUS_ACL_CLEAR_DEFAULT, NYDUS_ACL_INHERITED_ACCESS, NYDUS_ACL_INHERITED_DEFAULT,
    NYDUS_XATTR_ACL_CLEAR, NYDUS_XATTR_ACL_INHERITED, NYDUS_XATTR_DIR_IMPLICIT,
    NYDUS_XATTR_DIR_PROMOTED, NYDUS_XATTR_DIR_WHITEOUT, NYDUS_XATTR_GID_INHERIT,
    NYDUS_XATTR_LINK_ORIGIN, NYDUS_XATTR_TAR_ORDER, NYDUS_XATTR_UID_INHERIT,
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Write};
use std::num::NonZeroU32;
use std::path::Path;

/// Name suffix of `security.capability`, the file capabilities xattr.
const XATTR_CAPABILITY_SUFFIX: &[u8] = b"capability";

/// The xattrs of a [TarNode], boxed so the common case of none costs one
/// null pointer (8 bytes) instead of an inline `Vec` (24 bytes).
#[derive(Clone, Default)]
#[allow(clippy::box_collection)]
struct CompactXattrs(Option<Box<Vec<XattrEntry>>>);

/// Implements the compact xattrs.
impl CompactXattrs {
    /// Takes the xattrs out, leaving none behind.
    fn take(&mut self) -> Vec<XattrEntry> {
        self.0.take().map(|xattrs| *xattrs).unwrap_or_default()
    }

    fn as_slice(&self) -> &[XattrEntry] {
        self.0.as_deref().map_or(&[], Vec::as_slice)
    }

    fn insert_sorted(&mut self, entry: XattrEntry) {
        let vec = self.0.get_or_insert_with(Box::default);
        vec.retain(|e| (e.name_index, &e.suffix) != (entry.name_index, &entry.suffix));
        vec.push(entry);
        vec.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
    }
}

/// Implements [From] for an xattr list, boxing it only when non-empty.
impl From<Vec<XattrEntry>> for CompactXattrs {
    fn from(xattrs: Vec<XattrEntry>) -> Self {
        Self((!xattrs.is_empty()).then(|| Box::new(xattrs)))
    }
}

/// The chunk table of a chunk-based regular file.
#[derive(Clone)]
struct ChunkedFile {
    /// The chunk addresses in file order.
    chunks: Vec<ErofsChunkAddr>,

    /// The log2 of the chunk size.
    chunk_size_bits: u32,
}

/// One filesystem object accumulated from the layer streams.
/// Kept compact because every entry in a layer lives in this tree until the
/// layer finishes streaming.
struct TarNode {
    size: u64,
    mtime: u64,
    uid: u32,
    gid: u32,
    mtime_nsec: u32,
    nlink: u32,
    /// Hardlink group; nodes sharing a group flatten into a single inode.
    link_group: Option<NonZeroU32>,
    mode: u16,
    xattrs: CompactXattrs,
    data: TarNodeData,
}

/// The type-specific part of a [TarNode]. Payloads are boxed to keep every
/// variant at one pointer.
#[allow(clippy::box_collection)]
enum TarNodeData {
    Dir(Box<BTreeMap<Box<[u8]>, TarNode>>),
    File(Box<ChunkedFile>),
    /// z_erofs LZ4 compressed file: its metadata handle (resolved after the
    /// blob is finished).
    ZFile(ZFileRef),
    Symlink(Box<Vec<u8>>),
    Device {
        rdev: u32,
    },
    Fifo,
}

// A layer can hold millions of entries; keep each node within a cache line.
const _: () = assert!(std::mem::size_of::<TarNode>() <= 64);

impl TarNode {
    fn root_dir() -> Self {
        TarNode {
            mode: 0o040755,
            uid: 0,
            gid: 0,
            size: 0,
            mtime: 0,
            mtime_nsec: 0,
            nlink: 1,
            xattrs: CompactXattrs::default(),
            link_group: None,
            data: TarNodeData::Dir(Box::default()),
        }
    }

    fn implicit_dir() -> Self {
        let mut dir = Self::root_dir();
        dir.xattrs = vec![XattrEntry::new_nydus(NYDUS_XATTR_DIR_IMPLICIT, b"1")].into();
        dir
    }

    fn is_dir(&self) -> bool {
        matches!(self.data, TarNodeData::Dir(_))
    }

    fn is_implicit_dir(&self) -> bool {
        self.is_dir()
            && self
                .xattrs
                .as_slice()
                .iter()
                .any(XattrEntry::is_nydus_dir_implicit)
    }

    fn is_promoted_dir(&self) -> bool {
        self.is_dir()
            && self
                .xattrs
                .as_slice()
                .iter()
                .any(|x| x.nydus_dir_promoted_order().is_some())
    }
}

impl TreeNode<()> for TarNode {
    type LinkKey = NonZeroU32;

    fn attrs(&mut self) -> Result<NodeAttrs> {
        Ok(NodeAttrs {
            mode: self.mode,
            uid: self.uid,
            gid: self.gid,
            size: self.size,
            mtime: self.mtime,
            mtime_nsec: self.mtime_nsec,
            nlink: self.nlink,
            xattrs: self.xattrs.take(),
        })
    }

    fn link_key(&mut self) -> Result<Option<NonZeroU32>> {
        Ok(self.link_group)
    }

    fn children(&mut self, _ctx: &mut ()) -> Result<Option<NamedChildren<Self>>> {
        match &mut self.data {
            TarNodeData::Dir(children) => {
                // BTreeMap iterates in name order, matching the sorted-children
                // contract of the flattening pass.
                Ok(Some(
                    std::mem::take(children.as_mut())
                        .into_iter()
                        .map(|(name, node)| (name.into_vec(), node))
                        .collect(),
                ))
            }
            _ => Ok(None),
        }
    }

    fn leaf_data(&mut self, _ctx: &mut ()) -> Result<InodeData> {
        Ok(match std::mem::replace(&mut self.data, TarNodeData::Fifo) {
            TarNodeData::File(file) => InodeData::RegularFile {
                chunk_index_entries: file.chunks,
                chunk_size_bits: file.chunk_size_bits,
            },
            TarNodeData::ZFile(zfile) => InodeData::ZPending(zfile),
            TarNodeData::Symlink(target) => InodeData::Symlink {
                target: *target,
                startblk: 0,
            },
            TarNodeData::Device { rdev } => InodeData::Device { rdev },
            TarNodeData::Fifo => InodeData::FifoOrSocket,
            TarNodeData::Dir(_) => unreachable!("leaf_data is only called for non-directories"),
        })
    }
}

fn default_acl_of(node: &TarNode) -> Option<&[u8]> {
    norm::find_acl(node.xattrs.as_slice(), EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT)
}

/// Applies Linux default ACL inheritance from `parent_default_acl` onto a
/// newly created node's `xattrs`, recording which ACLs were synthesized in
/// `trusted.nydus.acl.inherited` so `nydus merge` recomputes multi-layer
/// inheritance without mistaking them for explicit tar xattrs.
fn apply_inherited_acls_tar(
    xattrs: &mut Vec<XattrEntry>,
    parent_default_acl: &[u8],
    mode: u16,
    is_dir: bool,
) {
    let acl_clear = xattrs
        .iter()
        .find_map(XattrEntry::nydus_acl_clear_mask)
        .unwrap_or(0);
    let mut inherited = xattrs
        .iter()
        .find_map(XattrEntry::nydus_acl_inherited_mask)
        .unwrap_or(0);
    inherited |= norm::apply_inherited_acls(xattrs, parent_default_acl, mode, is_dir, acl_clear);
    if inherited != 0 {
        xattrs.retain(|e| e.nydus_acl_inherited_mask().is_none());
        xattrs.push(XattrEntry::new_nydus(
            NYDUS_XATTR_ACL_INHERITED,
            [inherited],
        ));
    }
    xattrs.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
}

/// Preserves previously inherited POSIX ACLs when an existing same-layer
/// directory receives a later `Kind::Dir` header that neither sets nor
/// explicitly clears them, chmod-adjusting any surviving inherited access ACL
/// to the header's new `mode`.
fn preserve_inherited_dir_acls_tar(xattrs: &mut Vec<XattrEntry>, prev: &[XattrEntry], mode: u16) {
    let prev_inherited = prev
        .iter()
        .find_map(XattrEntry::nydus_acl_inherited_mask)
        .unwrap_or(0);
    if prev_inherited == 0 {
        return;
    }
    let acl_clear = xattrs
        .iter()
        .find_map(XattrEntry::nydus_acl_clear_mask)
        .unwrap_or(0);
    let mut inherited = xattrs
        .iter()
        .find_map(XattrEntry::nydus_acl_inherited_mask)
        .unwrap_or(0);
    if prev_inherited & NYDUS_ACL_INHERITED_DEFAULT != 0
        && acl_clear & NYDUS_ACL_CLEAR_DEFAULT == 0
        && norm::find_acl(xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT).is_none()
    {
        if let Some(val) = norm::find_acl(prev, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT) {
            xattrs.push(XattrEntry {
                name_index: EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
                suffix: Vec::new(),
                value: val.to_vec(),
            });
            inherited |= NYDUS_ACL_INHERITED_DEFAULT;
        }
    }
    if prev_inherited & NYDUS_ACL_INHERITED_ACCESS != 0
        && acl_clear & NYDUS_ACL_CLEAR_ACCESS == 0
        && norm::find_acl(xattrs, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS).is_none()
    {
        if let Some(val) = norm::find_acl(prev, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS) {
            if let norm::PosixAccessAcl::Extended(updated) = norm::chmod_posix_access_acl(val, mode)
            {
                xattrs.push(XattrEntry {
                    name_index: EROFS_XATTR_INDEX_POSIX_ACL_ACCESS,
                    suffix: Vec::new(),
                    value: updated,
                });
                inherited |= NYDUS_ACL_INHERITED_ACCESS;
            }
        }
    }
    if inherited != 0 {
        xattrs.retain(|e| e.nydus_acl_inherited_mask().is_none());
        xattrs.push(XattrEntry::new_nydus(
            NYDUS_XATTR_ACL_INHERITED,
            [inherited],
        ));
    }
    xattrs.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
}

/// Walks (creating implicit directories) down to the directory that will
/// contain `comps`' last component. A non-directory on the way is one a
/// global header removed, which an implicit directory replaces.
fn ensure_dir<'a>(
    root: &'a mut TarNode,
    comps: &[Vec<u8>],
    seq: u32,
    tracker: &mut TarOrderTracker,
) -> &'a mut TarNode {
    let mut current = root;
    let mut path = Vec::with_capacity(comps.len());
    for comp in comps {
        path.push(comp.clone());
        let parent_default_acl = default_acl_of(current).map(Vec::from);
        let TarNodeData::Dir(children) = &mut current.data else {
            unreachable!("ensure_dir only descends through directories");
        };
        let (child, created) = child_dir(children, comp, parent_default_acl.as_deref());
        if created {
            tracker.record(&path, seq);
        }
        current = child;
    }
    current
}

/// Returns the directory `name` in `children`, inserting an implicit one
/// when it is missing or replacing a non-directory in its place. Also reports
/// whether a fresh implicit directory was created.
fn child_dir<'a>(
    children: &'a mut BTreeMap<Box<[u8]>, TarNode>,
    name: &[u8],
    parent_default_acl: Option<&[u8]>,
) -> (&'a mut TarNode, bool) {
    let make_implicit = || {
        let mut dir = TarNode::implicit_dir();
        if let Some(def) = parent_default_acl {
            let mut xattrs = dir.xattrs.take();
            apply_inherited_acls_tar(&mut xattrs, def, 0o755, true);
            dir.xattrs = xattrs.into();
        }
        dir
    };
    // Look up before inserting: the owned key is only allocated on a miss.
    let mut created = false;
    if !children.contains_key(name) {
        children.insert(name.into(), make_implicit());
        created = true;
    }
    let child = children.get_mut(name).expect("inserted above");
    if !child.is_dir() {
        let had_whiteout = name.starts_with(b".wh.");
        *child = make_implicit();
        if had_whiteout {
            child
                .xattrs
                .insert_sorted(XattrEntry::new_nydus(NYDUS_XATTR_DIR_WHITEOUT, b"1"));
        }
        created = true;
    }
    (child, created)
}

/// Converts xattrs to EROFS entries, sorted for deterministic bootstraps.
/// Applies Linux `posix_acl_chmod` to extended `system.posix_acl_access`
/// values (matching containerd's `lsetxattr`-then-`lchmod(mode)` order so
/// single-layer builds mounted directly match `archive.Apply`), and encodes
/// explicit ACL clears (empty values) and folded minimal 3-entry access ACLs
/// in `trusted.nydus.acl.clear` so `nydus merge` removes any copied-up or
/// inherited ACLs.
fn erofs_xattrs(xattrs: norm::Xattrs, mode: u16) -> Vec<XattrEntry> {
    let mut entries = Vec::with_capacity(xattrs.len());
    let mut acl_clear = 0u8;
    for (name, value) in xattrs {
        if name == b"system.posix_acl_access" {
            if value.is_empty() {
                acl_clear |= NYDUS_ACL_CLEAR_ACCESS;
                continue;
            }
            match norm::chmod_posix_access_acl(&value, mode) {
                norm::PosixAccessAcl::Extended(updated) => {
                    if let Some(entry) = XattrEntry::new(&name, updated) {
                        entries.push(entry);
                    }
                    continue;
                }
                norm::PosixAccessAcl::Minimal => {
                    acl_clear |= NYDUS_ACL_CLEAR_ACCESS;
                    continue;
                }
                norm::PosixAccessAcl::Invalid => {}
            }
        }
        if name == b"system.posix_acl_default" && value.is_empty() {
            acl_clear |= NYDUS_ACL_CLEAR_DEFAULT;
            continue;
        }
        if let Some(entry) = XattrEntry::new(&name, value) {
            entries.push(entry);
        }
    }
    if acl_clear != 0 {
        entries.push(XattrEntry::new_nydus(NYDUS_XATTR_ACL_CLEAR, [acl_clear]));
    }
    entries.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
    entries
}

/// Looks up an existing node by path for hardlink resolution.
fn find_node<'a>(root: &'a TarNode, comps: &[Vec<u8>]) -> Option<&'a TarNode> {
    let mut current = root;
    for comp in comps {
        let TarNodeData::Dir(children) = &current.data else {
            return None;
        };
        current = children.get(comp.as_slice())?;
    }
    Some(current)
}

fn find_node_mut<'a>(root: &'a mut TarNode, comps: &[Vec<u8>]) -> Option<&'a mut TarNode> {
    let mut current = root;
    for comp in comps {
        let TarNodeData::Dir(children) = &mut current.data else {
            return None;
        };
        current = children.get_mut(comp.as_slice())?;
    }
    Some(current)
}

/// Counts only hardlink names surviving archive entry replacements.
fn count_links(node: &TarNode, counts: &mut HashMap<NonZeroU32, u32>) {
    if let Some(group) = node.link_group {
        *counts.entry(group).or_default() += 1;
    }
    if let TarNodeData::Dir(children) = &node.data {
        for child in children.values() {
            count_links(child, counts);
        }
    }
}

/// Gives every member of a hardlink group its surviving link count and the
/// metadata the group's latest link member stamped.
fn fixup_links(
    node: &mut TarNode,
    counts: &HashMap<NonZeroU32, u32>,
    groups: &LinkGroups,
    live_origins: &HashSet<NonZeroU32>,
) {
    if let Some(group) = node.link_group {
        if let Some(&count) = counts.get(&group) {
            node.nlink = count;
        }
        if let Some(meta) = groups.meta.get(&group) {
            node.mode = meta.mode;
            node.uid = meta.uid;
            node.gid = meta.gid;
            node.mtime = meta.mtime;
            node.mtime_nsec = meta.mtime_nsec;
            node.xattrs = meta.xattrs.clone().into();
        }
        if groups.cross_dir.contains(&group) {
            if let Some((origin_parent, origin_seq)) = groups.origin.get(&group) {
                if live_origins.contains(&group) {
                    let encoded = origin_parent.join(&b'/');
                    node.xattrs
                        .insert_sorted(XattrEntry::new_nydus(NYDUS_XATTR_LINK_ORIGIN, encoded));
                    if let Some(seq) = origin_seq {
                        node.xattrs.insert_sorted(XattrEntry::new_nydus(
                            NYDUS_XATTR_TAR_ORDER,
                            seq.to_le_bytes(),
                        ));
                    }
                } else {
                    // The creating origin directory was removed later in the
                    // same layer; lock in the build-time inherited ACL as
                    // explicit so merge does not strip it.
                    let mut xattrs = node.xattrs.take();
                    xattrs.retain(|e| e.nydus_acl_inherited_mask().is_none());
                    node.xattrs = xattrs.into();
                }
            }
        }
    }
    if let TarNodeData::Dir(children) = &mut node.data {
        for child in children.values_mut() {
            fixup_links(child, counts, groups, live_origins);
        }
    }
}

fn clear_singleton_link_groups(node: &mut TarNode) {
    if node.nlink <= 1 {
        node.link_group = None;
    }
    if let TarNodeData::Dir(children) = &mut node.data {
        for child in children.values_mut() {
            clear_singleton_link_groups(child);
        }
    }
}

/// Tracks member arrival sequence numbers during `build_tar_layer_tree`
/// without growing `TarNode` past its 64-byte cache-line budget.
///
/// Only stamps `trusted.nydus.tar.order` onto inodes when a directory was
/// initially created implicitly for earlier descendants and later promoted by
/// an explicit `Kind::Dir` header in the same layer, so `nydus merge` knows
/// whether a child arrived before or after the parent's `setgid`/ACL/explicit
/// header.
#[derive(Default)]
struct TarOrderTracker {
    next_seq: u32,
    orders: HashMap<Vec<Vec<u8>>, u32>,
    /// Promoted directory path -> arrival sequence when it was first created
    /// implicitly (i.e. when `mkparent` ran `mkdir` in this layer).
    promoted_dirs: HashMap<Vec<Vec<u8>>, u32>,
}

impl TarOrderTracker {
    fn next(&mut self) -> u32 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn record(&mut self, path: &[Vec<u8>], seq: u32) {
        self.orders.insert(path.to_vec(), seq);
    }

    fn record_implicit(&mut self, path: &[Vec<u8>], seq: u32) {
        self.orders.entry(path.to_vec()).or_insert(seq);
    }

    fn prune(&mut self, path: &[Vec<u8>]) {
        self.orders.retain(|p, _| !p.starts_with(path));
        self.promoted_dirs.retain(|p, _| !p.starts_with(path));
    }

    fn record_promoted(&mut self, path: &[Vec<u8>], seq: u32) -> u32 {
        let key = path.to_vec();
        let implicit_seq = *self
            .promoted_dirs
            .entry(key.clone())
            .or_insert_with(|| self.orders.get(&key).copied().unwrap_or(seq));
        self.orders.insert(key, seq);
        implicit_seq
    }

    fn stamp_xattrs(&self, root: &mut TarNode, groups: &LinkGroups) {
        if self.promoted_dirs.is_empty() {
            return;
        }
        let mut cur_path = Vec::new();
        self.apply_stamps(root, &mut cur_path, false, groups);
    }

    fn apply_stamps(
        &self,
        node: &mut TarNode,
        cur_path: &mut Vec<Vec<u8>>,
        under_promoted: bool,
        groups: &LinkGroups,
    ) {
        let TarNodeData::Dir(children) = &mut node.data else {
            return;
        };
        for (name, child) in children.iter_mut() {
            cur_path.push(name.to_vec());
            let is_promoted = self.promoted_dirs.contains_key(cur_path);
            let has_link_origin = child
                .xattrs
                .as_slice()
                .iter()
                .any(XattrEntry::is_nydus_link_origin);
            if (is_promoted || under_promoted) && !has_link_origin {
                // Hardlink members share the inode's original creation time,
                // so stamp the group's creation sequence rather than a later
                // link member's arrival sequence.
                let seq = child
                    .link_group
                    .and_then(|g| groups.origin.get(&g).and_then(|(_, s)| *s))
                    .or_else(|| self.orders.get(cur_path).copied());
                if let Some(seq) = seq {
                    child.xattrs.insert_sorted(XattrEntry::new_nydus(
                        NYDUS_XATTR_TAR_ORDER,
                        seq.to_le_bytes(),
                    ));
                }
            }
            // An explicit non-promoted directory is a strict arrival barrier:
            // every descendant arrived after it, so merge does not need
            // per-child arrival orders inside it unless a deeper directory is
            // itself promoted.
            let child_under_promoted = if child.is_dir() {
                is_promoted || (under_promoted && child.is_implicit_dir())
            } else {
                false
            };
            self.apply_stamps(child, cur_path, child_under_promoted, groups);
            cur_path.pop();
        }
    }
}

/// Hardlink groups of a layer: the next group id, the inode metadata as the
/// latest link member of each group left it, and the original creating parent
/// directory (plus creation sequence) when a group spans multiple directories.
#[derive(Default)]
struct LinkGroups {
    next: u32,
    meta: HashMap<NonZeroU32, LinkMeta>,
    origin: HashMap<NonZeroU32, (Vec<Vec<u8>>, Option<u32>)>,
    cross_dir: HashSet<NonZeroU32>,
}

struct LinkMeta {
    mode: u16,
    uid: u32,
    gid: u32,
    mtime: u64,
    mtime_nsec: u32,
    xattrs: Vec<XattrEntry>,
}

/// Consumes one OCI layer tarball (gzip or plain) and returns the flattened
/// inode table, streaming regular-file contents into `blob_writer` as each
/// tar member is read. OCI whiteout entries (`.wh.*`) are kept as regular
/// files, exactly like a directory source, for `merge` to apply across
/// layers.
pub fn build_tar_layer_tree<W: Write>(
    layer: &Path,
    blob_writer: &mut BlobWriter<W>,
    chunk_size: u32,
) -> Result<Vec<InodeInfo>> {
    let chunk_size_bits = chunk_size.trailing_zeros();
    let mut root = TarNode::root_dir();
    let mut groups = LinkGroups::default();
    let mut link_counts = HashMap::new();
    let mut order_tracker = TarOrderTracker::default();

    let reader = open_layer(layer)?;
    norm::normalize(reader, |member, data| {
        apply_member(
            &mut root,
            member,
            data,
            blob_writer,
            chunk_size_bits,
            &mut groups,
            &mut order_tracker,
        )
    })
    .with_context(|| format!("failed to apply layer: {}", layer.display()))?;

    let live_origins: HashSet<NonZeroU32> = groups
        .cross_dir
        .iter()
        .copied()
        .filter(|group| {
            groups
                .origin
                .get(group)
                .is_some_and(|(parent, _)| find_node(&root, parent).is_some_and(TarNode::is_dir))
        })
        .collect();
    count_links(&root, &mut link_counts);
    fixup_links(&mut root, &link_counts, &groups, &live_origins);
    order_tracker.stamp_xattrs(&mut root, &groups);
    clear_singleton_link_groups(&mut root);
    // Same normalization as the directory builder: the root mtime reflects
    // staging time, not content, and would break reproducibility.
    root.mtime = 0;
    let mut inodes = flatten_tree(root, &mut ())?;
    if let Some(root) = inodes.first_mut() {
        root.mtime = 0;
        root.mtime_nsec = 0;
    }
    Ok(inodes)
}

/// Opens a layer file, transparently decompressing gzip (sniffed by magic).
/// Never seeks, so FIFOs work: the sniffed bytes are chained back in front.
/// Checks both the 3-byte gzip DEFLATE header (`1f 8b 08`) and that the first
/// 512-byte block is not itself a valid tar header, so an uncompressed tar
/// whose first member name begins with `\x1f\x8b\x08` is not misidentified.
fn open_layer(path: &Path) -> Result<Box<dyn Read>> {
    let mut file =
        File::open(path).with_context(|| format!("failed to open layer: {}", path.display()))?;
    let mut peek = [0u8; 512];
    let mut filled = 0;
    while filled < peek.len() {
        let n = file
            .read(&mut peek[filled..])
            .with_context(|| format!("failed to read layer: {}", path.display()))?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    let is_gzip = filled >= 3
        && peek[0] == 0x1f
        && peek[1] == 0x8b
        && peek[2] == 0x08
        && !(filled == 512 && norm::is_valid_tar_header_block(&peek));
    let head = std::io::Cursor::new(peek[..filled].to_vec());
    let buffered = BufReader::with_capacity(1 << 20, head.chain(file));
    if is_gzip {
        Ok(Box::new(MultiGzDecoder::new(buffered)))
    } else {
        Ok(Box::new(buffered))
    }
}

/// Applies a single normalized member to the in-memory tree, streaming file
/// data into the blob writer.
fn apply_member<W: Write>(
    root: &mut TarNode,
    member: Member,
    data: &mut dyn Read,
    blob_writer: &mut BlobWriter<W>,
    chunk_size_bits: u32,
    groups: &mut LinkGroups,
    order_tracker: &mut TarOrderTracker,
) -> Result<()> {
    let Member {
        path,
        kind,
        mode,
        uid,
        gid,
        inherit_uid,
        inherit_gid,
        mtime,
        mtime_nsec,
        xattrs,
    } = member;
    if matches!(kind, Kind::Remove) {
        let (name, parent_comps) = path.split_last().expect("removal is below the root");
        let parent = find_node_mut(root, parent_comps).ok_or_else(|| {
            Error::InvalidParameter("removed member parent not found".to_string())
        })?;
        let TarNodeData::Dir(children) = &mut parent.data else {
            return Err(Error::InvalidParameter(
                "removed member parent is not a directory".to_string(),
            ));
        };
        if children.remove(name.as_slice()).is_none() {
            return Err(Error::InvalidParameter(
                "removed member not found".to_string(),
            ));
        }
        // A later mkdir at the same path begins a new generation. Surviving
        // aliases still own their inode metadata through LinkGroups.
        order_tracker.prune(&path);
        return Ok(());
    }
    let mut xattrs = erofs_xattrs(xattrs, mode);
    if !matches!(kind, Kind::ImplicitDir | Kind::Restamp | Kind::Link(_)) {
        let mut added = false;
        if inherit_uid {
            xattrs.push(XattrEntry::new_nydus(NYDUS_XATTR_UID_INHERIT, b"1"));
            added = true;
        }
        if inherit_gid {
            xattrs.push(XattrEntry::new_nydus(NYDUS_XATTR_GID_INHERIT, b"1"));
            added = true;
        }
        if added {
            xattrs.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
        }
    }
    let (name, parent_comps) = path
        .split_last()
        .expect("normalized members are below the root");

    let seq = if matches!(kind, Kind::Restamp) {
        0
    } else {
        order_tracker.next()
    };

    let is_new_non_symlink = matches!(
        kind,
        Kind::Reg(_) | Kind::Char(_) | Kind::Block(_) | Kind::Fifo
    );
    let mut node = match kind {
        Kind::Remove => unreachable!("removals are applied before inode creation"),
        Kind::Restamp => {
            let node = find_node_mut(root, &path)
                .ok_or_else(|| Error::InvalidParameter("restamped member not found".to_string()))?;
            node.mtime = mtime;
            node.mtime_nsec = mtime_nsec;
            if let Some(meta) = node
                .link_group
                .and_then(|group| groups.meta.get_mut(&group))
            {
                meta.mtime = mtime;
                meta.mtime_nsec = mtime_nsec;
            }
            return Ok(());
        }
        Kind::Whiteout => {
            let parent = ensure_dir(root, parent_comps, seq, order_tracker);
            let TarNodeData::Dir(children) = &mut parent.data else {
                unreachable!("ensure_dir returns a directory");
            };
            match children.get_mut(name.as_slice()) {
                Some(existing) if existing.is_dir() => {
                    if !existing
                        .xattrs
                        .as_slice()
                        .iter()
                        .any(XattrEntry::is_nydus_dir_whiteout)
                    {
                        existing
                            .xattrs
                            .insert_sorted(XattrEntry::new_nydus(NYDUS_XATTR_DIR_WHITEOUT, b"1"));
                    }
                }
                _ => {
                    let data = if blob_writer.z_erofs_enabled() {
                        TarNodeData::ZFile(blob_writer.write_reader_z(&mut std::io::empty(), 0)?)
                    } else {
                        TarNodeData::File(Box::new(ChunkedFile {
                            chunks: Vec::new(),
                            chunk_size_bits,
                        }))
                    };
                    children.insert(
                        name.as_slice().into(),
                        TarNode {
                            mode: 0o100644,
                            uid,
                            gid,
                            size: 0,
                            mtime,
                            mtime_nsec,
                            nlink: 1,
                            xattrs: CompactXattrs::default(),
                            link_group: None,
                            data,
                        },
                    );
                }
            }
            return Ok(());
        }
        Kind::Dir | Kind::ImplicitDir => {
            let is_implicit = matches!(kind, Kind::ImplicitDir);
            let parent = ensure_dir(root, parent_comps, seq, order_tracker);
            let parent_default_acl = default_acl_of(parent).map(Vec::from);
            let TarNodeData::Dir(children) = &mut parent.data else {
                unreachable!("ensure_dir returns a directory");
            };
            let (dir, created) = child_dir(children, name, parent_default_acl.as_deref());
            let preserve_whiteout = dir
                .xattrs
                .as_slice()
                .iter()
                .any(XattrEntry::is_nydus_dir_whiteout);
            let was_implicit_or_promoted =
                !created && (dir.is_implicit_dir() || dir.is_promoted_dir());
            let prev_xattrs = (!created).then(|| dir.xattrs.take());
            dir.mode = 0o040000 | (mode & 0o7777);
            dir.uid = uid;
            dir.gid = gid;
            dir.mtime = mtime;
            dir.mtime_nsec = mtime_nsec;
            if created {
                if let Some(ref def) = parent_default_acl {
                    apply_inherited_acls_tar(&mut xattrs, def, mode, true);
                }
            } else if let Some(prev) = prev_xattrs {
                preserve_inherited_dir_acls_tar(&mut xattrs, &prev, mode);
            }
            if preserve_whiteout {
                xattrs.push(XattrEntry::new_nydus(NYDUS_XATTR_DIR_WHITEOUT, b"1"));
            }
            if is_implicit {
                xattrs.push(XattrEntry::new_nydus(NYDUS_XATTR_DIR_IMPLICIT, b"1"));
                xattrs.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
                order_tracker.record_implicit(&path, seq);
            } else if was_implicit_or_promoted {
                let implicit_seq = order_tracker.record_promoted(&path, seq);
                xattrs.push(XattrEntry::new_nydus(
                    NYDUS_XATTR_DIR_PROMOTED,
                    implicit_seq.to_le_bytes(),
                ));
                xattrs.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
            } else {
                if preserve_whiteout {
                    xattrs
                        .sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
                }
                order_tracker.record(&path, seq);
            }
            dir.xattrs = xattrs.into();
            return Ok(());
        }
        Kind::Reg(size) => {
            // Stream the file data into the blob right now; this is where
            // aligned placement happens for the streaming path too.
            let data = if blob_writer.z_erofs_enabled() {
                TarNodeData::ZFile(blob_writer.write_reader_z(data, size)?)
            } else {
                let chunks = blob_writer.write_reader_chunks(data, size)?;
                TarNodeData::File(Box::new(ChunkedFile {
                    chunks,
                    chunk_size_bits,
                }))
            };
            TarNode {
                mode: 0o100000 | (mode & 0o7777),
                uid,
                gid,
                size,
                mtime,
                mtime_nsec,
                nlink: 1,
                xattrs: xattrs.into(),
                link_group: None,
                data,
            }
        }
        Kind::Link(target_comps) => {
            // Assign (or reuse) the target's hardlink group, then insert a
            // full copy so the group survives even if the target is later
            // replaced by an upper layer.
            let target = find_node_mut(root, &target_comps)
                .ok_or_else(|| Error::InvalidParameter("hardlink target not found".to_string()))?;
            if target.is_dir() {
                return Err(Error::InvalidParameter(
                    "hardlink to a directory".to_string(),
                ));
            }
            let group = match target.link_group {
                Some(group) => group,
                None => {
                    groups.next += 1;
                    let group = NonZeroU32::new(groups.next).expect("group ids start at 1");
                    target.link_group = Some(group);
                    let target_parent =
                        target_comps[..target_comps.len().saturating_sub(1)].to_vec();
                    let origin_seq = order_tracker.orders.get(&target_comps).copied();
                    groups.origin.insert(group, (target_parent, origin_seq));
                    group
                }
            };
            if let Some((origin_parent, _)) = groups.origin.get(&group) {
                if origin_parent.as_slice() != parent_comps {
                    groups.cross_dir.insert(group);
                }
            }
            // Each link is a separate copy; the inode as the group's latest
            // link member left it is the one this member updates.
            let mut target_xattrs = if let Some(meta) = groups.meta.get(&group) {
                target.mode = meta.mode;
                target.uid = meta.uid;
                target.gid = meta.gid;
                target.mtime = meta.mtime;
                target.mtime_nsec = meta.mtime_nsec;
                meta.xattrs.clone()
            } else {
                target.xattrs.take()
            };
            // As containerd applies it, the link member's metadata lands on
            // the shared inode; chmod does not apply to a symlink. Its lchown
            // runs first and, on a non-directory, always kills file
            // capabilities (ATTR_KILL_PRIV), even as root with an unchanged
            // owner; the member's own xattrs are set afterwards, so only a
            // capability the member itself carries survives.
            let new_acl_clear = xattrs
                .iter()
                .find_map(XattrEntry::nydus_acl_clear_mask)
                .unwrap_or(0);
            let new_has_access_acl = xattrs
                .iter()
                .any(|e| e.name_index == EROFS_XATTR_INDEX_POSIX_ACL_ACCESS && e.suffix.is_empty());
            let mut merged_acl_clear = target_xattrs
                .iter()
                .find_map(XattrEntry::nydus_acl_clear_mask)
                .unwrap_or(0);
            let mut merged_acl_inherited = target_xattrs
                .iter()
                .find_map(XattrEntry::nydus_acl_inherited_mask)
                .unwrap_or(0);
            if new_has_access_acl {
                merged_acl_clear &= !NYDUS_ACL_CLEAR_ACCESS;
                merged_acl_inherited &= !NYDUS_ACL_INHERITED_ACCESS;
            }
            if new_acl_clear & NYDUS_ACL_CLEAR_ACCESS != 0 {
                merged_acl_inherited &= !NYDUS_ACL_INHERITED_ACCESS;
            }
            merged_acl_clear |= new_acl_clear;
            target_xattrs.retain(|x| {
                let key = (x.name_index, x.suffix.as_slice());
                key != (EROFS_XATTR_INDEX_SECURITY, XATTR_CAPABILITY_SUFFIX)
                    && x.nydus_acl_clear_mask().is_none()
                    && x.nydus_acl_inherited_mask().is_none()
                    && !x.is_nydus_gid_inherit()
                    && !(new_acl_clear & NYDUS_ACL_CLEAR_ACCESS != 0
                        && key == (EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, &[][..]))
                    && !xattrs
                        .iter()
                        .any(|new| key == (new.name_index, new.suffix.as_slice()))
            });
            if !matches!(target.data, TarNodeData::Symlink(_)) {
                target.mode = (target.mode & 0o170000) | (mode & 0o7777);
            }
            target.uid = uid;
            target.gid = gid;
            target.mtime = mtime;
            target.mtime_nsec = mtime_nsec;
            target_xattrs.extend(
                xattrs
                    .into_iter()
                    .filter(|x| x.nydus_acl_clear_mask().is_none()),
            );
            if inherit_gid {
                target_xattrs.push(XattrEntry::new_nydus(NYDUS_XATTR_GID_INHERIT, b"1"));
            }
            if !matches!(target.data, TarNodeData::Symlink(_))
                && norm::chmod_access_acl_xattrs(&mut target_xattrs, target.mode)
            {
                merged_acl_clear |= NYDUS_ACL_CLEAR_ACCESS;
                merged_acl_inherited &= !NYDUS_ACL_INHERITED_ACCESS;
            }
            if merged_acl_clear != 0 {
                target_xattrs.push(XattrEntry::new_nydus(
                    NYDUS_XATTR_ACL_CLEAR,
                    [merged_acl_clear],
                ));
            }
            if merged_acl_inherited != 0 {
                target_xattrs.push(XattrEntry::new_nydus(
                    NYDUS_XATTR_ACL_INHERITED,
                    [merged_acl_inherited],
                ));
            }
            target_xattrs.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
            groups.meta.insert(
                group,
                LinkMeta {
                    mode: target.mode,
                    uid,
                    gid,
                    mtime,
                    mtime_nsec,
                    xattrs: target_xattrs.clone(),
                },
            );
            target.xattrs = target_xattrs.into();
            let target = find_node(root, &target_comps).expect("target exists");
            TarNode {
                mode: target.mode,
                uid: target.uid,
                gid: target.gid,
                size: target.size,
                mtime: target.mtime,
                mtime_nsec: target.mtime_nsec,
                nlink: 1,
                xattrs: target.xattrs.clone(),
                link_group: Some(group),
                data: match &target.data {
                    TarNodeData::File(file) => TarNodeData::File(file.clone()),
                    TarNodeData::ZFile(zfile) => TarNodeData::ZFile(zfile.clone()),
                    TarNodeData::Symlink(target) => TarNodeData::Symlink(target.clone()),
                    TarNodeData::Device { rdev } => TarNodeData::Device { rdev: *rdev },
                    TarNodeData::Fifo => TarNodeData::Fifo,
                    TarNodeData::Dir(_) => {
                        unreachable!("hardlinks to directories are rejected above")
                    }
                },
            }
        }
        Kind::Symlink(target) => TarNode {
            mode: 0o120000 | 0o777,
            uid,
            gid,
            size: target.len() as u64,
            mtime,
            mtime_nsec,
            nlink: 1,
            xattrs: xattrs.into(),
            link_group: None,
            data: TarNodeData::Symlink(Box::new(target)),
        },
        Kind::Char(rdev) | Kind::Block(rdev) => TarNode {
            mode: if matches!(kind, Kind::Char(_)) {
                0o020000
            } else {
                0o060000
            } | (mode & 0o7777),
            uid,
            gid,
            size: 0,
            mtime,
            mtime_nsec,
            nlink: 1,
            xattrs: xattrs.into(),
            link_group: None,
            data: TarNodeData::Device { rdev },
        },
        Kind::Fifo => TarNode {
            mode: 0o010000 | (mode & 0o7777),
            uid,
            gid,
            size: 0,
            mtime,
            mtime_nsec,
            nlink: 1,
            xattrs: xattrs.into(),
            link_group: None,
            data: TarNodeData::Fifo,
        },
    };

    let parent = ensure_dir(root, parent_comps, seq, order_tracker);
    if is_new_non_symlink {
        if let Some(parent_default_acl) = default_acl_of(parent) {
            let mut node_xattrs = node.xattrs.take();
            apply_inherited_acls_tar(&mut node_xattrs, parent_default_acl, node.mode, false);
            node.xattrs = node_xattrs.into();
        }
    }
    let TarNodeData::Dir(children) = &mut parent.data else {
        unreachable!("ensure_dir returns a directory");
    };
    if let Some(prev) = children.insert(name.as_slice().into(), node) {
        if prev.is_dir() {
            order_tracker.prune(&path);
        }
    }
    order_tracker.record(&path, seq);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::inode::ChildRef;
    use nydus_format::erofs::{
        EROFS_BLOCK_SIZE, EROFS_FT_CHRDEV, EROFS_FT_DIR, EROFS_FT_FIFO, EROFS_FT_REG_FILE,
        EROFS_FT_SYMLINK, EROFS_XATTR_INDEX_SECURITY, EROFS_XATTR_INDEX_USER,
    };
    use std::io::Write;

    const MTIME: u64 = 1_700_000_000;

    fn header(entry_type: tar::EntryType, path: &str, size: u64, mode: u32) -> tar::Header {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(entry_type);
        header.set_path(path).unwrap();
        header.set_size(size);
        header.set_mode(mode);
        header.set_uid(1000);
        header.set_gid(2000);
        header.set_mtime(MTIME);
        header
    }

    /// Appends a PAX extended header carrying the given `SCHILY.xattr.*`
    /// records ahead of the next entry.
    fn append_pax_xattrs(builder: &mut tar::Builder<Vec<u8>>, xattrs: &[(&str, &[u8])]) {
        let mut body = Vec::new();
        for (name, value) in xattrs {
            let record = [
                format!("SCHILY.xattr.{name}=").into_bytes(),
                value.to_vec(),
                b"\n".to_vec(),
            ]
            .concat();
            // PAX records are "<len> key=value\n" where len counts itself.
            let mut len = record.len() + 1;
            len += len.to_string().len();
            if len.to_string().len() + record.len() + 1 != len {
                len += 1;
            }
            body.extend_from_slice(format!("{len} ").as_bytes());
            body.extend_from_slice(&record);
        }
        let mut header = tar::Header::new_ustar();
        header.set_entry_type(tar::EntryType::XHeader);
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, body.as_slice()).unwrap();
    }

    fn build(tar_bytes: &[u8]) -> Result<Vec<InodeInfo>> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("layer.tar");
        std::fs::write(&path, tar_bytes).unwrap();
        let mut blob_writer = crate::build::plain_blob_writer(Vec::new(), EROFS_BLOCK_SIZE);
        build_tar_layer_tree(&path, &mut blob_writer, EROFS_BLOCK_SIZE)
    }

    fn children(inodes: &[InodeInfo], index: usize) -> &[ChildRef] {
        match &inodes[index].data {
            InodeData::Directory(dir) => &dir.children,
            _ => panic!("inode {index} is not a directory"),
        }
    }

    fn child<'a>(inodes: &'a [InodeInfo], dir: usize, name: &str) -> (&'a ChildRef, &'a InodeInfo) {
        let child = children(inodes, dir)
            .iter()
            .find(|child| child.name == name.as_bytes())
            .unwrap_or_else(|| panic!("{name} missing"));
        (child, &inodes[child.inode_index])
    }

    #[test]
    fn regular_files_stream_into_chunks_and_keep_tar_metadata() {
        let mut builder = tar::Builder::new(Vec::new());
        let payload = vec![0xa5u8; EROFS_BLOCK_SIZE as usize + 100];
        let mut h = header(
            tar::EntryType::Regular,
            "./usr/bin/tool",
            payload.len() as u64,
            0o755,
        );
        h.set_cksum();
        builder.append(&h, payload.as_slice()).unwrap();
        let mut h = header(tar::EntryType::Regular, "usr/bin/empty", 0, 0o644);
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let tar_bytes = builder.into_inner().unwrap();

        let inodes = build(&tar_bytes).unwrap();
        let (usr_ref, _) = child(&inodes, 0, "usr");
        assert_eq!(usr_ref.file_type, EROFS_FT_DIR);
        let (_, usr) = child(&inodes, 0, "usr");
        // Implicit directories get root-owned 0755.
        assert_eq!(usr.mode & 0o7777, 0o755);
        assert_eq!((usr.uid, usr.gid), (0, 0));
        let bin_index = child(&inodes, usr_ref.inode_index, "bin").0.inode_index;

        let (tool_ref, tool) = child(&inodes, bin_index, "tool");
        assert_eq!(tool_ref.file_type, EROFS_FT_REG_FILE);
        assert_eq!(tool.mode, 0o100755);
        assert_eq!((tool.uid, tool.gid, tool.mtime), (1000, 2000, MTIME));
        assert_eq!(tool.size, payload.len() as u64);
        let InodeData::RegularFile {
            chunk_index_entries,
            ..
        } = &tool.data
        else {
            panic!("tool must be chunk based");
        };
        assert_eq!(chunk_index_entries.len(), 2, "two 4KiB chunks");

        let (_, empty) = child(&inodes, bin_index, "empty");
        assert_eq!(empty.size, 0);
        let InodeData::RegularFile {
            chunk_index_entries,
            ..
        } = &empty.data
        else {
            panic!("empty must be chunk based");
        };
        assert!(chunk_index_entries.is_empty());
        // Root mtime is normalized for reproducibility.
        assert_eq!(inodes[0].mtime, 0);
    }

    #[test]
    fn explicit_directories_override_implicit_ones() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Regular, "a/b/file", 1, 0o600);
        h.set_cksum();
        builder.append(&h, &b"x"[..]).unwrap();
        let mut h = header(tar::EntryType::Directory, "a/b/", 0, 0o700);
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let mut h = header(tar::EntryType::Directory, "./", 0, 0o711);
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let inodes = build(&builder.into_inner().unwrap()).unwrap();

        // Apply ignores the root member.
        assert_eq!(inodes[0].mode, 0o040755);
        assert_eq!((inodes[0].uid, inodes[0].gid), (0, 0));
        let a = child(&inodes, 0, "a").0.inode_index;
        let (_, b) = child(&inodes, a, "b");
        assert_eq!(b.mode, 0o040700);
        assert_eq!((b.uid, b.gid, b.mtime), (1000, 2000, MTIME));
        assert_eq!(
            children(&inodes, child(&inodes, a, "b").0.inode_index).len(),
            1
        );
    }

    #[test]
    fn hardlinks_share_one_inode_with_the_right_nlink() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Regular, "bin/busybox", 5, 0o755);
        h.set_cksum();
        builder.append(&h, &b"hello"[..]).unwrap();
        for name in ["bin/sh", "bin/ls"] {
            let mut h = header(tar::EntryType::Link, name, 0, 0o755);
            h.set_link_name("bin/busybox").unwrap();
            h.set_cksum();
            builder.append(&h, &b""[..]).unwrap();
        }
        let inodes = build(&builder.into_inner().unwrap()).unwrap();

        let bin = child(&inodes, 0, "bin").0.inode_index;
        let indexes: Vec<usize> = ["busybox", "sh", "ls"]
            .iter()
            .map(|name| child(&inodes, bin, name).0.inode_index)
            .collect();
        assert!(indexes.iter().all(|&i| i == indexes[0]), "one inode");
        assert_eq!(inodes[indexes[0]].nlink, 3);
        assert_eq!(inodes[indexes[0]].size, 5);
        assert_eq!(children(&inodes, bin).len(), 3);
    }

    #[test]
    fn hardlink_member_metadata_lands_on_the_shared_inode() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Regular, "file", 1, 0o644);
        h.set_cksum();
        builder.append(&h, &b"x"[..]).unwrap();
        append_pax_xattrs(&mut builder, &[("user.link", b"1")]);
        let mut h = header(tar::EntryType::Link, "alias", 0, 0o600);
        h.set_link_name("file").unwrap();
        h.set_uid(7);
        h.set_mtime(MTIME + 5);
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let inodes = build(&builder.into_inner().unwrap()).unwrap();

        let (file_ref, file) = child(&inodes, 0, "file");
        assert_eq!(
            child(&inodes, 0, "alias").0.inode_index,
            file_ref.inode_index
        );
        assert_eq!((file.mode, file.uid, file.mtime), (0o100600, 7, MTIME + 5));
        assert_eq!(file.xattrs.len(), 1);
        assert_eq!(file.xattrs[0].suffix, b"link");
    }

    #[test]
    fn hardlink_members_through_different_names_accumulate_on_the_inode() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Regular, "file", 1, 0o644);
        h.set_cksum();
        builder.append(&h, &b"x"[..]).unwrap();
        for (name, target, xattr) in [("a", "file", false), ("b", "a", true)] {
            if xattr {
                append_pax_xattrs(&mut builder, &[("user.link", b"1")]);
            }
            let mut h = header(tar::EntryType::Link, name, 0, 0o600);
            h.set_link_name(target).unwrap();
            h.set_cksum();
            builder.append(&h, &b""[..]).unwrap();
        }
        // Linking through "file" again must not revert what "b" set via "a".
        let mut h = header(tar::EntryType::Link, "c", 0, 0o600);
        h.set_link_name("file").unwrap();
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let inodes = build(&builder.into_inner().unwrap()).unwrap();

        let (_, file) = child(&inodes, 0, "file");
        assert_eq!(file.nlink, 4);
        assert_eq!(file.xattrs.len(), 1);
        assert_eq!(file.xattrs[0].suffix, b"link");
    }

    #[test]
    fn hardlink_member_drops_file_capabilities_unless_it_carries_them() {
        for link_capability in [None, Some([3u8, 0, 0, 4].as_slice())] {
            let mut builder = tar::Builder::new(Vec::new());
            append_pax_xattrs(
                &mut builder,
                &[("security.capability", &[1, 0, 0, 2]), ("user.keep", b"k")],
            );
            let mut h = header(tar::EntryType::Regular, "file", 1, 0o755);
            h.set_cksum();
            builder.append(&h, &b"x"[..]).unwrap();
            if let Some(value) = link_capability {
                append_pax_xattrs(&mut builder, &[("security.capability", value)]);
            }
            let mut h = header(tar::EntryType::Link, "alias", 0, 0o755);
            h.set_link_name("file").unwrap();
            h.set_cksum();
            builder.append(&h, &b""[..]).unwrap();
            let inodes = build(&builder.into_inner().unwrap()).unwrap();

            let (file_ref, file) = child(&inodes, 0, "file");
            assert_eq!(
                child(&inodes, 0, "alias").0.inode_index,
                file_ref.inode_index
            );
            let xattrs: Vec<(u8, &[u8], &[u8])> = file
                .xattrs
                .iter()
                .map(|x| (x.name_index, x.suffix.as_slice(), x.value.as_slice()))
                .collect();
            let mut expected = vec![(EROFS_XATTR_INDEX_USER, &b"keep"[..], &b"k"[..])];
            if let Some(value) = link_capability {
                expected.push((EROFS_XATTR_INDEX_SECURITY, &b"capability"[..], value));
            }
            assert_eq!(xattrs, expected, "link capability {link_capability:?}");
        }
    }

    #[test]
    fn oversized_xattr_value_fails_bootstrap_rendering() {
        use crate::build::bootstrap::BootstrapBuilder;

        for (len, ok) in [(u16::MAX as usize, true), (u16::MAX as usize + 1, false)] {
            let mut builder = tar::Builder::new(Vec::new());
            append_pax_xattrs(&mut builder, &[("user.big", &vec![b'v'; len])]);
            let mut h = header(tar::EntryType::Directory, "dir/", 0, 0o755);
            h.set_cksum();
            builder.append(&h, &b""[..]).unwrap();
            let mut inodes = build(&builder.into_inner().unwrap()).unwrap();
            let rendered = BootstrapBuilder::new(&mut inodes).build();
            assert_eq!(rendered.is_ok(), ok, "len {len}");
        }
    }

    #[test]
    fn overwritten_hardlinks_are_not_counted_in_the_final_tree() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut original = header(tar::EntryType::Regular, "original", 1, 0o644);
        original.set_cksum();
        builder.append(&original, b"a".as_slice()).unwrap();
        let mut link = header(tar::EntryType::Link, "alias", 0, 0o644);
        link.set_link_name("original").unwrap();
        link.set_cksum();
        builder.append(&link, std::io::empty()).unwrap();
        let mut replacement = header(tar::EntryType::Regular, "alias", 1, 0o644);
        replacement.set_cksum();
        builder.append(&replacement, b"b".as_slice()).unwrap();
        let inodes = build(&builder.into_inner().unwrap()).unwrap();
        assert_eq!(child(&inodes, 0, "original").1.nlink, 1);
        assert_eq!(child(&inodes, 0, "alias").1.nlink, 1);
        assert_ne!(
            child(&inodes, 0, "original").0.inode_index,
            child(&inodes, 0, "alias").0.inode_index
        );
    }

    #[test]
    fn hardlink_to_a_missing_target_is_an_error() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Link, "sh", 0, 0o755);
        h.set_link_name("busybox").unwrap();
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let err = build(&builder.into_inner().unwrap())
            .err()
            .expect("must fail");
        let report = err.report().to_string();
        assert!(
            report.contains("hardlink target \"busybox\" not found"),
            "{report}"
        );
    }

    #[test]
    fn symlinks_devices_fifos_and_whiteouts_map_to_their_inode_types() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Symlink, "lib64", 0, 0o777);
        h.set_link_name("usr/lib").unwrap();
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let mut h = header(tar::EntryType::Char, "dev/null", 0, 0o666);
        h.set_device_major(1).unwrap();
        h.set_device_minor(3).unwrap();
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let mut h = header(tar::EntryType::Fifo, "run/pipe", 0, 0o600);
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let mut h = header(tar::EntryType::Regular, "etc/.wh.old.conf", 0, 0o644);
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let mut h = header(tar::EntryType::Regular, "opt/.wh..wh..opq", 0, 0o644);
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let inodes = build(&builder.into_inner().unwrap()).unwrap();

        let (link_ref, link) = child(&inodes, 0, "lib64");
        assert_eq!(link_ref.file_type, EROFS_FT_SYMLINK);
        assert_eq!(link.mode, 0o120777);
        assert_eq!(link.size, "usr/lib".len() as u64);
        assert!(matches!(&link.data, InodeData::Symlink { target, .. } if target == b"usr/lib"));

        let dev = child(&inodes, 0, "dev").0.inode_index;
        let (null_ref, null) = child(&inodes, dev, "null");
        assert_eq!(null_ref.file_type, EROFS_FT_CHRDEV);
        assert_eq!(null.mode, 0o020666);
        assert!(matches!(
            null.data,
            InodeData::Device { rdev } if rdev == libc::makedev(1, 3) as u32
        ));

        let run = child(&inodes, 0, "run").0.inode_index;
        let (pipe_ref, pipe) = child(&inodes, run, "pipe");
        assert_eq!(pipe_ref.file_type, EROFS_FT_FIFO);
        assert!(matches!(pipe.data, InodeData::FifoOrSocket));

        // Whiteouts survive as plain regular files for `merge`.
        let etc = child(&inodes, 0, "etc").0.inode_index;
        assert_eq!(
            child(&inodes, etc, ".wh.old.conf").0.file_type,
            EROFS_FT_REG_FILE
        );
        let opt = child(&inodes, 0, "opt").0.inode_index;
        assert_eq!(
            child(&inodes, opt, ".wh..wh..opq").0.file_type,
            EROFS_FT_REG_FILE
        );
    }

    #[test]
    fn pax_xattrs_become_sorted_erofs_xattrs() {
        let mut builder = tar::Builder::new(Vec::new());
        append_pax_xattrs(
            &mut builder,
            &[
                ("user.note", b"hi"),
                ("security.capability", &[1, 0, 0, 2]),
                ("unknown.prefix", b"dropped"),
            ],
        );
        let mut h = header(tar::EntryType::Regular, "bin/ping", 1, 0o755);
        h.set_cksum();
        builder.append(&h, &b"p"[..]).unwrap();
        let inodes = build(&builder.into_inner().unwrap()).unwrap();

        let bin = child(&inodes, 0, "bin").0.inode_index;
        let (_, ping) = child(&inodes, bin, "ping");
        let names: Vec<(u8, &[u8], &[u8])> = ping
            .xattrs
            .iter()
            .map(|x| (x.name_index, x.suffix.as_slice(), x.value.as_slice()))
            .collect();
        assert_eq!(
            names,
            vec![
                (EROFS_XATTR_INDEX_USER, &b"note"[..], &b"hi"[..]),
                (
                    EROFS_XATTR_INDEX_SECURITY,
                    &b"capability"[..],
                    &[1u8, 0, 0, 2][..]
                ),
            ]
        );
    }

    #[test]
    fn pax_timestamp_and_ownership_are_preserved() {
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([
                ("mtime", b"1700000001.1234567899".as_slice()),
                ("uid", b"1234".as_slice()),
                ("gid", b"5678".as_slice()),
            ])
            .unwrap();
        let mut header = header(tar::EntryType::Regular, "file", 1, 0o644);
        header.set_cksum();
        builder.append(&header, b"x".as_slice()).unwrap();
        let inodes = build(&builder.into_inner().unwrap()).unwrap();
        let file = child(&inodes, 0, "file").1;
        assert_eq!((file.uid, file.gid), (1234, 5678));
        assert_eq!((file.mtime, file.mtime_nsec), (1700000001, 123456789));
    }

    #[test]
    fn pax_size_overrides_the_legacy_header() {
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("size", b"5".as_slice())])
            .unwrap();
        let mut header = header(tar::EntryType::Regular, "file", 0, 0o644);
        header.set_cksum();
        builder.append(&header, b"hello".as_slice()).unwrap();
        let inodes = build(&builder.into_inner().unwrap()).unwrap();
        assert_eq!(child(&inodes, 0, "file").1.size, 5);
    }

    #[test]
    fn gzip_members_are_decoded_as_one_tar_stream() {
        let mut builder = tar::Builder::new(Vec::new());
        for name in ["first", "second"] {
            let mut header = header(tar::EntryType::Regular, name, 3, 0o644);
            header.set_cksum();
            builder.append(&header, b"abc".as_slice()).unwrap();
        }
        let plain = builder.into_inner().unwrap();
        let mut gzip = Vec::new();
        for bytes in [&plain[..1024], &plain[1024..]] {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            encoder.write_all(bytes).unwrap();
            gzip.extend_from_slice(&encoder.finish().unwrap());
        }
        let inodes = build(&gzip).unwrap();
        assert_eq!(child(&inodes, 0, "first").1.size, 3);
        assert_eq!(child(&inodes, 0, "second").1.size, 3);
        gzip.pop();
        assert!(build(&gzip).is_err());
    }

    #[test]
    fn gzip_layers_are_sniffed_and_unsupported_entries_rejected() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Regular, "f", 3, 0o644);
        h.set_cksum();
        builder.append(&h, &b"abc"[..]).unwrap();
        let plain = builder.into_inner().unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(&plain).unwrap();
        let gz = encoder.finish().unwrap();
        let inodes = build(&gz).unwrap();
        assert_eq!(child(&inodes, 0, "f").1.size, 3);

        let mut builder = tar::Builder::new(Vec::new());
        // 'V' is a GNU volume header: a valid entry nydus has no use for.
        let mut h = header(tar::EntryType::new(b'V'), "volume", 0, 0o644);
        h.set_cksum();
        builder.append(&h, &b""[..]).unwrap();
        let err = build(&builder.into_inner().unwrap())
            .err()
            .expect("must fail");
        let report = err.report().to_string();
        assert!(report.contains("unsupported tar entry type"), "{report}");
    }

    #[test]
    fn plain_tar_with_gzip_magic_filename_is_not_misidentified_as_gzip() {
        // Construct a raw valid USTAR tar block whose filename begins with the
        // 3-byte gzip DEFLATE header (`1f 8b 08`) so 2- or 3-byte magic
        // sniffing alone would misclassify it as gzip.
        let mut block = [0u8; 512];
        let name = b"\x1f\x8b\x08not-gzip";
        block[..name.len()].copy_from_slice(name);
        block[100..108].copy_from_slice(b"0000644\0");
        block[108..116].copy_from_slice(b"0000000\0");
        block[116..124].copy_from_slice(b"0000000\0");
        block[124..136].copy_from_slice(b"00000000003\0");
        block[136..148].copy_from_slice(b"14524313000\0");
        block[148..156].fill(b' ');
        block[156] = b'0';
        block[257..263].copy_from_slice(b"ustar\0");
        block[263..265].copy_from_slice(b"00");
        let sum: u32 = block.iter().map(|&b| u32::from(b)).sum();
        let cksum = format!("{sum:06o}\0 ");
        block[148..156].copy_from_slice(cksum.as_bytes());

        let mut tar_bytes = Vec::with_capacity(2048);
        tar_bytes.extend_from_slice(&block);
        let mut data_block = [0u8; 512];
        data_block[..3].copy_from_slice(b"abc");
        tar_bytes.extend_from_slice(&data_block);
        tar_bytes.extend_from_slice(&[0u8; 1024]);

        let inodes = build(&tar_bytes).unwrap();
        let InodeData::Directory(dir) = &inodes[0].data else {
            panic!("root must be directory");
        };
        let entry = dir
            .children
            .iter()
            .find(|c| c.name == name)
            .expect("plain tar file starting with gzip magic must be parsed");
        assert_eq!(inodes[entry.inode_index].size, 3);
    }

    #[test]
    fn direct_tar_build_chmods_extended_access_acl_to_final_mode() {
        let encode_acl = |entries: &[(u16, u16, u32)]| -> Vec<u8> {
            let mut out = 2u32.to_le_bytes().to_vec();
            for &(tag, perm, id) in entries {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&perm.to_le_bytes());
                out.extend_from_slice(&id.to_le_bytes());
            }
            out
        };
        let acl_mask7 = encode_acl(&[
            (0x01, 7, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 7, u32::MAX),
            (0x20, 0, u32::MAX),
        ]);
        let acl_minimal = encode_acl(&[
            (0x01, 7, u32::MAX),
            (0x04, 5, u32::MAX),
            (0x20, 0, u32::MAX),
        ]);
        let want_dir_acl = encode_acl(&[
            (0x01, 7, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 0, u32::MAX),
        ]);
        let want_file_acl = encode_acl(&[
            (0x01, 6, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 0, u32::MAX),
        ]);
        let want_link_acl = encode_acl(&[
            (0x01, 6, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 0, u32::MAX),
            (0x20, 0, u32::MAX),
        ]);

        let mut builder = tar::Builder::new(Vec::new());
        // Directory 0740 with extended access ACL mask 7 -> mask 4.
        append_pax_xattrs(&mut builder, &[("system.posix_acl_access", &acl_mask7)]);
        let mut h = header(tar::EntryType::Directory, "d/", 0, 0o740);
        h.set_cksum();
        builder.append(&h, std::io::empty()).unwrap();

        // Regular file 0640 with extended access ACL mask 7 -> mask 4.
        append_pax_xattrs(&mut builder, &[("system.posix_acl_access", &acl_mask7)]);
        let mut h = header(tar::EntryType::Regular, "f", 1, 0o640);
        h.set_cksum();
        builder.append(&h, b"x".as_slice()).unwrap();

        // Regular file 0640 + hardlink 0600 (no xattr) -> shared inode mask becomes 0.
        append_pax_xattrs(&mut builder, &[("system.posix_acl_access", &acl_mask7)]);
        let mut h = header(tar::EntryType::Regular, "src", 1, 0o640);
        h.set_cksum();
        builder.append(&h, b"y".as_slice()).unwrap();
        let mut h = header(tar::EntryType::Link, "lnk", 0, 0o600);
        h.set_link_name("src").unwrap();
        h.set_cksum();
        builder.append(&h, std::io::empty()).unwrap();

        // Minimal 3-entry access ACL folds into mode (no access ACL xattr emitted).
        append_pax_xattrs(&mut builder, &[("system.posix_acl_access", &acl_minimal)]);
        let mut h = header(tar::EntryType::Regular, "min", 1, 0o640);
        h.set_cksum();
        builder.append(&h, b"z".as_slice()).unwrap();

        let inodes = build(&builder.into_inner().unwrap()).unwrap();
        let access_acl = |name: &str| -> Option<Vec<u8>> {
            child(&inodes, 0, name)
                .1
                .xattrs
                .iter()
                .find(|x| x.name_index == EROFS_XATTR_INDEX_POSIX_ACL_ACCESS && x.suffix.is_empty())
                .map(|x| x.value.clone())
        };
        assert_eq!(access_acl("d"), Some(want_dir_acl));
        assert_eq!(access_acl("f"), Some(want_file_acl));
        assert_eq!(access_acl("src"), Some(want_link_acl.clone()));
        assert_eq!(access_acl("lnk"), Some(want_link_acl));
        assert_eq!(access_acl("min"), None);
    }

    #[test]
    fn direct_tar_build_inherits_parent_default_acl_across_files_hardlinks_and_subdirs() {
        let encode_acl = |entries: &[(u16, u16, u32)]| -> Vec<u8> {
            let mut out = 2u32.to_le_bytes().to_vec();
            for &(tag, perm, id) in entries {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&perm.to_le_bytes());
                out.extend_from_slice(&id.to_le_bytes());
            }
            out
        };
        let default_acl = encode_acl(&[
            (0x01, 7, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 7, u32::MAX),
            (0x20, 0, u32::MAX),
        ]);
        let want_link_mask2 = encode_acl(&[
            (0x01, 6, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 2, u32::MAX),
            (0x20, 0, u32::MAX),
        ]);
        let want_implicit_dir_acc = encode_acl(&[
            (0x01, 7, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 5, u32::MAX),
            (0x20, 5, u32::MAX),
        ]);
        let want_file_0644 = encode_acl(&[
            (0x01, 6, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 4, u32::MAX),
        ]);
        let want_late_dir_0740 = encode_acl(&[
            (0x01, 7, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 4, u32::MAX),
            (0x20, 0, u32::MAX),
        ]);

        let mut builder = tar::Builder::new(Vec::new());
        // Parent d/ with extended default ACL.
        append_pax_xattrs(&mut builder, &[("system.posix_acl_default", &default_acl)]);
        let mut h = header(tar::EntryType::Directory, "d/", 0, 0o750);
        h.set_cksum();
        builder.append(&h, std::io::empty()).unwrap();

        // d/new (no explicit ACL) + d/link (mode 0620) -> shared inode keeps inherited ACL with mask 2.
        let mut h = header(tar::EntryType::Regular, "d/new", 1, 0o644);
        h.set_cksum();
        builder.append(&h, b"a".as_slice()).unwrap();
        let mut h = header(tar::EntryType::Link, "d/link", 0, 0o620);
        h.set_link_name("d/new").unwrap();
        h.set_cksum();
        builder.append(&h, std::io::empty()).unwrap();

        // Implicit subdir d/sub/ + d/sub/f inherit default and access ACLs.
        let mut h = header(tar::EntryType::Regular, "d/sub/f", 1, 0o644);
        h.set_cksum();
        builder.append(&h, b"b".as_slice()).unwrap();

        // Late explicit dir d/late/ (mode 0740) after d/late/before keeps inherited default ACL
        // and chmod-adjusts inherited access ACL to mask 4.
        let mut h = header(tar::EntryType::Regular, "d/late/before", 1, 0o644);
        h.set_cksum();
        builder.append(&h, b"c".as_slice()).unwrap();
        let mut h = header(tar::EntryType::Directory, "d/late/", 0, 0o740);
        h.set_cksum();
        builder.append(&h, std::io::empty()).unwrap();

        // Explicit subdir clearing both default and access ACLs stops inheritance.
        append_pax_xattrs(
            &mut builder,
            &[
                ("system.posix_acl_default", b""),
                ("system.posix_acl_access", b""),
            ],
        );
        let mut h = header(tar::EntryType::Directory, "d/cleared/", 0, 0o740);
        h.set_cksum();
        builder.append(&h, std::io::empty()).unwrap();
        let mut h = header(tar::EntryType::Regular, "d/cleared/child", 1, 0o644);
        h.set_cksum();
        builder.append(&h, b"d".as_slice()).unwrap();

        let inodes = build(&builder.into_inner().unwrap()).unwrap();
        let xattr_of = |inode: &InodeInfo, name_index: u8| -> Option<Vec<u8>> {
            inode
                .xattrs
                .iter()
                .find(|x| x.name_index == name_index && x.suffix.is_empty())
                .map(|x| x.value.clone())
        };
        let (d_ref, _) = child(&inodes, 0, "d");
        let d_idx = d_ref.inode_index;
        let (_, new_inode) = child(&inodes, d_idx, "new");
        let (_, link_inode) = child(&inodes, d_idx, "link");
        assert_eq!(new_inode.mode & 0o7777, 0o620);
        assert_eq!(
            xattr_of(new_inode, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS),
            Some(want_link_mask2.clone())
        );
        assert_eq!(
            xattr_of(link_inode, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS),
            Some(want_link_mask2)
        );

        let (sub_ref, sub_inode) = child(&inodes, d_idx, "sub");
        assert_eq!(
            xattr_of(sub_inode, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT),
            Some(default_acl.clone())
        );
        assert_eq!(
            xattr_of(sub_inode, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS),
            Some(want_implicit_dir_acc)
        );
        let (_, sub_f) = child(&inodes, sub_ref.inode_index, "f");
        assert_eq!(
            xattr_of(sub_f, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS),
            Some(want_file_0644)
        );

        let (_, late_inode) = child(&inodes, d_idx, "late");
        assert_eq!(
            xattr_of(late_inode, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT),
            Some(default_acl)
        );
        assert_eq!(
            xattr_of(late_inode, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS),
            Some(want_late_dir_0740)
        );

        let (cleared_ref, cleared_inode) = child(&inodes, d_idx, "cleared");
        assert_eq!(
            xattr_of(cleared_inode, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT),
            None
        );
        assert_eq!(
            xattr_of(cleared_inode, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS),
            None
        );
        let (_, cleared_child) = child(&inodes, cleared_ref.inode_index, "child");
        assert_eq!(
            xattr_of(cleared_child, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS),
            None
        );
    }

    #[test]
    fn whiteout_named_dirs_preserve_dir_whiteout_in_both_orders() {
        let mut builder = tar::Builder::new(Vec::new());

        // Order A: whiteout before child under whiteout-named dir.
        let mut h = header(tar::EntryType::Directory, ".wh.first/", 0, 0o700);
        h.set_cksum();
        builder.append(&h, std::io::empty()).unwrap();
        let mut h = header(tar::EntryType::Regular, ".wh.first/child", 1, 0o644);
        h.set_cksum();
        builder.append(&h, b"a".as_slice()).unwrap();

        // Order B: child under whiteout-named dir before whiteout.
        let mut h = header(tar::EntryType::Regular, ".wh.second/child", 1, 0o644);
        h.set_cksum();
        builder.append(&h, b"b".as_slice()).unwrap();
        let mut h = header(tar::EntryType::Regular, ".wh.second", 0, 0o644);
        h.set_cksum();
        builder.append(&h, std::io::empty()).unwrap();

        // Order C: child under whiteout-named dir with NO whiteout header.
        let mut h = header(tar::EntryType::Regular, ".wh.onlydir/child", 1, 0o644);
        h.set_cksum();
        builder.append(&h, b"c".as_slice()).unwrap();

        let inodes = build(&builder.into_inner().unwrap()).unwrap();
        for name in [".wh.first", ".wh.second"] {
            let (entry, inode) = child(&inodes, 0, name);
            assert_eq!(entry.file_type, EROFS_FT_DIR);
            assert_eq!(inode.mode & 0o7777, 0o755);
            assert!(inode.xattrs.iter().any(XattrEntry::is_nydus_dir_implicit));
            assert!(inode.xattrs.iter().any(XattrEntry::is_nydus_dir_whiteout));
            let _ = child(&inodes, entry.inode_index, "child");
        }
        let (only_ref, only_inode) = child(&inodes, 0, ".wh.onlydir");
        assert_eq!(only_ref.file_type, EROFS_FT_DIR);
        assert!(only_inode
            .xattrs
            .iter()
            .any(XattrEntry::is_nydus_dir_implicit));
        assert!(!only_inode
            .xattrs
            .iter()
            .any(XattrEntry::is_nydus_dir_whiteout));
    }
}
