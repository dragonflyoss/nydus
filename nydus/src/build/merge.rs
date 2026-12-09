use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

use nydus_core::build::bootstrap::{
    fit_z_devices_past_bootstrap, place_z_device_slots, BootstrapBuilder, ZRelocation,
    FLATTENED_BLOB_ALIGNMENT,
};
use nydus_core::build::inode::{
    choose_epoch, flatten_tree, packed_inode, set_root_prefetch_blobs_xattr, InodeData,
    NamedChildren, NodeAttrs, TreeNode,
};
use nydus_core::reader::RawDirEntry;
use nydus_core::{BlobId, ErofsReader};
use nydus_error::{Context, Error, Result};
use nydus_format::blob::{BlobFooter, BlobMetadata, BlobMetadataChunkGroupExtent};
use nydus_format::erofs::{
    ErofsChunkAddr, ErofsDeviceSlot, ErofsInode, XattrEntry, ZErofsComprCfgs, EROFS_BLOB_ID_SIZE,
    EROFS_BLOCK_SIZE, EROFS_FT_BLKDEV, EROFS_FT_CHRDEV, EROFS_FT_DIR, EROFS_FT_FIFO,
    EROFS_FT_REG_FILE, EROFS_FT_SOCK, EROFS_FT_SYMLINK, EROFS_INODE_CHUNK_BASED,
    EROFS_INODE_COMPRESSED_FULL, EROFS_NULL_ADDR, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS,
    EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT, EROFS_XATTR_INDEX_TRUSTED, NYDUS_ACL_CLEAR_ACCESS,
    NYDUS_ACL_CLEAR_DEFAULT, NYDUS_ACL_INHERITED_ACCESS, NYDUS_ACL_INHERITED_DEFAULT,
    Z_EROFS_MAP_HEADER_SIZE,
};

use super::tar_normalize::{
    apply_inherited_acls, chmod_access_acl_xattrs, find_acl, resolve_root_path, RootPathLstat,
};
use crate::build::ChunkDedup;

const OCI_WHITEOUT_PREFIX: &[u8] = b".wh.";
const OCI_OPAQUE_MARKER: &[u8] = b".wh..wh..opq";

/// Return freed glibc heap pages to the OS. The consumed merge tree leaves
/// ~100 MiB of freed small allocations that glibc keeps in its arenas; the
/// buffers allocated afterwards (inode table growth, render buffer) are
/// large mmap'd blocks that cannot reuse them, so without trimming the peak
/// RSS stacks both.
fn release_freed_heap() {
    // malloc_trim is glibc-only; musl has no equivalent (and no arena bloat).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::malloc_trim(0);
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WhiteoutSpec {
    Oci,
}

/// Classification of one raw directory entry under a [`WhiteoutSpec`].
enum DirEntryKind<'a> {
    Dot,
    Opaque,
    Whiteout(&'a [u8]),
    Entry,
}

impl WhiteoutSpec {
    fn has_whiteout_prefix(self, name: &[u8]) -> bool {
        match self {
            Self::Oci => name.starts_with(OCI_WHITEOUT_PREFIX),
        }
    }

    fn classify<'a>(self, entry: &'a RawDirEntry, allow_dir: bool) -> DirEntryKind<'a> {
        if entry.name == b"." || entry.name == b".." {
            return DirEntryKind::Dot;
        }
        if entry.file_type == EROFS_FT_DIR && !allow_dir {
            return DirEntryKind::Entry;
        }
        match self {
            Self::Oci if entry.name == OCI_OPAQUE_MARKER => DirEntryKind::Opaque,
            Self::Oci => match entry.name.strip_prefix(OCI_WHITEOUT_PREFIX) {
                Some(target) => DirEntryKind::Whiteout(target),
                None => DirEntryKind::Entry,
            },
        }
    }
}

/// Identifies a hardlink group across layers: the inode's home layer and nid.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct MergeLinkId {
    layer_id: u32,
    nid: u64,
}

/// One source layer participating in the k-way merge: its metadata reader
/// and the mapping from its local blob indexes to the merged device table.
struct MergeLayer {
    layer_id: u32,
    reader: ErofsReader,
    epoch: u64,
    fixed_nsec: u32,
    local_to_global: HashMap<u16, u16>,
    /// The layer's blob in the merged device table, where its aliased groups
    /// live (see [`LayerDedup`]).
    global_device: u16,
    /// Set for chunk-based layers merged with chunk dedup: the layer's blob
    /// meta and, per chunk group, the lower-layer group it aliases.
    dedup: Option<LayerDedup>,
    /// Set for z_erofs layers: how their compressed data moves.
    z: Option<ZRelocation>,
}

/// Single-layer `lstat` outcome used by `lookup_for_mkparent`.
enum LayerLstat {
    NotFound,
    NotDir,
    Dir(u64),
    Symlink(Vec<u8>),
    Other,
}

/// Result of resolving a path inside one source layer, mirroring
/// `continuity/fs.RootPath(parent, path)` + `os.Lstat(ppath)` in
/// containerd's `archive.mkparent`.
enum LayerPathLookup {
    /// Path does not exist in this layer; keep checking lower layers.
    NotFound,
    /// Path resolves to a directory in this layer at `resolved_path`.
    Dir {
        nid: u64,
        resolved_path: Vec<Vec<u8>>,
    },
    /// Path resolves to a non-directory (including an OCI `.wh.<name>`
    /// whiteout, which overlayfs Apply materializes as a `c 0 0` device), or
    /// `RootPath` / `Lstat` fails with `ENOTDIR` / `too many links`;
    /// stop checking lower layers.
    NonDir,
}

/// Attributes copied up from a physical lower layer directory by containerd's
/// `archive.mkparent` (`copyDirInfo` + `copyUpXAttrs`).
struct MkparentCopyUp {
    mode: u16,
    uid: u32,
    gid: u32,
    xattrs: Vec<XattrEntry>,
}

impl MergeLayer {
    fn read_inode(&self, nid: u64) -> Result<ErofsInode<'_>> {
        self.reader
            .inode(nid)
            .with_context(|| format!("failed to read inode: {nid}"))
    }

    fn read_dir_entries(&self, nid: u64) -> Result<Vec<RawDirEntry>> {
        let inode = self.read_inode(nid)?;
        Ok(self.reader.read_dir(nid, &inode)?)
    }

    fn is_implicit_dir(&self, nid: u64) -> Result<bool> {
        let inode = self.read_inode(nid)?;
        Ok(self
            .reader
            .read_xattrs(nid, &inode)?
            .iter()
            .any(XattrEntry::is_nydus_dir_implicit))
    }

    fn is_implicit_or_promoted_dir(&self, nid: u64) -> Result<bool> {
        let inode = self.read_inode(nid)?;
        Ok(self
            .reader
            .read_xattrs(nid, &inode)?
            .iter()
            .any(|x| x.is_nydus_dir_implicit() || x.nydus_dir_promoted_order().is_some()))
    }

    /// Classifies one directory entry from this layer. Explicit empty
    /// directories named like an OCI whiteout/opaque marker are treated as
    /// whiteouts (matching `containerd/archive.Apply`), whereas implicit
    /// parent directories (e.g. `.wh.etc/` for `.wh.etc/somefile`) stay
    /// ordinary directories. When `overlay_whiteouts` is true (multi-layer
    /// OverlayFS stacks), a regular `0:0` character device is also treated as
    /// a kernel OverlayFS whiteout for its own entry name, while a single-layer
    /// bind mount (`overlay_whiteouts == false`) keeps it as a visible device.
    fn classify_entry<'a>(
        &self,
        entry: &'a RawDirEntry,
        spec: WhiteoutSpec,
        overlay_whiteouts: bool,
    ) -> Result<DirEntryKind<'a>> {
        let allow_dir = entry.file_type == EROFS_FT_DIR
            && spec.has_whiteout_prefix(&entry.name)
            && !self.is_implicit_dir(entry.nid)?
            && self
                .read_dir_entries(entry.nid)?
                .iter()
                .all(|c| c.name == b"." || c.name == b"..");
        let kind = spec.classify(entry, allow_dir);
        if matches!(kind, DirEntryKind::Entry)
            && overlay_whiteouts
            && entry.file_type == EROFS_FT_CHRDEV
            && self.read_inode(entry.nid)?.rdev() == 0
        {
            return Ok(DirEntryKind::Whiteout(&entry.name));
        }
        Ok(kind)
    }

    /// Resolves `path` strictly within this single layer, mirroring
    /// `continuity/fs.RootPath(parent, "/"+path)` + `os.Lstat(ppath)` in
    /// containerd's `archive.mkparent` (lexical `filepath.Join` cleanup of
    /// relative targets and `linksWalked <= 255` symlink budget, treating
    /// OCI `.wh.<name>` markers as non-directory whiteout devices).
    fn lookup_for_mkparent(&self, path: &[Vec<u8>], spec: WhiteoutSpec) -> Result<LayerPathLookup> {
        if path.is_empty() {
            return Ok(LayerPathLookup::Dir {
                nid: self.reader.superblock().root_nid(),
                resolved_path: Vec::new(),
            });
        }
        let mut cur = Vec::new();
        for comp in path {
            cur.push(b'/');
            cur.extend_from_slice(comp);
        }
        let Some(final_path) = resolve_root_path(&cur, |cleaned| {
            let comps: Vec<Vec<u8>> = cleaned
                .split(|&b| b == b'/')
                .filter(|c| !c.is_empty())
                .map(|c| c.to_vec())
                .collect();
            Ok(match self.lstat_in_layer(&comps, spec)? {
                LayerLstat::NotFound | LayerLstat::Dir(_) | LayerLstat::Other => {
                    RootPathLstat::Pass
                }
                LayerLstat::NotDir => RootPathLstat::Stop,
                LayerLstat::Symlink(target) => RootPathLstat::Symlink(target),
            })
        })?
        else {
            return Ok(LayerPathLookup::NonDir);
        };
        let comps: Vec<Vec<u8>> = final_path
            .split(|&b| b == b'/')
            .filter(|c| !c.is_empty())
            .map(|c| c.to_vec())
            .collect();
        match self.lstat_in_layer(&comps, spec)? {
            LayerLstat::Dir(nid) => Ok(LayerPathLookup::Dir {
                nid,
                resolved_path: comps,
            }),
            LayerLstat::NotFound => Ok(LayerPathLookup::NotFound),
            LayerLstat::NotDir | LayerLstat::Symlink(_) | LayerLstat::Other => {
                Ok(LayerPathLookup::NonDir)
            }
        }
    }

    fn lstat_in_layer(&self, comps: &[Vec<u8>], spec: WhiteoutSpec) -> Result<LayerLstat> {
        let mut dir_nid = self.reader.superblock().root_nid();
        if comps.is_empty() {
            return Ok(LayerLstat::Dir(dir_nid));
        }
        for (idx, comp) in comps.iter().enumerate() {
            let mut found = None;
            let mut whited_out = false;
            let entries = self.read_dir_entries(dir_nid)?;
            for entry in entries.iter().filter(|e| is_named_dir_entry(e)) {
                match self.classify_entry(entry, spec, false)? {
                    DirEntryKind::Dot | DirEntryKind::Opaque => continue,
                    DirEntryKind::Whiteout(target) => {
                        if target == comp.as_slice() {
                            whited_out = true;
                        }
                    }
                    DirEntryKind::Entry => {
                        if entry.name == *comp {
                            found = Some(entry);
                        }
                    }
                }
            }
            let is_last = idx + 1 == comps.len();
            let Some(entry) = found else {
                return Ok(if whited_out && self.layer_id > 0 {
                    if is_last {
                        LayerLstat::Other
                    } else {
                        LayerLstat::NotDir
                    }
                } else {
                    LayerLstat::NotFound
                });
            };
            let (file_type, entry_nid) = (entry.file_type, entry.nid);
            if is_last {
                return Ok(match file_type {
                    EROFS_FT_DIR => LayerLstat::Dir(entry_nid),
                    EROFS_FT_SYMLINK => {
                        let inode = self.read_inode(entry_nid)?;
                        LayerLstat::Symlink(self.reader.read_symlink(entry_nid, &inode)?)
                    }
                    _ => LayerLstat::Other,
                });
            }
            if file_type != EROFS_FT_DIR {
                return Ok(LayerLstat::NotDir);
            }
            dir_nid = entry_nid;
        }
        Ok(LayerLstat::Dir(dir_nid))
    }
}

/// A lower layer's chunk group that an upper layer's identical group reuses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GroupAlias {
    /// Device slot of the group in the merged device table.
    device_id: u16,
    /// The group's first block within that device's blob, the same unit as a
    /// chunk index entry's `blkaddr`.
    blkaddr: u64,
}

/// One chunk-based layer's cross-layer dedup state: its blob meta, the
/// oracle for group digests and chunk layouts, and one alias per group.
struct LayerDedup {
    metadata: BlobMetadata,
    /// Alias of every chunk group, `None` when the group keeps its own copy.
    aliases: Vec<Option<GroupAlias>>,
}

impl LayerDedup {
    /// Map one chunk index entry of this layer into the merged address space:
    /// the entry follows its group's cross-layer alias when it has one, and
    /// stays put on its own device otherwise.
    fn relocate(&self, blkaddr: u64, mapped_device: u16) -> Result<ErofsChunkAddr> {
        let logical_offset = blkaddr
            .checked_mul(EROFS_BLOCK_SIZE as u64)
            .ok_or_else(|| {
                Error::InvalidImage(format!(
                    "chunk address {blkaddr} overflows the blob address space"
                ))
            })?;
        let group_index = self
            .metadata
            .chunk_group_index(logical_offset)
            .ok_or_else(|| {
                Error::InvalidImage(format!(
                    "chunk address {blkaddr} is past the source blob's {} blocks",
                    self.metadata.logical_block_count()
                ))
            })?;
        let Some(alias) = self.aliases[group_index] else {
            return Ok(ErofsChunkAddr {
                blkaddr,
                device_id: mapped_device,
            });
        };
        let group = self
            .metadata
            .chunk_group(group_index)
            .expect("a resolved group index is within the table");
        let offset = blkaddr
            .checked_sub(group.logical_block_offset())
            .ok_or_else(|| {
                Error::InvalidImage(format!(
                    "chunk address {blkaddr} precedes its group {group_index} at block {}",
                    group.logical_block_offset()
                ))
            })?;
        Ok(ErofsChunkAddr {
            blkaddr: alias.blkaddr + offset,
            device_id: alias.device_id,
        })
    }
}

/// The (layer, nid) variants of one merged path, in lower..upper order.
/// Directories keep every stacked directory variant so their children merge;
/// for any other kind only the topmost variant exists (upper shadows lower).
struct KWayVariants {
    /// Indexes into the layer slice paired with the nid in that layer.
    variants: Vec<(usize, u64)>,
    is_dir: bool,
}

/// A lazily expanded node of the merged tree: children are produced by
/// k-way merging the variant directories' entries on demand, so no merged
/// tree is ever materialised — peak memory is one directory's entry list
/// plus the DFS path.
struct KWayNode<'a> {
    layers: &'a [MergeLayer],
    whiteout_spec: WhiteoutSpec,
    /// Path components from root for directories in multi-layer merges, used
    /// only when an implicit/promoted upper directory needs `mkparent`
    /// attribute copy-up from physical lower layers.
    path: Vec<Vec<u8>>,
    variants: KWayVariants,
    /// Inheritable attributes (`S_ISGID` group and POSIX default ACL) on the
    /// merged parent directory across layers, ordered by `(layer_index,
    /// tar_order)`. Newly created children inherit the parent state that was
    /// active when they were created; later headers on the parent (including
    /// late same-layer headers) do not retroactively alter them.
    parent_inheritance: DirInheritanceTimeline,
    /// This directory's own timeline once `attrs()` resolved it, passed
    /// down to its children.
    resolved_inheritance: Option<DirInheritanceTimeline>,
    /// True when rewriting an already-merged bootstrap (e.g. `nydus optimize`):
    /// preserve each directory's final xattrs verbatim without re-running
    /// cross-layer POSIX default ACL or setgid inheritance.
    preserve_merged_attrs: bool,
}

#[derive(Clone, Debug)]
struct DirInheritancePoint {
    layer_index: usize,
    order: Option<u32>,
    setgid_gid: Option<u32>,
    default_acl: Option<Vec<u8>>,
}

#[derive(Clone, Default)]
struct DirInheritanceTimeline(std::rc::Rc<[DirInheritancePoint]>);

impl DirInheritanceTimeline {
    fn from_points(points: Vec<DirInheritancePoint>) -> Self {
        Self(std::rc::Rc::from(points))
    }

    fn xattr_tar_order(xattrs: &[XattrEntry]) -> Option<u32> {
        xattrs
            .iter()
            .find(|entry| entry.is_nydus_tar_order())
            .and_then(|entry| entry.value.as_slice().try_into().ok())
            .map(u32::from_le_bytes)
    }

    fn xattr_link_origin(xattrs: &[XattrEntry]) -> Option<&[u8]> {
        xattrs
            .iter()
            .find(|entry| entry.is_nydus_link_origin())
            .map(|entry| entry.value.as_slice())
    }

    fn at(&self, layer_index: usize, order: Option<u32>) -> Option<&DirInheritancePoint> {
        self.0.iter().rev().find(|point| {
            point.layer_index < layer_index
                || (point.layer_index == layer_index
                    && match (point.order, order) {
                        (Some(parent_order), Some(child_order)) => parent_order <= child_order,
                        _ => true,
                    })
        })
    }

    fn setgid_gid_at(&self, layer_index: usize, order: Option<u32>) -> Option<u32> {
        self.at(layer_index, order).and_then(|p| p.setgid_gid)
    }

    fn default_acl_at(&self, layer_index: usize, order: Option<u32>) -> Option<&[u8]> {
        self.at(layer_index, order)
            .and_then(|p| p.default_acl.as_deref())
    }
}

impl KWayVariants {
    fn top(&self) -> (usize, u64) {
        *self
            .variants
            .last()
            .expect("a merged path always has at least one variant")
    }
}

impl<'a> KWayNode<'a> {
    fn root(layers: &'a [MergeLayer], whiteout_spec: WhiteoutSpec) -> Self {
        Self::root_with_mode(layers, whiteout_spec, false)
    }

    fn root_for_rewrite(layers: &'a [MergeLayer]) -> Self {
        Self::root_with_mode(layers, WhiteoutSpec::Oci, true)
    }

    fn root_with_mode(
        layers: &'a [MergeLayer],
        whiteout_spec: WhiteoutSpec,
        preserve_merged_attrs: bool,
    ) -> Self {
        Self {
            layers,
            whiteout_spec,
            path: Vec::new(),
            variants: KWayVariants {
                variants: layers
                    .iter()
                    .enumerate()
                    .map(|(index, layer)| (index, layer.reader.superblock().root_nid()))
                    .collect(),
                is_dir: true,
            },
            parent_inheritance: DirInheritanceTimeline::default(),
            resolved_inheritance: None,
            preserve_merged_attrs,
        }
    }

    fn top_layer_and_inode(&self) -> Result<(&'a MergeLayer, u64)> {
        let (layer_index, nid) = self.variants.top();
        Ok((&self.layers[layer_index], nid))
    }

    fn strip_inherited_acls(xattrs: &mut Vec<XattrEntry>) {
        // Strip POSIX ACLs that single-layer `nydus build --source-type tar`
        // synthesized via same-layer inheritance so multi-layer merge
        // recomputes inheritance against the full stack (e.g. preserving a
        // lower layer's mkparent copy-up ACL on an implicit upper directory).
        let inherited = xattrs
            .iter()
            .find_map(XattrEntry::nydus_acl_inherited_mask)
            .unwrap_or(0);
        if inherited != 0 {
            xattrs.retain(|e| {
                let drop_access = inherited & NYDUS_ACL_INHERITED_ACCESS != 0
                    && e.name_index == EROFS_XATTR_INDEX_POSIX_ACL_ACCESS
                    && e.suffix.is_empty();
                let drop_default = inherited & NYDUS_ACL_INHERITED_DEFAULT != 0
                    && e.name_index == EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT
                    && e.suffix.is_empty();
                !(drop_access || drop_default)
            });
        }
    }

    fn read_variant_raw(
        &self,
        layer_index: usize,
        nid: u64,
    ) -> Result<(&'a MergeLayer, ErofsInode<'a>, Vec<XattrEntry>)> {
        let layer = &self.layers[layer_index];
        let inode = layer.read_inode(nid)?;
        let xattrs = layer.reader.read_xattrs(nid, &inode)?;
        Ok((layer, inode, xattrs))
    }

    fn read_variant(
        &self,
        layer_index: usize,
        nid: u64,
    ) -> Result<(&'a MergeLayer, ErofsInode<'a>, Vec<XattrEntry>)> {
        let (layer, inode, mut xattrs) = self.read_variant_raw(layer_index, nid)?;
        Self::strip_inherited_acls(&mut xattrs);
        Ok((layer, inode, xattrs))
    }

    /// Walks `comps` in the merged stack `0..=max_layer`, returning `Ok(Some(node))`
    /// if the path resolves to a directory, or `Ok(None)` if missing or non-dir.
    fn find_dir_at_layer(
        &self,
        comps: &[Vec<u8>],
        max_layer: usize,
    ) -> Result<Option<KWayNode<'a>>> {
        let mut cur = KWayNode::root(&self.layers[..=max_layer], self.whiteout_spec);
        for comp in comps {
            let Some(children) = cur.children(&mut ())? else {
                return Ok(None);
            };
            let Some((_, next)) = children.into_iter().find(|(name, _)| name == comp) else {
                return Ok(None);
            };
            if !next.variants.is_dir {
                return Ok(None);
            }
            cur = next;
        }
        Ok(Some(cur))
    }

    /// Resolves the active inheritance point (`setgid` group and POSIX default
    /// ACL) of `origin_comps` at `(target_layer, target_order)`. Used for
    /// cross-directory hardlink inodes carrying `trusted.nydus.link.origin` so
    /// their inherited group and access ACL come from the directory where the
    /// inode was originally created regardless of DFS order (including root `/`
    /// when `origin_comps` is empty).
    fn resolve_origin_inheritance(
        &self,
        origin_comps: &[Vec<u8>],
        target_layer: usize,
        target_order: Option<u32>,
    ) -> Result<Option<DirInheritancePoint>> {
        // Inspect the merged tree as it existed in `target_layer` (layers
        // `0..=target_layer`), falling back to `target_layer - 1` if a later
        // entry in `target_layer` replaced `origin_comps` with a non-directory.
        if let Some(mut cur) = self.find_dir_at_layer(origin_comps, target_layer)? {
            cur.resolve_dir_attrs()?;
            return Ok(cur
                .resolved_inheritance
                .as_ref()
                .and_then(|tl| tl.at(target_layer, target_order).cloned()));
        }
        if target_layer > 0 {
            if let Some(mut lower) = self.find_dir_at_layer(origin_comps, target_layer - 1)? {
                lower.resolve_dir_attrs()?;
                return Ok(lower
                    .resolved_inheritance
                    .as_ref()
                    .and_then(|tl| tl.at(target_layer - 1, None).cloned()));
            }
        }
        Ok(None)
    }

    /// Overlays `header_xattrs` onto copied-up `base_xattrs` (stripping
    /// `trusted.*` from the base, matching containerd's `copyUpXAttrs`, and
    /// dropping any ACL explicitly cleared by `acl_clear`) and applies Linux
    /// `posix_acl_chmod` + minimal-ACL folding to any surviving
    /// `system.posix_acl_access`.
    fn overlay_xattrs_with_chmod(
        base_xattrs: Vec<XattrEntry>,
        header_xattrs: Vec<XattrEntry>,
        acl_clear: u8,
        mode: u16,
    ) -> Vec<XattrEntry> {
        let mut merged: Vec<XattrEntry> = base_xattrs
            .into_iter()
            .filter(|entry| {
                !entry.is_nydus_merge_internal()
                    && entry.name_index != EROFS_XATTR_INDEX_TRUSTED
                    && !(acl_clear & NYDUS_ACL_CLEAR_ACCESS != 0
                        && entry.name_index == EROFS_XATTR_INDEX_POSIX_ACL_ACCESS
                        && entry.suffix.is_empty())
                    && !(acl_clear & NYDUS_ACL_CLEAR_DEFAULT != 0
                        && entry.name_index == EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT
                        && entry.suffix.is_empty())
            })
            .collect();
        for entry in header_xattrs {
            merged.retain(|e| (e.name_index, &e.suffix) != (entry.name_index, &entry.suffix));
            merged.push(entry);
        }
        chmod_access_acl_xattrs(&mut merged, mode);
        merged
    }

    /// Mirrors containerd's `archive.mkparent` lookup across physical parent
    /// layers `0..before_layer` (from highest to lowest). Used only when a
    /// directory's first visible variant is an implicit or promoted directory
    /// in `creating_layer > 0` (for example, shadowing a lower symlink or
    /// recreating a subdirectory beneath an opaque directory), so it copies
    /// the lower directory's mode, uid, gid, and non-`trusted.*` xattrs
    /// without resurrecting any lower files or redirecting writes.
    fn mkparent_copy_up(
        &self,
        path: &[Vec<u8>],
        before_layer: usize,
    ) -> Result<Option<MkparentCopyUp>> {
        if path.is_empty() || before_layer == 0 {
            return Ok(None);
        }
        for layer_idx in (0..before_layer).rev() {
            match self.layers[layer_idx].lookup_for_mkparent(path, self.whiteout_spec)? {
                LayerPathLookup::NotFound => continue,
                LayerPathLookup::NonDir => return Ok(None),
                LayerPathLookup::Dir { nid, resolved_path } => {
                    // Resolve the effective on-disk attributes of
                    // `resolved_path` as it existed at `layer_idx` (including
                    // any earlier copy-up or inherited default ACL).
                    if !resolved_path.is_empty() {
                        if let Some(mut cur) = self.find_dir_at_layer(&resolved_path, layer_idx)? {
                            let attrs = cur.resolve_dir_attrs()?;
                            let xattrs = attrs
                                .xattrs
                                .into_iter()
                                .filter(|e| e.name_index != EROFS_XATTR_INDEX_TRUSTED)
                                .collect();
                            return Ok(Some(MkparentCopyUp {
                                mode: attrs.mode,
                                uid: attrs.uid,
                                gid: attrs.gid,
                                xattrs,
                            }));
                        }
                    }
                    let (_, inode, xattrs) = self.read_variant(layer_idx, nid)?;
                    let xattrs = xattrs
                        .into_iter()
                        .filter(|e| {
                            !e.is_nydus_merge_internal()
                                && e.name_index != EROFS_XATTR_INDEX_TRUSTED
                        })
                        .collect();
                    return Ok(Some(MkparentCopyUp {
                        mode: inode.mode(),
                        uid: inode.uid(),
                        gid: inode.gid(),
                        xattrs,
                    }));
                }
            }
        }
        Ok(None)
    }

    fn inherit_parent_default_acl(
        &self,
        cur_xattrs: &mut Vec<XattrEntry>,
        timeline: &mut Vec<DirInheritancePoint>,
        layer_index: usize,
        order: Option<u32>,
        cur_mode: u16,
    ) {
        if let Some(parent_default_acl) = self.parent_inheritance.default_acl_at(layer_index, order)
        {
            let had_default = find_acl(cur_xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT).is_some();
            apply_inherited_acls(cur_xattrs, parent_default_acl, cur_mode, true, 0);
            if !had_default {
                let cur_setgid = timeline.last().and_then(|p| p.setgid_gid);
                timeline.push(DirInheritancePoint {
                    layer_index,
                    order,
                    setgid_gid: cur_setgid,
                    default_acl: Some(parent_default_acl.to_vec()),
                });
            }
        }
    }

    fn resolve_dir_attrs(&mut self) -> Result<NodeAttrs> {
        if self.preserve_merged_attrs {
            let (layer_index, nid) = self.variants.top();
            let (layer, inode, xattrs) = self.read_variant_raw(layer_index, nid)?;
            let xattrs = xattrs
                .into_iter()
                .filter(|entry| !entry.is_nydus_merge_internal())
                .collect();
            self.resolved_inheritance = Some(DirInheritanceTimeline::default());
            return Ok(NodeAttrs {
                mode: inode.mode(),
                uid: inode.uid(),
                gid: inode.gid(),
                size: inode.size(),
                mtime: inode.mtime(layer.epoch),
                mtime_nsec: inode.mtime_nsec(layer.fixed_nsec),
                nlink: inode.nlink(),
                xattrs,
            });
        }
        let variants = &self.variants.variants;

        // Walk variants from lowest to highest, tracking the effective directory
        // xattrs exactly as containerd's overlayfs Apply produces them:
        // - An implicit variant (no explicit header in that layer) keeps the
        //   lower directory's attributes and xattrs (mkparent + copyUpXAttrs),
        //   or inherits the parent's default ACL when creating a brand-new dir.
        //   When `creating_layer > 0` and the first visible variant is implicit
        //   or promoted (e.g. shadowing a lower symlink or recreating below an
        //   opaque directory), also query physical lower layers via
        //   `mkparent_copy_up` for mode/uid/gid/xattrs without resurrecting
        //   lower children.
        // - A normal explicit directory header runs mkdir in an empty upperdir:
        //   its xattrs replace the lower directory's, inheriting only the
        //   parent's active default ACL if the header doesn't supply its own.
        // - A promoted explicit directory header (an earlier child/whiteout in
        //   the same layer already triggered mkparent + copyUpXAttrs) overlays
        //   its xattrs onto the copied-up lower xattrs and chmod-updates any
        //   surviving POSIX access ACL.
        let mut chosen: Option<(usize, &'a MergeLayer, ErofsInode<'a>)> = None;
        let mut fallback: Option<(usize, &'a MergeLayer, ErofsInode<'a>)> = None;
        let mut copy_up_meta: Option<(u16, u32, u32)> = None;
        let mut cur_xattrs: Vec<XattrEntry> = Vec::new();
        let mut cur_mode: u16 = 0o040755;
        let mut cur_uid: u32 = 0;
        let mut cur_gid: u32 = 0;
        let mut timeline: Vec<DirInheritancePoint> = Vec::new();
        let creating_layer = variants[0].0;
        let mut creating_order: Option<u32> = None;

        for (pos, &(layer_index, nid)) in variants.iter().enumerate() {
            let (layer, inode, xattrs) = self.read_variant(layer_index, nid)?;
            let order = DirInheritanceTimeline::xattr_tar_order(&xattrs);
            let is_implicit = xattrs.iter().any(XattrEntry::is_nydus_dir_implicit);
            let promoted_order = xattrs.iter().find_map(XattrEntry::nydus_dir_promoted_order);
            let acl_clear = xattrs
                .iter()
                .find_map(XattrEntry::nydus_acl_clear_mask)
                .unwrap_or(0);
            let inherit_uid = xattrs.iter().any(XattrEntry::is_nydus_uid_inherit);
            let inherit_gid = xattrs.iter().any(XattrEntry::is_nydus_gid_inherit);
            if pos == 0 {
                creating_order = promoted_order.or(order);
                cur_mode = inode.mode();
                cur_uid = inode.uid();
                cur_gid = inode.gid();
                if creating_layer > 0 && (is_implicit || promoted_order.is_some()) {
                    if let Some(cu) = self.mkparent_copy_up(&self.path, creating_layer)? {
                        cur_mode = cu.mode;
                        cur_uid = cu.uid;
                        cur_gid = cu.gid;
                        cur_xattrs = cu.xattrs;
                        copy_up_meta = Some((cu.mode, cu.uid, cu.gid));
                        let default_acl =
                            find_acl(&cur_xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT)
                                .map(Vec::from);
                        if (cu.mode & 0o2000 != 0) || default_acl.is_some() {
                            timeline.push(DirInheritancePoint {
                                layer_index: creating_layer,
                                order: creating_order,
                                setgid_gid: (cu.mode & 0o2000 != 0).then_some(cu.gid),
                                default_acl,
                            });
                        }
                    }
                }
            }
            if is_implicit {
                if pos == 0 && copy_up_meta.is_none() && cur_gid == 0 {
                    if let Some(inherited_gid) = self
                        .parent_inheritance
                        .setgid_gid_at(creating_layer, creating_order)
                    {
                        cur_gid = inherited_gid;
                    }
                }
                // Under overlayfs Apply, mkparent runs mkdir(upper/D) inside
                // upper/<parent> (inheriting <parent>'s active default ACL)
                // and then copyDirInfo + copyUpXAttrs from lower D (overwriting
                // any xattr lower D already carried, while keeping inherited
                // default/access ACLs that lower D lacked).
                self.inherit_parent_default_acl(
                    &mut cur_xattrs,
                    &mut timeline,
                    layer_index,
                    order,
                    cur_mode,
                );
                if fallback.is_none() {
                    // When no layer has an explicit header for this directory,
                    // keep the first (creating) implicit variant so a later
                    // layer's setgid/ACL parent header does not retroactively
                    // alter what was inherited at creation time.
                    fallback = Some((layer_index, layer, inode));
                }
            } else {
                cur_mode = inode.mode();
                let mkdir_order = promoted_order.or(order);
                let header_xattrs: Vec<XattrEntry> = xattrs
                    .into_iter()
                    .filter(|entry| !entry.is_nydus_merge_internal())
                    .collect();
                if promoted_order.is_some() && (pos > 0 || copy_up_meta.is_some()) {
                    // Earlier descendant in this layer ran mkparent at
                    // `mkdir_order`, then the late explicit header applied
                    // lsetxattr + lchmod onto the upper dir.
                    self.inherit_parent_default_acl(
                        &mut cur_xattrs,
                        &mut timeline,
                        layer_index,
                        mkdir_order,
                        cur_mode,
                    );
                    cur_xattrs = Self::overlay_xattrs_with_chmod(
                        cur_xattrs,
                        header_xattrs,
                        acl_clear,
                        cur_mode,
                    );
                } else {
                    cur_xattrs = header_xattrs;
                    if let Some(parent_default_acl) = self
                        .parent_inheritance
                        .default_acl_at(layer_index, mkdir_order)
                    {
                        if promoted_order.is_some() {
                            timeline.push(DirInheritancePoint {
                                layer_index,
                                order: mkdir_order,
                                setgid_gid: None,
                                default_acl: Some(parent_default_acl.to_vec()),
                            });
                        }
                        apply_inherited_acls(
                            &mut cur_xattrs,
                            parent_default_acl,
                            cur_mode,
                            true,
                            acl_clear,
                        );
                    }
                    // containerd calls lchmod(mode) after lsetxattr, so an
                    // explicit access ACL's mask/owner/other entries are
                    // updated to match the header's mode (and minimal access
                    // ACLs are folded into mode bits).
                    chmod_access_acl_xattrs(&mut cur_xattrs, cur_mode);
                }
                cur_uid = if inherit_uid
                    && promoted_order.is_some()
                    && (pos > 0 || copy_up_meta.is_some())
                {
                    cur_uid
                } else {
                    inode.uid()
                };
                cur_gid = if inherit_gid {
                    if promoted_order.is_some() && (pos > 0 || copy_up_meta.is_some()) {
                        cur_gid
                    } else {
                        self.parent_inheritance
                            .setgid_gid_at(layer_index, mkdir_order)
                            .unwrap_or(inode.gid())
                    }
                } else {
                    inode.gid()
                };
                let default_acl =
                    find_acl(&cur_xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT).map(Vec::from);
                timeline.push(DirInheritancePoint {
                    layer_index,
                    order,
                    setgid_gid: (cur_mode & 0o2000 != 0).then_some(cur_gid),
                    default_acl,
                });
                chosen = Some((layer_index, layer, inode));
            }
        }

        let is_all_implicit = chosen.is_none();
        let (_chosen_layer, layer, inode) = match chosen {
            Some(chosen) => chosen,
            None => fallback.expect("a non-empty directory variant list always resolves an inode"),
        };
        let (mode, uid, gid) = if is_all_implicit {
            if let Some((cu_mode, cu_uid, cu_gid)) = copy_up_meta {
                (cu_mode, cu_uid, cu_gid)
            } else {
                (cur_mode, cur_uid, cur_gid)
            }
        } else {
            (cur_mode, cur_uid, cur_gid)
        };
        self.resolved_inheritance = Some(DirInheritanceTimeline::from_points(timeline));

        cur_xattrs.retain(|entry| !entry.is_nydus_merge_internal());
        cur_xattrs.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));

        Ok(NodeAttrs {
            mode,
            uid,
            gid,
            size: inode.size(),
            mtime: inode.mtime(layer.epoch),
            mtime_nsec: inode.mtime_nsec(layer.fixed_nsec),
            nlink: inode.nlink(),
            xattrs: cur_xattrs,
        })
    }
}

impl TreeNode<()> for KWayNode<'_> {
    type LinkKey = MergeLinkId;

    fn attrs(&mut self) -> Result<NodeAttrs> {
        if self.variants.is_dir {
            return self.resolve_dir_attrs();
        }
        let (layer_index, nid) = self.variants.top();
        let (layer, inode, mut xattrs) = self.read_variant_raw(layer_index, nid)?;
        let mode = inode.mode();
        let order = DirInheritanceTimeline::xattr_tar_order(&xattrs);
        let acl_clear = xattrs
            .iter()
            .find_map(XattrEntry::nydus_acl_clear_mask)
            .unwrap_or(0);
        let inherit_gid = xattrs.iter().any(XattrEntry::is_nydus_gid_inherit);

        // On layer 0 there are no lower layers, so `tar_normalize` and `tar`
        // already resolved each non-directory inode's creation-time `setgid`
        // group and inherited POSIX access ACL from its creating parent.
        let mut gid = inode.gid();
        if layer_index == 0 {
            if inode.file_type() != EROFS_FT_SYMLINK {
                if acl_clear & NYDUS_ACL_CLEAR_ACCESS != 0 {
                    xattrs.retain(|e| {
                        !(e.name_index == EROFS_XATTR_INDEX_POSIX_ACL_ACCESS && e.suffix.is_empty())
                    });
                } else {
                    chmod_access_acl_xattrs(&mut xattrs, mode);
                }
            }
        } else {
            Self::strip_inherited_acls(&mut xattrs);
            let origin_inheritance = if inherit_gid
                || (inode.file_type() != EROFS_FT_SYMLINK
                    && acl_clear & NYDUS_ACL_CLEAR_ACCESS == 0
                    && find_acl(&xattrs, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS).is_none())
            {
                if let Some(origin) = DirInheritanceTimeline::xattr_link_origin(&xattrs) {
                    let comps: Vec<Vec<u8>> = origin
                        .split(|&b| b == b'/')
                        .filter(|c| !c.is_empty())
                        .map(|c| c.to_vec())
                        .collect();
                    Some(self.resolve_origin_inheritance(&comps, layer_index, order)?)
                } else {
                    None
                }
            } else {
                None
            };
            if inherit_gid {
                let inherited_gid = match &origin_inheritance {
                    Some(origin) => origin.as_ref().and_then(|p| p.setgid_gid),
                    None => self.parent_inheritance.setgid_gid_at(layer_index, order),
                };
                if let Some(inherited_gid) = inherited_gid {
                    gid = inherited_gid;
                }
            }
            if inode.file_type() != EROFS_FT_SYMLINK {
                if acl_clear & NYDUS_ACL_CLEAR_ACCESS != 0 {
                    xattrs.retain(|e| {
                        !(e.name_index == EROFS_XATTR_INDEX_POSIX_ACL_ACCESS && e.suffix.is_empty())
                    });
                } else if find_acl(&xattrs, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS).is_none() {
                    let parent_default_acl: Option<Vec<u8>> = match &origin_inheritance {
                        Some(origin) => origin.as_ref().and_then(|p| p.default_acl.clone()),
                        None => self
                            .parent_inheritance
                            .default_acl_at(layer_index, order)
                            .map(Vec::from),
                    };
                    if let Some(parent_default_acl) = parent_default_acl {
                        apply_inherited_acls(&mut xattrs, &parent_default_acl, mode, false, 0);
                    }
                } else {
                    chmod_access_acl_xattrs(&mut xattrs, mode);
                }
            }
        }
        xattrs.retain(|entry| !entry.is_nydus_merge_internal());
        xattrs.sort_by(|a, b| (a.name_index, &a.suffix).cmp(&(b.name_index, &b.suffix)));
        Ok(NodeAttrs {
            mode,
            uid: inode.uid(),
            gid,
            size: inode.size(),
            mtime: inode.mtime(layer.epoch),
            mtime_nsec: inode.mtime_nsec(layer.fixed_nsec),
            nlink: inode.nlink(),
            xattrs,
        })
    }

    fn link_key(&mut self) -> Result<Option<MergeLinkId>> {
        if self.variants.is_dir {
            return Ok(None);
        }
        let (layer, nid) = self.top_layer_and_inode()?;
        let inode = layer.read_inode(nid)?;
        // Any non-directory can be hardlinked (fifos, sockets, devices and
        // symlinks included); keying on the source (layer, nid) keeps every
        // link of a group mapped to a single merged inode.
        Ok((inode.nlink() > 1).then_some(MergeLinkId {
            layer_id: layer.layer_id,
            nid,
        }))
    }

    fn children(&mut self, _ctx: &mut ()) -> Result<Option<NamedChildren<Self>>> {
        if !self.variants.is_dir {
            return Ok(None);
        }
        if self.resolved_inheritance.is_none() {
            self.resolve_dir_attrs()?;
        }
        let child_inheritance = self
            .resolved_inheritance
            .clone()
            .expect("resolve_dir_attrs records the inheritance timeline");
        let overlay_whiteouts = self.layers.len() > 1;
        let mut merged = MergedDir::default();
        for &(layer_index, nid) in &self.variants.variants {
            let layer = &self.layers[layer_index];
            merged.apply_layer(
                layer,
                layer_index,
                nid,
                self.whiteout_spec,
                overlay_whiteouts,
            )?;
        }
        Ok(Some(
            merged
                .into_entries()
                .into_iter()
                .map(|(name, variants)| {
                    let child_path = if variants.is_dir && self.layers.len() > 1 {
                        let mut p = Vec::with_capacity(self.path.len() + 1);
                        p.extend_from_slice(&self.path);
                        p.push(name.clone());
                        p
                    } else {
                        Vec::new()
                    };
                    (
                        name,
                        KWayNode {
                            layers: self.layers,
                            whiteout_spec: self.whiteout_spec,
                            path: child_path,
                            variants,
                            parent_inheritance: child_inheritance.clone(),
                            resolved_inheritance: None,
                            preserve_merged_attrs: self.preserve_merged_attrs,
                        },
                    )
                })
                .collect(),
        ))
    }

    fn leaf_data(&mut self, _ctx: &mut ()) -> Result<InodeData> {
        let (layer, nid) = self.top_layer_and_inode()?;
        let inode = layer.read_inode(nid)?;
        Ok(match inode.file_type() {
            EROFS_FT_REG_FILE if inode.data_layout() == EROFS_INODE_COMPRESSED_FULL => {
                let z = layer.z.as_ref().ok_or_else(|| {
                    Error::InvalidImage(
                        "compressed inode in a layer without a z_erofs device".to_string(),
                    )
                })?;
                let tail = layer.reader.read_z_inode_tail(nid, &inode)?;
                InodeData::ZFile {
                    tail: z.relocate_tail(tail, inode.size())?,
                    compressed_blocks: inode.i_u(),
                }
            }
            EROFS_FT_REG_FILE => {
                if inode.data_layout() != EROFS_INODE_CHUNK_BASED {
                    return Err(Error::Unsupported(
                        "merge currently only supports chunk-based regular files".to_string(),
                    ));
                }
                let chunk_size_bits = layer.reader.chunk_bits(&inode);
                let chunk_index_entries = layer
                    .reader
                    .read_chunk_index_entries(nid, &inode)?
                    .into_iter()
                    .map(|index| {
                        // A hole chunk carries no blob reference at all (its
                        // on-disk device_id bits are part of the null sentinel),
                        // so it passes through unchanged instead of being device
                        // remapped.
                        if index.blkaddr == EROFS_NULL_ADDR || index.device_id == 0 {
                            Ok(index)
                        } else {
                            let mapped = layer
                                .local_to_global
                                .get(&index.device_id)
                                .copied()
                                .ok_or_else(|| {
                                    Error::InvalidImage(format!(
                                        "missing global blob index mapping for source blob {}",
                                        index.device_id
                                    ))
                                })?;
                            match &layer.dedup {
                                Some(dedup) => dedup.relocate(index.blkaddr, mapped),
                                None => Ok(ErofsChunkAddr {
                                    blkaddr: index.blkaddr,
                                    device_id: mapped,
                                }),
                            }
                        }
                    })
                    .collect::<Result<Vec<_>>>()?;
                InodeData::RegularFile {
                    chunk_index_entries,
                    chunk_size_bits,
                }
            }
            EROFS_FT_SYMLINK => InodeData::Symlink {
                target: layer.reader.read_symlink(nid, &inode)?,
                startblk: 0,
            },
            EROFS_FT_CHRDEV | EROFS_FT_BLKDEV => InodeData::Device { rdev: inode.rdev() },
            EROFS_FT_FIFO | EROFS_FT_SOCK => InodeData::FifoOrSocket,
            other => {
                return Err(Error::Unsupported(format!(
                    "unsupported inode file type {other} while loading layer"
                )))
            }
        })
    }
}

/// Accumulated directory entries across stacked layers in lower..upper order,
/// applying OCI whiteout, opaque, shadowing, and directory-merging semantics.
#[derive(Default)]
struct MergedDir {
    entries: BTreeMap<Vec<u8>, KWayVariants>,
}

fn is_named_dir_entry(entry: &RawDirEntry) -> bool {
    entry.name != b"." && entry.name != b".."
}

impl MergedDir {
    fn apply_layer(
        &mut self,
        layer: &MergeLayer,
        layer_index: usize,
        dir_nid: u64,
        spec: WhiteoutSpec,
        overlay_whiteouts: bool,
    ) -> Result<()> {
        let entries = layer.read_dir_entries(dir_nid)?;
        let mut opaque = false;
        let mut whited_out: HashSet<Vec<u8>> = HashSet::new();
        let mut regular = Vec::with_capacity(entries.len());

        for entry in entries.into_iter().filter(is_named_dir_entry) {
            match layer.classify_entry(&entry, spec, overlay_whiteouts)? {
                DirEntryKind::Dot => continue,
                DirEntryKind::Opaque => opaque = true,
                DirEntryKind::Whiteout(target) => {
                    whited_out.insert(target.to_vec());
                }
                DirEntryKind::Entry => regular.push(entry),
            }
        }
        self.apply_partitioned(layer_index, opaque, &whited_out, regular, Some(layer))
    }

    fn apply_partitioned(
        &mut self,
        layer_index: usize,
        opaque: bool,
        whited_out: &HashSet<Vec<u8>>,
        regular: Vec<RawDirEntry>,
        layer: Option<&MergeLayer>,
    ) -> Result<()> {
        if opaque {
            self.entries.clear();
        }
        // Under containerd's privileged overlayfs Apply, a same-layer `.wh.<dir>`
        // creates a char 0:0 whiteout in the upperdir, and a subsequent explicit
        // `<dir>/` header removes that char device (`os.RemoveAll`) and runs
        // `mkdir` without setting `trusted.overlay.opaque`. The resulting upper
        // directory still merges lower directory children unless `<dir>/` itself
        // carries `.wh..wh..opq`.
        let mut explicit_recreated_dirs: HashSet<Vec<u8>> = HashSet::new();
        if let Some(layer) = layer {
            for entry in &regular {
                if entry.file_type == EROFS_FT_DIR
                    && whited_out.contains(&entry.name)
                    && !layer.is_implicit_or_promoted_dir(entry.nid)?
                {
                    explicit_recreated_dirs.insert(entry.name.clone());
                }
            }
        }
        for target in whited_out {
            if !explicit_recreated_dirs.contains(target) {
                self.entries.remove(target);
            }
        }
        for entry in regular {
            let is_dir = entry.file_type == EROFS_FT_DIR;
            match self.entries.get_mut(&entry.name) {
                Some(existing) if is_dir && existing.is_dir => {
                    existing.variants.push((layer_index, entry.nid));
                }
                _ => {
                    self.entries.insert(
                        entry.name,
                        KWayVariants {
                            variants: vec![(layer_index, entry.nid)],
                            is_dir,
                        },
                    );
                }
            }
        }
        Ok(())
    }

    fn into_entries(self) -> BTreeMap<Vec<u8>, KWayVariants> {
        self.entries
    }

    #[cfg(test)]
    fn apply_raw(&mut self, entries: Vec<RawDirEntry>, layer_index: usize, spec: WhiteoutSpec) {
        let mut opaque = false;
        let mut whited_out: HashSet<Vec<u8>> = HashSet::new();
        let mut regular: Vec<RawDirEntry> = Vec::with_capacity(entries.len());
        for entry in entries {
            match spec.classify(&entry, false) {
                DirEntryKind::Dot => continue,
                DirEntryKind::Opaque => opaque = true,
                DirEntryKind::Whiteout(target) => {
                    whited_out.insert(target.to_vec());
                }
                DirEntryKind::Entry => regular.push(entry),
            }
        }
        self.apply_partitioned(layer_index, opaque, &whited_out, regular, None)
            .expect("infallible without layer lookup");
    }
}

#[cfg(test)]
fn merge_layer_entries(
    merged: &mut BTreeMap<Vec<u8>, KWayVariants>,
    entries: Vec<RawDirEntry>,
    layer_index: usize,
    whiteout_spec: WhiteoutSpec,
) {
    let mut dir = MergedDir {
        entries: std::mem::take(merged),
    };
    dir.apply_raw(entries, layer_index, whiteout_spec);
    *merged = dir.into_entries();
}

/// What a merge with chunk dedup aliased across layers, as planned before
/// flattening.
///
/// Merge only rewrites metadata: every source blob is still mounted whole, so
/// aliasing does not shrink the blobs themselves. It saves fetching and
/// caching a duplicated group twice. A group chosen for aliasing is counted
/// even when a higher layer shadows the file that owns it, since the plan
/// runs on the blobs, not on the merged tree.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MergeDedupStats {
    /// Chunk groups whose chunk indexes follow a lower layer's identical
    /// group.
    pub aliased_groups: u64,
    /// Logical bytes those groups cover, padding included: an upper bound on
    /// the bytes the runtime no longer fetches twice, since a compressed
    /// group is fetched smaller than the bytes it decodes to.
    pub aliased_bytes: u64,
}

pub fn merge_sources_to_bootstrap_bytes(
    sources: &[PathBuf],
    whiteout_spec: WhiteoutSpec,
) -> Result<Vec<u8>> {
    let mut bootstrap = Vec::new();
    merge_sources_to_bootstrap_writer(sources, whiteout_spec, &mut bootstrap)?;
    Ok(bootstrap)
}

/// Merge the sources and stream the flattened bootstrap into `writer`,
/// returning what the cross-layer chunk dedup aliased. The merged tree is
/// never materialised (children are k-way merged on demand during
/// flattening) and the bootstrap is stream-rendered, so peak memory is the
/// flat inode table plus one directory's entries.
pub fn merge_sources_to_bootstrap_writer(
    sources: &[PathBuf],
    whiteout_spec: WhiteoutSpec,
    writer: &mut impl std::io::Write,
) -> Result<MergeDedupStats> {
    merge_sources_to_bootstrap_writer_with_chunk_dedup(
        sources,
        whiteout_spec,
        ChunkDedup::LoneChunk,
        writer,
    )
}

/// Merge the sources at a chunk dedup `level`, streaming the flattened
/// bootstrap into `writer`.
///
/// Chunk-based layers are deduplicated across layers by rewriting a
/// duplicate group's chunk indexes to the lowest layer's copy: a chunk group
/// whose digest and per-chunk length layout match an earlier layer's group
/// reuses that group's device and blocks. The layout check is required
/// because a group digest covers the payload bytes only, not the chunks'
/// boundaries, so equal content cut differently (say one 8 KiB chunk versus
/// two 4 KiB chunks) must not be aliased. The lowest layer holding a group
/// with the same content and chunk layout is the target, so the result is
/// deterministic.
///
/// `ChunkDedup::LoneChunk` aliases only groups of one chunk that is at least
/// the blob's group minimum, matching the build's rule, so packing is left
/// alone. Sources that cannot take part (z_erofs layers, blobs without chunk
/// group digests, raw devices) are merged with every copy kept instead of
/// failing. The sources' blobs are never modified.
fn merge_sources_to_bootstrap_writer_with_chunk_dedup(
    sources: &[PathBuf],
    whiteout_spec: WhiteoutSpec,
    chunk_dedup: ChunkDedup,
    writer: &mut impl std::io::Write,
) -> Result<MergeDedupStats> {
    if sources.is_empty() {
        return Err(Error::InvalidParameter(
            "merge requires at least one source".to_string(),
        ));
    }
    let first = ErofsReader::open_metadata_only(&sources[0])
        .with_context(|| format!("failed to load layer: {}", sources[0].display()))?;
    let is_z = first.z_compr_cfgs()?.is_some();
    let mut readers = Vec::with_capacity(sources.len());
    readers.push(first);
    for source in &sources[1..] {
        let reader = ErofsReader::open_metadata_only(source)
            .with_context(|| format!("failed to load layer: {}", source.display()))?;
        if reader.z_compr_cfgs()?.is_some() != is_z {
            return Err(Error::Unsupported(format!(
                "cannot merge mixed chunk-based and z_erofs layers: {} and {} have different data layouts",
                sources[0].display(),
                source.display()
            )));
        }
        readers.push(reader);
    }
    if is_z {
        merge_z_sources_to_bootstrap_writer(sources, readers, whiteout_spec, writer)?;
        return Ok(MergeDedupStats::default());
    }

    let mut device_slots = Vec::new();
    let mut blob_indexes = HashMap::new();
    let mut layers = Vec::with_capacity(sources.len());

    for (layer_id, (source, reader)) in sources.iter().zip(readers).enumerate() {
        let source_blob_id = parse_source_blob_id(source)
            .with_context(|| format!("invalid merge source: {}", source.display()))?;
        validate_single_layer_blob_source(source, &reader)?;
        let footer = BlobFooter::from_blob_path(source).with_context(|| {
            format!(
                "merge source must be a full blob file: {}",
                source.display()
            )
        })?;
        let is_empty_raw_device = footer.is_raw_device() && reader.blob_infos()?[0].blocks == 0;
        let (local_to_global, global_device) = if is_empty_raw_device {
            (HashMap::new(), 0)
        } else {
            let local_to_global = register_blobs(
                &reader,
                source_blob_id,
                &mut device_slots,
                &mut blob_indexes,
            )?;
            // A chunk-based source has exactly one external blob, registered above.
            let &global_device = local_to_global
                .values()
                .next()
                .expect("a chunk-based layer maps its single blob");
            (local_to_global, global_device)
        };
        let dedup = match chunk_dedup {
            ChunkDedup::Off => None,
            ChunkDedup::LoneChunk => {
                load_source_blob_metadata(source)?.map(|metadata| LayerDedup {
                    metadata,
                    aliases: Vec::new(),
                })
            }
        };
        layers.push(MergeLayer {
            layer_id: layer_id as u32,
            epoch: reader.superblock().epoch(),
            fixed_nsec: reader.superblock().fixed_nsec(),
            global_device,
            dedup,
            local_to_global,
            reader,
            z: None,
        });
    }
    let stats = plan_cross_layer_chunk_dedup(&mut layers, chunk_dedup)?;

    let root = KWayNode::root(&layers, whiteout_spec);

    // `flatten_tree` always yields at least the root inode; children are
    // k-way merged on demand while flattening.
    let mut inodes = flatten_tree(root, &mut ())?;
    drop(layers);
    release_freed_heap();

    let epoch = choose_epoch(&inodes);
    let blob_count = u16::try_from(device_slots.len())
        .map_err(|err| Error::Overflow(format!("device slot count exceeds u16: {err}")))?;
    let prefetch_blob_indexes = (1..=blob_count).collect::<Vec<_>>();
    set_root_prefetch_blobs_xattr(&mut inodes[0], &prefetch_blob_indexes)?;

    BootstrapBuilder::new(&mut inodes)
        .epoch(epoch)
        .device_slots(&device_slots)
        .flattened()
        .write_to(writer)?;
    Ok(stats)
}

/// Merge z_erofs layers into one multi-device bootstrap: layer `i`'s blob
/// becomes device `i + 1`, placed back to back in the mapped block space,
/// and the layers' packed inodes are concatenated into one so fragments keep
/// working. Sources are the layers' full blobs named by their SHA256 (the
/// device slot tag a store or registry serves them under); a standalone
/// bootstrap, whose slot already carries that tag, is accepted too. The
/// blobs are untouched: their data regions are the `device=`s of a kernel
/// mount and the fetch targets of the on-demand runtime.
fn merge_z_sources_to_bootstrap_writer(
    sources: &[PathBuf],
    readers: Vec<ErofsReader>,
    whiteout_spec: WhiteoutSpec,
    writer: &mut impl std::io::Write,
) -> Result<()> {
    let mut device_slots: Vec<ErofsDeviceSlot> = Vec::new();
    let mut blob_to_slot: HashMap<[u8; EROFS_BLOB_ID_SIZE], usize> = HashMap::new();
    let mut layer_slot: Vec<Option<usize>> = Vec::with_capacity(sources.len());
    let mut z_cfgs = ZErofsComprCfgs::default();
    let mut packed_algorithms: Option<(u8, &Path)> = None;
    for (source, reader) in sources.iter().zip(&readers) {
        let cfgs = reader.z_compr_cfgs()?.ok_or_else(|| {
            Error::InvalidImage(format!(
                "merge source is not a z_erofs layer: {}",
                source.display()
            ))
        })?;
        z_cfgs = z_cfgs.union(cfgs);
        if let Some(packed_nid) = reader.superblock().packed_nid() {
            let packed = reader
                .inode(packed_nid)
                .with_context(|| format!("failed to read packed inode {packed_nid}"))?;
            let tail = reader.read_z_inode_tail(packed_nid, &packed)?;
            let algorithms = *tail.get(6).ok_or_else(|| {
                Error::InvalidImage(format!(
                    "packed inode of {} has no compression algorithm header",
                    source.display()
                ))
            })?;
            if let Some((expected, first_source)) = packed_algorithms {
                if algorithms != expected {
                    return Err(Error::Unsupported(format!(
                        "cannot merge z_erofs layers with different packed inode compression algorithms: {} (0x{expected:02x}) and {} (0x{algorithms:02x})",
                        first_source.display(),
                        source.display()
                    )));
                }
            } else {
                packed_algorithms = Some((algorithms, source));
            }
        }
        let infos = reader.blob_infos()?;
        let [info] = infos else {
            return Err(Error::InvalidImage(format!(
                "z_erofs merge source must reference exactly one device: {}",
                source.display()
            )));
        };
        // Empty layers (e.g. ENV/LABEL/dir-only/whiteout-only) carry zero
        // compressed data blocks and no packed fragments: skip allocating a
        // device slot so deep layer stacks do not waste loop devices or
        // mount-option budget.
        if info.blocks == 0 && reader.superblock().packed_nid().is_none() {
            layer_slot.push(None);
            continue;
        }
        // A full blob embeds a bootstrap tagged with its data digest; the
        // merged slot must carry the full-blob digest, i.e. the file name.
        let blob_id = if BlobFooter::from_blob_path(source).is_ok() {
            parse_source_blob_id(source)
                .with_context(|| format!("invalid merge source: {}", source.display()))?
        } else {
            info.blob_id
        };
        // Deduplicate identical layer blobs so a repeated layer shares one
        // device slot (and one packed-inode slice) instead of mounting the
        // same blob twice.
        if let Some(&existing_slot) = blob_to_slot.get(&blob_id) {
            if device_slots[existing_slot].blocks() != info.blocks {
                return Err(Error::InvalidImage(format!(
                    "duplicate z_erofs blob {} has conflicting block counts ({} vs {})",
                    hex::encode(blob_id),
                    device_slots[existing_slot].blocks(),
                    info.blocks
                )));
            }
            layer_slot.push(Some(existing_slot));
        } else {
            let slot_idx = device_slots.len();
            device_slots.push(ErofsDeviceSlot::with_blob_id(info.blocks, &blob_id)?);
            blob_to_slot.insert(blob_id, slot_idx);
            layer_slot.push(Some(slot_idx));
        }
    }
    // Provisional placement right after the alignment boundary; the devices
    // are moved past the bootstrap once its size is known.
    place_z_device_slots(&mut device_slots, FLATTENED_BLOB_ALIGNMENT)?;

    // Packed inodes concatenate on the lcluster grid: every layer's packed
    // stream is block padded by the builder, so its lcluster indexes can be
    // appended verbatim (after address relocation) and its fragments shift
    // by the layers packed before it.
    let mut packed_tail: Vec<u8> = Vec::new();
    let mut packed_size = 0u64;
    let mut packed_blocks = 0u64;
    let mut slot_packed_base: HashMap<usize, (u64, u64)> = HashMap::new();
    let mut layers = Vec::with_capacity(sources.len());
    for ((layer_id, reader), slot_opt) in readers.into_iter().enumerate().zip(layer_slot) {
        let info = &reader.blob_infos()?[0];
        let (new_mapped_blkaddr, packed_base) = match slot_opt {
            None => (0, packed_size),
            Some(slot_idx) => {
                let mapped = device_slots[slot_idx].mapped_blkaddr();
                let base = if let Some(&(reused_base, reused_size)) =
                    slot_packed_base.get(&slot_idx)
                {
                    if let Some(packed_nid) = reader.superblock().packed_nid() {
                        let packed = reader
                            .inode(packed_nid)
                            .with_context(|| format!("failed to read packed inode {packed_nid}"))?;
                        if packed.size() != reused_size {
                            return Err(Error::InvalidImage(format!(
                                "duplicate z_erofs blob {} has conflicting packed inode sizes ({reused_size} vs {})",
                                hex::encode(info.blob_id),
                                packed.size()
                            )));
                        }
                    }
                    reused_base
                } else {
                    let base = packed_size;
                    if let Some(packed_nid) = reader.superblock().packed_nid() {
                        let packed = reader
                            .inode(packed_nid)
                            .with_context(|| format!("failed to read packed inode {packed_nid}"))?;
                        if packed.size() % EROFS_BLOCK_SIZE as u64 != 0 {
                            return Err(Error::InvalidImage(format!(
                                "packed inode of {} is not block padded; rebuild the layer",
                                sources[layer_id].display()
                            )));
                        }
                        let z_for_packed = ZRelocation {
                            old_mapped_blkaddr: info.mapped_blkaddr,
                            new_mapped_blkaddr: mapped,
                            packed_base: base,
                        };
                        let tail = z_for_packed.relocate_tail(
                            reader.read_z_inode_tail(packed_nid, &packed)?,
                            packed.size(),
                        )?;
                        if packed_tail.is_empty() {
                            packed_tail.extend_from_slice(&tail);
                        } else {
                            packed_tail.extend_from_slice(&tail[Z_EROFS_MAP_HEADER_SIZE + 8..]);
                        }
                        packed_size += packed.size();
                        packed_blocks += packed.i_u() as u64;
                        slot_packed_base.insert(slot_idx, (base, packed.size()));
                    }
                    base
                };
                (mapped, base)
            }
        };
        let z = ZRelocation {
            old_mapped_blkaddr: info.mapped_blkaddr,
            new_mapped_blkaddr,
            packed_base,
        };
        layers.push(MergeLayer {
            layer_id: layer_id as u32,
            epoch: reader.superblock().epoch(),
            fixed_nsec: reader.superblock().fixed_nsec(),
            global_device: 0,
            dedup: None,
            local_to_global: HashMap::new(),
            reader,
            z: Some(z),
        });
    }

    let root = KWayNode::root(&layers, whiteout_spec);
    let mut inodes = flatten_tree(root, &mut ())?;
    drop(layers);
    release_freed_heap();

    // Same epoch rule as merge_sources_to_bootstrap_writer.
    let epoch = choose_epoch(&inodes);
    let packed_index = if packed_size > 0 {
        let packed_blocks = u32::try_from(packed_blocks).map_err(|_| {
            Error::Overflow("merged packed inode block count exceeds u32".to_string())
        })?;
        inodes.push(packed_inode(
            &inodes,
            packed_tail,
            packed_blocks,
            packed_size,
            epoch,
        ));
        Some(inodes.len() - 1)
    } else {
        None
    };

    fit_z_devices_past_bootstrap(&mut inodes, epoch, &mut device_slots)?;
    BootstrapBuilder::new(&mut inodes)
        .epoch(epoch)
        .device_slots(&device_slots)
        .z_erofs(z_cfgs, packed_index)
        .write_to(writer)
        .context("failed to write merged bootstrap")?;
    Ok(())
}

/// Rewrite an existing merged bootstrap for the `optimize` flow: append an
/// "ondemand" device slot for the new blob and put its blob index first in
/// the root prefetch xattr so it is warmed before everything else. Chunk
/// indexes are left as they are: the ondemand blob fills the source blobs'
/// caches and is never read through the bootstrap. The parent bootstrap is
/// read-only; the rewritten bootstrap bytes are returned.
pub(crate) fn rewrite_bootstrap_with_ondemand_blob(
    parent_bootstrap: &Path,
    ondemand_blob_id: &[u8; EROFS_BLOB_ID_SIZE],
    ondemand_blocks: u64,
) -> Result<Vec<u8>> {
    let reader = ErofsReader::open_metadata_only(parent_bootstrap)
        .with_context(|| format!("failed to open bootstrap: {}", parent_bootstrap.display()))?;
    let blob_infos = reader.blob_infos()?.to_vec();
    if blob_infos.is_empty() {
        return Err(Error::InvalidImage(
            "parent bootstrap contains no blobs".to_string(),
        ));
    }
    if blob_infos
        .iter()
        .any(|info| info.blob_id == *ondemand_blob_id)
    {
        return Err(Error::InvalidImage(
            "parent bootstrap already contains the ondemand blob".to_string(),
        ));
    }

    // Blobs keep their indexes, so chunk indexes round-trip unchanged.
    let identity: HashMap<u16, u16> = blob_infos
        .iter()
        .map(|info| (info.blob_index, info.blob_index))
        .collect();
    let z_cfgs = reader.z_compr_cfgs()?;
    let layers = [MergeLayer {
        layer_id: 0,
        epoch: reader.superblock().epoch(),
        fixed_nsec: reader.superblock().fixed_nsec(),
        global_device: 0,
        dedup: None,
        local_to_global: identity,
        reader,
        z: z_cfgs.map(|_| ZRelocation {
            old_mapped_blkaddr: 0,
            new_mapped_blkaddr: 0,
            packed_base: 0,
        }),
    }];
    let root = KWayNode::root_for_rewrite(&layers);

    // `flatten_tree` always yields at least the root inode; children are
    // expanded lazily from the bootstrap.
    let mut inodes = flatten_tree(root, &mut ()).with_context(|| {
        format!(
            "failed to load bootstrap inode tree: {}",
            parent_bootstrap.display()
        )
    })?;
    let [MergeLayer { reader, .. }] = layers;
    release_freed_heap();

    let mut device_slots: Vec<ErofsDeviceSlot> = blob_infos
        .iter()
        .map(|info| {
            let mut slot = ErofsDeviceSlot::with_blob_id(info.blocks, &info.blob_id)?;
            if z_cfgs.is_some() {
                slot.set_mapped_blkaddr(info.mapped_blkaddr)?;
            }
            Ok(slot)
        })
        .collect::<nydus_format::error::Result<_>>()?;
    let ondemand_blob_index = u16::try_from(device_slots.len() + 1).map_err(|err| {
        Error::Overflow(format!(
            "ondemand blob index exceeds u16 device table range: {err}"
        ))
    })?;
    device_slots.push(ErofsDeviceSlot::with_blob_id(
        ondemand_blocks,
        ondemand_blob_id,
    )?);

    // Ondemand blob first, then the existing prefetch order (defaulting to all
    // blobs ascending when the parent has no prefetch xattr).
    let mut prefetch_indexes = vec![ondemand_blob_index];
    let existing = reader.read_prefetch_order();
    if existing.is_empty() {
        prefetch_indexes.extend(blob_infos.iter().map(|info| info.blob_index));
    } else {
        prefetch_indexes.extend(existing);
    }
    set_root_prefetch_blobs_xattr(&mut inodes[0], &prefetch_indexes)?;

    let epoch = choose_epoch(&inodes);
    if let Some(cfgs) = z_cfgs {
        let packed_index = if let Some(nid) = reader.superblock().packed_nid() {
            let packed = reader.inode(nid)?;
            inodes.push(packed_inode(
                &inodes,
                reader.read_z_inode_tail(nid, &packed)?.to_vec(),
                packed.i_u(),
                packed.size(),
                epoch,
            ));
            Some(inodes.len() - 1)
        } else {
            None
        };
        let end = blob_infos.iter().try_fold(0u64, |end, info| {
            info.mapped_blkaddr
                .checked_add(info.blocks)
                .map(|next| end.max(next))
                .ok_or_else(|| Error::Overflow("z device range overflow".to_string()))
        })?;
        let end = end
            .checked_mul(EROFS_BLOCK_SIZE as u64)
            .ok_or_else(|| Error::Overflow("z device byte range overflow".to_string()))?;
        place_z_device_slots(&mut device_slots[blob_infos.len()..], end)?;
        fit_z_devices_past_bootstrap(&mut inodes, epoch, &mut device_slots)?;
        return BootstrapBuilder::new(&mut inodes)
            .epoch(epoch)
            .device_slots(&device_slots)
            .z_erofs(cfgs, packed_index)
            .build();
    }
    BootstrapBuilder::new(&mut inodes)
        .epoch(epoch)
        .device_slots(&device_slots)
        .flattened()
        .build()
}

fn register_blobs(
    reader: &ErofsReader,
    source_blob_id: [u8; EROFS_BLOB_ID_SIZE],
    device_slots: &mut Vec<ErofsDeviceSlot>,
    blob_indexes: &mut HashMap<[u8; EROFS_BLOB_ID_SIZE], u16>,
) -> Result<HashMap<u16, u16>> {
    let mut local_to_global = HashMap::new();
    let infos = reader.blob_infos()?;
    let info = infos.first().ok_or_else(|| {
        Error::InvalidImage("merge source does not contain an external blob".to_string())
    })?;
    // The device slot stores the full-blob digest (the merge source file name),
    // not the per-layer data digest embedded in the source bootstrap, so a
    // registry backend can address the blob by the same digest.
    let global_blob_index = if let Some(existing) = blob_indexes.get(&source_blob_id) {
        *existing
    } else {
        let next = u16::try_from(device_slots.len())
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or_else(|| Error::Overflow("merge device count exceeds u16".to_string()))?;
        device_slots.push(ErofsDeviceSlot::with_blob_id(info.blocks, &source_blob_id)?);
        blob_indexes.insert(source_blob_id, next);
        next
    };
    local_to_global.insert(info.blob_index, global_blob_index);

    if infos.len() > 1 {
        return Err(Error::Unsupported(
            "merge source currently supports exactly one external blob".to_string(),
        ));
    }
    Ok(local_to_global)
}

/// Load the blob meta a full blob carries, the chunk group digest and
/// layout oracle for cross-layer chunk dedup. A source that cannot be
/// deduplicated returns `None`: raw device blobs (native `erofs-*` layers)
/// carry no blob meta, and a blob built without a digester has no group
/// digests to match on.
fn load_source_blob_metadata(path: &Path) -> Result<Option<BlobMetadata>> {
    let footer = BlobFooter::from_blob_path(path)
        .with_context(|| format!("merge source must be a full blob file: {}", path.display()))?;
    if footer.is_raw_device() {
        return Ok(None);
    }
    let offset = footer.blob_metadata_offset();
    let size = usize::try_from(footer.blob_metadata_size())
        .map_err(|err| Error::Overflow(format!("blob meta size too large: {err}")))?;
    let mut bytes = vec![0u8; size];
    File::open(path)
        .with_context(|| format!("failed to open blob: {}", path.display()))?
        .read_exact_at(&mut bytes, offset)
        .with_context(|| format!("failed to read blob meta: {}", path.display()))?;
    let metadata = BlobMetadata::from_bytes(bytes)
        .with_context(|| format!("failed to parse blob meta: {}", path.display()))?;
    if (0..metadata.chunk_group_count()).any(|index| metadata.chunk_group_digest(index).is_none()) {
        return Ok(None);
    }
    Ok(Some(metadata))
}

/// Decide which chunk groups of every layer above the lowest alias a lower
/// layer's group, and report what was aliased.
///
/// Groups are keyed by digest, and one digest may be cut into several chunk
/// layouts (one 8 KiB chunk versus two 4 KiB chunks). A group aliases only
/// when its chunk count and per-chunk lengths also match a lower layer's
/// group with that digest: a group digest covers the payload bytes alone, so
/// equal content cut differently resolves the chunk's address against the
/// wrong layout. The lowest group with a matching layout is the target, so
/// the plan is deterministic; a layer's group whose layout no lower layer
/// holds becomes a target for the layers above. Duplicates inside one layer
/// keep their copies: within-layer dedup belongs to build time, and the
/// layer's first group of a layout already represents that layout for the
/// layers above.
fn plan_cross_layer_chunk_dedup(
    layers: &mut [MergeLayer],
    level: ChunkDedup,
) -> Result<MergeDedupStats> {
    // Group digest -> the lowest (layer, group) of every chunk layout seen
    // for that content, in source order.
    let mut targets: HashMap<[u8; 32], Vec<(usize, usize)>> = HashMap::new();
    let mut stats = MergeDedupStats::default();
    for index in 0..layers.len() {
        let (below, rest) = layers.split_at_mut(index);
        let Some(dedup) = rest[0].dedup.as_mut() else {
            continue;
        };
        let metadata = &dedup.metadata;
        // A blob meta's index stride is the writer's chunk group minimum, so
        // a standalone chunk is one of at least this many bytes.
        let min_group_bytes = u64::from(metadata.bytes_per_chunk_group_index());
        let mut aliases = vec![None; metadata.chunk_group_count()];
        for (group_index, group) in metadata.chunk_groups().enumerate() {
            let Some(digest) = metadata.chunk_group_digest(group_index) else {
                continue;
            };
            let lone =
                group.chunk_count() == 1 && u64::from(group.uncompressed_size()) >= min_group_bytes;
            // The lowest lower-layer group with this content cut the same way.
            let mut matched = None;
            let mut layout_represented = false;
            for &(target_layer, target_group) in targets.get(&digest.get()).into_iter().flatten() {
                // A representative of this very layer is in `metadata`.
                let target_metadata = if target_layer == index {
                    metadata
                } else {
                    &below[target_layer]
                        .dedup
                        .as_ref()
                        .expect("only deduplicated layers enter the target map")
                        .metadata
                };
                let target = target_metadata
                    .chunk_group(target_group)
                    .expect("a recorded group index is within its layer's table");
                if !groups_share_chunk_layout(metadata, &group, target_metadata, &target) {
                    continue;
                }
                layout_represented = true;
                // A duplicate inside one layer keeps its copy, and one
                // representative per layout is enough for the layers above.
                if target_layer != index {
                    matched = Some((target_layer, target));
                    break;
                }
            }
            let Some((target_layer, target)) = matched else {
                if !layout_represented {
                    targets
                        .entry(digest.get())
                        .or_default()
                        .push((index, group_index));
                }
                continue;
            };
            let aliased = match level {
                ChunkDedup::Off => false,
                ChunkDedup::LoneChunk => lone,
            };
            if aliased {
                aliases[group_index] = Some(GroupAlias {
                    device_id: below[target_layer].global_device,
                    blkaddr: target.logical_block_offset(),
                });
                stats.aliased_groups += 1;
                stats.aliased_bytes += group.logical_size();
            }
        }
        dedup.aliases = aliases;
    }
    Ok(stats)
}

/// Whether two groups cut equal content into the same chunks: equal chunk
/// count and equal per-chunk lengths. With equal digests too, every chunk's
/// bytes are identical, so a block address into one group maps onto the
/// other at the same offset within the group.
fn groups_share_chunk_layout(
    source: &BlobMetadata,
    source_group: &BlobMetadataChunkGroupExtent,
    target: &BlobMetadata,
    target_group: &BlobMetadataChunkGroupExtent,
) -> bool {
    let source_chunks = source_group.chunk_range();
    let target_chunks = target_group.chunk_range();
    source_chunks.len() == target_chunks.len()
        && source_chunks
            .zip(target_chunks)
            .all(|(source_chunk, target_chunk)| {
                source.chunk_length(source_chunk) == target.chunk_length(target_chunk)
            })
}

fn parse_source_blob_id(path: &Path) -> Result<[u8; EROFS_BLOB_ID_SIZE]> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            Error::InvalidParameter(
                "merge source file name must be valid UTF-8 sha256 hex".to_string(),
            )
        })?;
    file_name
        .parse::<BlobId>()
        .map(BlobId::into_bytes)
        .context("merge source file name must be a sha256 hex string")
}

fn validate_single_layer_blob_source(path: &Path, reader: &ErofsReader) -> Result<()> {
    BlobFooter::from_blob_path(path)
        .with_context(|| format!("merge source must be a full blob file: {}", path.display()))?;
    let blob_infos = reader.blob_infos()?;
    if blob_infos.len() != 1 {
        return Err(Error::InvalidImage(
            "merge source must contain exactly one external blob".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    use nydus_format::erofs::{
        ErofsInodeExtended, ErofsSuperblock, EROFS_BLOCK_SIZE, EROFS_SUPER_OFFSET,
    };

    const OPAQUE: &str = ".wh..wh..opq";

    fn build_merge_layer(
        directory: &Path,
        name: &str,
        algorithm: Option<nydus_format::erofs::ZErofsCompressor>,
        files: &[(&str, &[u8])],
    ) -> PathBuf {
        build_merge_layer_with(directory, name, algorithm, EROFS_BLOCK_SIZE, None, files)
    }

    /// Build one merge layer over `files`, with an explicit chunk size and an
    /// optional chunk group minimum instead of the build defaults.
    fn build_merge_layer_with(
        directory: &Path,
        name: &str,
        algorithm: Option<nydus_format::erofs::ZErofsCompressor>,
        chunk_size: u32,
        chunk_group_min_size: Option<u32>,
        files: &[(&str, &[u8])],
    ) -> PathBuf {
        build_merge_layer_with_compressor(
            directory,
            name,
            algorithm,
            nydus_format::blob::BlobMetadataCompressor::None,
            chunk_size,
            chunk_group_min_size,
            files,
            ChunkDedup::LoneChunk,
        )
    }

    /// As [`build_merge_layer_with`], with an explicit chunk group compressor
    /// and build-time chunk dedup level.
    #[allow(clippy::too_many_arguments)]
    fn build_merge_layer_with_compressor(
        directory: &Path,
        name: &str,
        algorithm: Option<nydus_format::erofs::ZErofsCompressor>,
        compressor: nydus_format::blob::BlobMetadataCompressor,
        chunk_size: u32,
        chunk_group_min_size: Option<u32>,
        files: &[(&str, &[u8])],
        chunk_dedup: ChunkDedup,
    ) -> PathBuf {
        use crate::build::{build_image, BuildImageOptions, NativeLayout};
        use std::collections::HashSet;

        let source = directory.join(name);
        fs::create_dir(&source).unwrap();
        for (name, contents) in files {
            fs::write(source.join(name), contents).unwrap();
        }
        let mut options =
            BuildImageOptions::new(source, chunk_size, compressor, HashSet::new(), true).unwrap();
        if let Some(minimum) = chunk_group_min_size {
            options = options.with_chunk_group_min_size(minimum).unwrap();
        }
        if let Some(algorithm) = algorithm {
            options = options
                .with_native(NativeLayout::Compressed(algorithm), 0)
                .unwrap();
        }
        options = options.with_chunk_dedup(chunk_dedup);
        let blob = directory.join(format!("{name}.blob"));
        let image = build_image(&options, fs::File::create(&blob).unwrap()).unwrap();
        let path = directory.join(hex::encode(image.full_blob_digest));
        fs::rename(blob, &path).unwrap();
        path
    }

    /// Build one plain `erofs-none` layer: the blob holds the padded chunks
    /// raw, with no chunk groups and no blob meta.
    fn build_raw_device_merge_layer(
        directory: &Path,
        name: &str,
        file: &str,
        data: &[u8],
    ) -> PathBuf {
        use crate::build::{build_image, BuildImageOptions, NativeLayout};
        use std::collections::HashSet;

        let source = directory.join(name);
        fs::create_dir(&source).unwrap();
        fs::write(source.join(file), data).unwrap();
        let options = BuildImageOptions::new(
            source,
            EROFS_BLOCK_SIZE,
            nydus_format::blob::BlobMetadataCompressor::None,
            HashSet::new(),
            true,
        )
        .unwrap()
        .with_native(NativeLayout::Plain, 0)
        .unwrap();
        let blob = directory.join(format!("{name}.blob"));
        let image = build_image(&options, fs::File::create(&blob).unwrap()).unwrap();
        assert!(
            image.blob_metadata.is_none(),
            "a raw device carries no blob meta"
        );
        let path = directory.join(hex::encode(image.full_blob_digest));
        fs::rename(blob, &path).unwrap();
        path
    }

    fn assert_mixed_packed_algorithms_rejected(reverse: bool) {
        use nydus_format::erofs::ZErofsCompressor;

        let directory = tempfile::tempdir().unwrap();
        let mut sources = [
            build_merge_layer(
                directory.path(),
                "lz4",
                Some(ZErofsCompressor::Lz4),
                &[("lower", &vec![b'a'; 8193])],
            ),
            build_merge_layer(
                directory.path(),
                "zstd",
                Some(ZErofsCompressor::Zstd),
                &[("upper", &vec![b'b'; 8193])],
            ),
        ];
        for source in &sources {
            let reader = ErofsReader::open_metadata_only(source).unwrap();
            assert!(reader.superblock().packed_nid().is_some());
        }
        if reverse {
            sources.reverse();
        }
        let mut output = b"unchanged".to_vec();
        let result = merge_sources_to_bootstrap_writer(&sources, WhiteoutSpec::Oci, &mut output);
        assert!(result.is_err(), "mixed packed algorithms must be rejected");
        let error = result.unwrap_err();
        assert!(matches!(error, Error::Unsupported(_)), "{error}");
        let message = error.to_string();
        assert!(
            message.contains("packed inode compression algorithms"),
            "{message}"
        );
        assert!(
            message.contains(&sources[0].display().to_string()),
            "{message}"
        );
        assert!(
            message.contains(&sources[1].display().to_string()),
            "{message}"
        );
        assert_eq!(output, b"unchanged");
    }

    #[test]
    fn merge_rejects_mixed_packed_algorithms_lz4_then_zstd() {
        assert_mixed_packed_algorithms_rejected(false);
    }

    #[test]
    fn merge_rejects_mixed_packed_algorithms_zstd_then_lz4() {
        assert_mixed_packed_algorithms_rejected(true);
    }

    fn assert_mixed_layouts_rejected(reverse: bool) {
        use nydus_format::erofs::ZErofsCompressor;

        for algorithm in [ZErofsCompressor::Lz4, ZErofsCompressor::Zstd] {
            let directory = tempfile::tempdir().unwrap();
            let mut sources = [
                build_merge_layer(
                    directory.path(),
                    "chunk",
                    None,
                    &[("lower", b"chunk contents")],
                ),
                build_merge_layer(
                    directory.path(),
                    "z",
                    Some(algorithm),
                    &[("upper", b"z contents")],
                ),
            ];
            if reverse {
                sources.reverse();
            }
            let mut output = b"unchanged".to_vec();
            let error = merge_sources_to_bootstrap_writer(&sources, WhiteoutSpec::Oci, &mut output)
                .unwrap_err();
            assert!(matches!(error, Error::Unsupported(_)), "{error}");
            let message = error.to_string();
            assert!(
                message.contains("mixed chunk-based and z_erofs layers"),
                "{message}"
            );
            assert!(
                message.contains(&sources[0].display().to_string()),
                "{message}"
            );
            assert!(
                message.contains(&sources[1].display().to_string()),
                "{message}"
            );
            assert_eq!(output, b"unchanged");
        }
    }

    #[test]
    fn merge_rejects_mixed_layouts_chunk_then_z() {
        assert_mixed_layouts_rejected(false);
    }

    #[test]
    fn merge_rejects_mixed_layouts_z_then_chunk() {
        assert_mixed_layouts_rejected(true);
    }

    fn assert_same_algorithm_merge_contents(algorithm: nydus_format::erofs::ZErofsCompressor) {
        use nydus_backend::Local;
        use nydus_format::erofs::{
            Z_EROFS_LCLUSTER_INDEX_SIZE, Z_EROFS_LCLUSTER_TYPE_NONHEAD, Z_EROFS_LI_D0_CBLKCNT,
            Z_EROFS_LI_LCLUSTER_TYPE_MASK,
        };
        use std::sync::Arc;

        let directory = tempfile::tempdir().unwrap();
        let lower = [
            ("lower-fragment", vec![b'a'; 8193]),
            ("lower-fragment-2", vec![b'b'; 5007]),
            ("lower-large", vec![b'c'; 70001]),
        ];
        let upper = [
            ("upper-fragment", vec![b'd'; 4097]),
            ("upper-fragment-2", vec![b'e'; 17003]),
            ("upper-large", vec![b'f'; 98321]),
        ];
        let mut sources = Vec::new();
        for (name, files) in [("lower", &lower), ("upper", &upper)] {
            let files: Vec<_> = files
                .iter()
                .map(|(name, contents)| (*name, contents.as_slice()))
                .collect();
            sources.push(build_merge_layer(
                directory.path(),
                name,
                Some(algorithm),
                &files,
            ));
        }
        sources.insert(
            1,
            build_merge_layer(
                directory.path(),
                "empty",
                Some(algorithm),
                &[("empty-file", b"")],
            ),
        );
        let nonhead_indexes = |tail: &[u8]| {
            tail[Z_EROFS_MAP_HEADER_SIZE + 8..]
                .chunks_exact(Z_EROFS_LCLUSTER_INDEX_SIZE)
                .filter(|index| {
                    u16::from_le_bytes([index[0], index[1]]) & Z_EROFS_LI_LCLUSTER_TYPE_MASK
                        == Z_EROFS_LCLUSTER_TYPE_NONHEAD
                })
                .map(|index| index.to_vec())
                .collect::<Vec<_>>()
        };
        for reverse in [false, true] {
            if reverse {
                sources.reverse();
            }
            let mut expected_packed_size = 0;
            let mut expected_nonhead = Vec::new();
            for source in &sources {
                let reader = ErofsReader::open_metadata_only(source).unwrap();
                let Some(nid) = reader.superblock().packed_nid() else {
                    continue;
                };
                let inode = reader.inode(nid).unwrap();
                expected_packed_size += inode.size();
                let indexes = nonhead_indexes(reader.read_z_inode_tail(nid, &inode).unwrap());
                assert!(indexes.iter().any(|index| {
                    u16::from_le_bytes([index[4], index[5]]) & Z_EROFS_LI_D0_CBLKCNT != 0
                }));
                expected_nonhead.extend(indexes);
            }
            let bootstrap = directory.path().join(format!("merged-{reverse}"));
            fs::write(
                &bootstrap,
                merge_sources_to_bootstrap_bytes(&sources, WhiteoutSpec::Oci).unwrap(),
            )
            .unwrap();
            let reader = ErofsReader::open_bootstrap(
                &bootstrap,
                Arc::new(Local::new(
                    directory.path().to_path_buf(),
                    Arc::new(nydus_core::Metrics::new()),
                )),
                Some(&directory.path().join(format!("cache-{reverse}"))),
                None,
                nydus_core::CacheOptions::default(),
            )
            .unwrap();
            let packed_nid = reader.superblock().packed_nid().unwrap();
            let packed = reader.inode(packed_nid).unwrap();
            assert_eq!(packed.size(), expected_packed_size);
            assert_eq!(
                nonhead_indexes(reader.read_z_inode_tail(packed_nid, &packed).unwrap()),
                expected_nonhead
            );
            let root_nid = reader.superblock().root_nid();
            let root = reader.inode(root_nid).unwrap();
            let empty_nid = reader
                .lookup_dir_entry(root_nid, &root, b"empty-file")
                .unwrap()
                .unwrap();
            let empty_inode = reader.inode(empty_nid).unwrap();
            assert_eq!(empty_inode.size(), 0);
            assert_eq!(
                reader
                    .write_file_data_to(empty_nid, &empty_inode, 0, 1, &mut Vec::new())
                    .unwrap(),
                0
            );
            for (name, expected) in lower.iter().chain(&upper) {
                let nid = reader
                    .lookup_dir_entry(root_nid, &root, name.as_bytes())
                    .unwrap()
                    .unwrap();
                let inode = reader.inode(nid).unwrap();
                for (offset, size) in [(0, expected.len()), (4091, 19)] {
                    let end = expected.len().min(offset + size);
                    let mut contents = Vec::new();
                    let written = reader
                        .write_file_data_to(nid, &inode, offset as u64, size as u32, &mut contents)
                        .unwrap();
                    assert_eq!(written, end - offset, "{algorithm}: {name}");
                    assert_eq!(contents, expected[offset..end], "{algorithm}: {name}");
                }
            }
        }
    }

    #[test]
    fn merge_same_algorithm_lz4_preserves_contents_and_packed_deltas() {
        assert_same_algorithm_merge_contents(nydus_format::erofs::ZErofsCompressor::Lz4);
    }

    #[test]
    fn merge_same_algorithm_zstd_preserves_contents_and_packed_deltas() {
        assert_same_algorithm_merge_contents(nydus_format::erofs::ZErofsCompressor::Zstd);
    }

    fn entries(items: &[(&str, u8)]) -> Vec<RawDirEntry> {
        items
            .iter()
            .enumerate()
            .map(|(i, (name, file_type))| RawDirEntry {
                nid: i as u64 + 1,
                file_type: *file_type,
                name: name.as_bytes().to_vec(),
            })
            .collect()
    }

    fn merged_names(merged: &BTreeMap<Vec<u8>, KWayVariants>) -> Vec<String> {
        merged
            .keys()
            .map(|k| String::from_utf8_lossy(k).into_owned())
            .collect()
    }

    #[test]
    fn build_merge_and_optimize_choose_epoch_from_visible_compact_candidates() {
        use crate::build::{build_image, BuildImageOptions, NativeLayout};
        use nydus_format::blob::BlobMetadataCompressor;
        use nydus_format::erofs::{ZErofsCompressor, EROFS_INODE_COMPACT_SIZE};
        use std::collections::HashSet;
        use std::os::unix::fs::MetadataExt;

        for algorithm in [None, Some(ZErofsCompressor::Lz4)] {
            let directory = tempfile::tempdir().unwrap();
            let lower = directory.path().join("lower");
            let upper = directory.path().join("upper");
            fs::create_dir(&lower).unwrap();
            fs::create_dir(&upper).unwrap();
            let lower_times = [
                ("a", 100, 0, 1),
                ("b", 100, 0, 1),
                ("c", 100, 0, 1),
                ("d", 200, 0, 1),
                ("e", 200, 0, 1),
                ("outlier", 0, 0, 1),
                ("precise", 100, 123_456_789, 1),
                ("linked", 1000, 0, 2),
                ("survivor", 300, 0, 1),
            ];
            let upper_times = [("a", 300, 0, 1), ("b", 300, 0, 1), ("c", 300, 0, 1)];
            let verify = |path: &Path, expected: &BTreeMap<&str, (u64, u32, u32, u32, u32)>| {
                let mut counts = BTreeMap::<u64, usize>::new();
                for &(seconds, nanoseconds, nlink, uid, gid) in expected.values() {
                    if nanoseconds == 0 && !ErofsInodeExtended::is_needed(8, uid, gid, nlink as u64)
                    {
                        *counts.entry(seconds).or_default() += 1;
                    }
                }
                let epoch = counts
                    .into_iter()
                    .min_by_key(|&(seconds, count)| (std::cmp::Reverse(count), seconds))
                    .map_or(0, |(seconds, _)| seconds);
                let reader = ErofsReader::open_metadata_only(path).unwrap();
                assert_eq!(reader.superblock().epoch(), epoch, "{}", path.display());
                if BlobFooter::from_blob_path(path).is_err() {
                    assert_eq!(
                        reader.superblock().blocks() * EROFS_BLOCK_SIZE as u64,
                        fs::metadata(path).unwrap().len(),
                        "{}",
                        path.display()
                    );
                }
                let root_nid = reader.superblock().root_nid();
                let root = reader.inode(root_nid).unwrap();
                assert_eq!(root.mtime(epoch), 0);
                assert_eq!(root.mtime_nsec(reader.superblock().fixed_nsec()), 0);
                let mut actual = BTreeMap::new();
                for entry in reader.read_dir(root_nid, &root).unwrap() {
                    if entry.name == b"." || entry.name == b".." {
                        continue;
                    }
                    let inode = reader.inode(entry.nid).unwrap();
                    let name = String::from_utf8(entry.name).unwrap();
                    let &(seconds, nanoseconds, nlink, uid, gid) =
                        expected.get(name.as_str()).unwrap();
                    assert_eq!(inode.mtime(epoch), seconds);
                    assert_eq!(
                        inode.mtime_nsec(reader.superblock().fixed_nsec()),
                        nanoseconds
                    );
                    assert_eq!(inode.nlink(), nlink);
                    assert_eq!(inode.uid(), uid);
                    assert_eq!(inode.gid(), gid);
                    assert_eq!(
                        inode.header_size() == EROFS_INODE_COMPACT_SIZE,
                        seconds == epoch
                            && nanoseconds == 0
                            && !ErofsInodeExtended::is_needed(8, uid, gid, nlink as u64),
                        "{name}"
                    );
                    actual.insert(name, (seconds, nanoseconds, nlink));
                }
                assert_eq!(actual.len(), expected.len());
            };
            let mut expected = BTreeMap::new();
            let mut sources = Vec::new();
            for (index, (source, times)) in [
                (&lower, lower_times.as_slice()),
                (&upper, upper_times.as_slice()),
            ]
            .into_iter()
            .enumerate()
            {
                let mut layer_expected = BTreeMap::new();
                for &(name, seconds, nanoseconds, nlink) in times {
                    let path = source.join(name);
                    fs::write(&path, b"contents").unwrap();
                    set_mtime(&path, seconds, nanoseconds);
                    let metadata = fs::metadata(&path).unwrap();
                    layer_expected.insert(
                        name,
                        (
                            seconds as u64,
                            nanoseconds as u32,
                            nlink,
                            metadata.uid(),
                            metadata.gid(),
                        ),
                    );
                }
                if index == 0 {
                    fs::hard_link(source.join("linked"), source.join("linked-alias")).unwrap();
                    layer_expected.insert("linked-alias", layer_expected["linked"]);
                }
                let blob = directory.path().join(format!("layer-{index}"));
                let mut options = BuildImageOptions::new(
                    source.to_path_buf(),
                    EROFS_BLOCK_SIZE,
                    BlobMetadataCompressor::None,
                    HashSet::new(),
                    true,
                )
                .unwrap();
                if let Some(algorithm) = algorithm {
                    options = options
                        .with_native(NativeLayout::Compressed(algorithm), 0)
                        .unwrap();
                }
                let image = build_image(&options, fs::File::create(&blob).unwrap()).unwrap();
                let standalone = directory.path().join(format!("standalone-{index}"));
                fs::write(&standalone, image.standalone_bootstrap.unwrap()).unwrap();
                verify(&blob, &layer_expected);
                verify(&standalone, &layer_expected);
                let source_blob = directory.path().join(hex::encode(image.full_blob_digest));
                fs::rename(blob, &source_blob).unwrap();
                sources.push(source_blob);
                expected.extend(layer_expected);
            }
            let merged = directory.path().join("merged");
            fs::write(
                &merged,
                merge_sources_to_bootstrap_bytes(&sources, WhiteoutSpec::Oci).unwrap(),
            )
            .unwrap();
            verify(&merged, &expected);
            let optimized = directory.path().join("optimized");
            fs::write(
                &optimized,
                rewrite_bootstrap_with_ondemand_blob(&merged, &[0x55; 32], 1).unwrap(),
            )
            .unwrap();
            verify(&optimized, &expected);
        }
    }

    #[test]
    fn merge_and_optimize_reselect_epoch_and_reencode_parent_inodes() {
        use nydus_core::build::bootstrap::BootstrapBuilder;
        use nydus_core::build::inode::{ChildRef, InodeInfo};
        use nydus_format::erofs::{
            EROFS_INODE_COMPACT_SIZE, EROFS_INODE_FLAT_INLINE, EROFS_INODE_FLAT_PLAIN,
        };
        use nydus_test_utils::blob::FullBlob;

        for (uid, gid) in [(0, 0), (u16::MAX as u32 + 1, 0), (0, u16::MAX as u32 + 1)] {
            let directory = tempfile::tempdir().unwrap();
            let target = vec![b'a'; 4040];
            let mut inodes = vec![InodeInfo {
                mode: 0o040755,
                uid,
                gid,
                size: 0,
                mtime: 0,
                mtime_nsec: 0,
                nlink: 2,
                ino: 1,
                nid: 0,
                meta_offset: 0,
                is_extended: true,
                data: InodeData::Directory(Box::default()),
                xattrs: Vec::new(),
            }];
            let mut children = Vec::new();
            for (name, seconds) in [
                ("early", 100),
                ("file-a", 300),
                ("file-b", 300),
                ("link", 300),
            ] {
                let is_symlink = name == "link";
                let size = if is_symlink { target.len() as u64 } else { 0 };
                let index = inodes.len();
                children.push(ChildRef {
                    name: name.as_bytes().to_vec(),
                    file_type: if is_symlink {
                        EROFS_FT_SYMLINK
                    } else {
                        EROFS_FT_REG_FILE
                    },
                    inode_index: index,
                });
                inodes.push(InodeInfo {
                    mode: if is_symlink { 0o120777 } else { 0o100644 },
                    uid,
                    gid,
                    size,
                    mtime: seconds,
                    mtime_nsec: 0,
                    nlink: 1,
                    ino: index as u32 + 1,
                    nid: 0,
                    meta_offset: 0,
                    is_extended: ErofsInodeExtended::is_needed(size, uid, gid, 1),
                    data: if is_symlink {
                        InodeData::Symlink {
                            target: target.clone(),
                            startblk: 0,
                        }
                    } else {
                        InodeData::RegularFile {
                            chunk_index_entries: Vec::new(),
                            chunk_size_bits: 12,
                        }
                    },
                    xattrs: Vec::new(),
                });
            }
            if let InodeData::Directory(dir) = &mut inodes[0].data {
                dir.children = children;
            }
            let slots = [ErofsDeviceSlot::with_blob_id(0, &[0x11; 32]).unwrap()];
            let parent = directory.path().join("parent");
            let parent_bytes = BootstrapBuilder::new(&mut inodes)
                .epoch(100)
                .device_slots(&slots)
                .build()
                .unwrap();
            fs::write(&parent, &parent_bytes).unwrap();
            let blob_writer = crate::build::plain_blob_writer(Vec::new(), EROFS_BLOCK_SIZE);
            let full_blob_id = FullBlob::new(&[])
                .with_bootstrap(&parent_bytes)
                .with_blob_metadata(&blob_writer.blob_metadata().unwrap())
                .save_in(directory.path());
            let source = directory.path().join(hex::encode(full_blob_id));
            let merged = directory.path().join("merged");
            fs::write(
                &merged,
                merge_sources_to_bootstrap_bytes(&[source], WhiteoutSpec::Oci).unwrap(),
            )
            .unwrap();
            let optimized = directory.path().join("optimized");
            fs::write(
                &optimized,
                rewrite_bootstrap_with_ondemand_blob(&parent, &[0x55; 32], 1).unwrap(),
            )
            .unwrap();

            let eligible = !ErofsInodeExtended::is_needed(target.len() as u64, uid, gid, 1);
            let chosen_epoch = if eligible { 300 } else { 0 };
            for (path, epoch) in [
                (&parent, 100),
                (&merged, chosen_epoch),
                (&optimized, chosen_epoch),
            ] {
                let reader = ErofsReader::open_metadata_only(path).unwrap();
                assert_eq!(reader.superblock().epoch(), epoch);
                let root_nid = reader.superblock().root_nid();
                let root = reader.inode(root_nid).unwrap();
                assert_eq!(root.mtime(epoch), 0);
                let entries = reader.read_dir(root_nid, &root).unwrap();
                let entries: Vec<_> = entries
                    .iter()
                    .filter(|entry| entry.name != b"." && entry.name != b"..")
                    .collect();
                assert_eq!(entries.len(), 4);
                for entry in entries {
                    let inode = reader.inode(entry.nid).unwrap();
                    let seconds = if entry.name == b"early" { 100 } else { 300 };
                    let compact = eligible && seconds == epoch;
                    assert_eq!(inode.header_size() == EROFS_INODE_COMPACT_SIZE, compact);
                    assert_eq!(inode.mtime(epoch), seconds);
                    assert_eq!(inode.mtime_nsec(reader.superblock().fixed_nsec()), 0);
                    assert_eq!((inode.uid(), inode.gid(), inode.nlink()), (uid, gid, 1));
                    if entry.name == b"link" {
                        assert_eq!(
                            inode.data_layout(),
                            if compact {
                                EROFS_INODE_FLAT_INLINE
                            } else {
                                EROFS_INODE_FLAT_PLAIN
                            }
                        );
                        assert_eq!(reader.read_symlink(entry.nid, &inode).unwrap(), target);
                    }
                }
            }
        }
    }

    #[test]
    fn merge_accepts_full_blob_when_file_size_matches_primary_image() {
        use crate::build::{build_image, BuildImageOptions};
        use crc32c::crc32c_append;
        use nydus_format::blob::BlobMetadataCompressor;
        use std::collections::HashSet;

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("data"), vec![b'x'; 5000]).unwrap();

        let path = dir.path().join("blob");
        let image = build_image(
            &BuildImageOptions::new(
                source,
                EROFS_BLOCK_SIZE,
                BlobMetadataCompressor::None,
                HashSet::new(),
                false,
            )
            .unwrap(),
            fs::File::create(&path).unwrap(),
        )
        .unwrap();

        let original_blob = fs::read(&path).unwrap();
        let data_size = usize::try_from(image.blob_footer.compressed_data_size()).unwrap();
        let bootstrap_offset = usize::try_from(image.blob_footer.bootstrap_offset()).unwrap();
        let compressed_bootstrap_size =
            usize::try_from(image.blob_footer.bootstrap_compressed_size().unwrap()).unwrap();
        let mut bootstrap = zstd::stream::decode_all(
            &original_blob[bootstrap_offset..bootstrap_offset + compressed_bootstrap_size],
        )
        .unwrap();
        let blocks_lo_offset =
            EROFS_SUPER_OFFSET as usize + std::mem::offset_of!(ErofsSuperblock, blocks_lo);
        let mut file_blocks =
            u32::try_from(original_blob.len() / EROFS_BLOCK_SIZE as usize).unwrap();
        let blob = loop {
            bootstrap[blocks_lo_offset..blocks_lo_offset + 4]
                .copy_from_slice(&file_blocks.to_le_bytes());
            let checksum_offset = EROFS_SUPER_OFFSET as usize + 4;
            bootstrap[checksum_offset..checksum_offset + 4].fill(0);
            let checksum = !crc32c_append(
                0u32,
                &bootstrap[EROFS_SUPER_OFFSET as usize..EROFS_BLOCK_SIZE as usize],
            );
            bootstrap[checksum_offset..checksum_offset + 4]
                .copy_from_slice(&checksum.to_le_bytes());

            let mut rebuilt = original_blob[..data_size].to_vec();
            nydus_format::blob::finish_full_blob(
                &mut rebuilt,
                data_size as u64,
                Some(&zstd::encode_all(&bootstrap[..], zstd::DEFAULT_COMPRESSION_LEVEL).unwrap()),
                image.blob_metadata.as_ref(),
            )
            .unwrap();
            assert_eq!(rebuilt.len() % EROFS_BLOCK_SIZE as usize, 0);
            let rebuilt_blocks = u32::try_from(rebuilt.len() / EROFS_BLOCK_SIZE as usize).unwrap();
            if rebuilt_blocks == file_blocks {
                break rebuilt;
            }
            file_blocks = rebuilt_blocks;
        };
        fs::write(&path, blob).unwrap();

        let reader = ErofsReader::open_metadata_only(&path).unwrap();
        assert_eq!(reader.superblock().blocks(), u64::from(file_blocks));
        assert!(reader.blob_infos().unwrap()[0].blocks > 0);
        validate_single_layer_blob_source(&path, &reader).unwrap();
    }

    #[test]
    fn no_xattr_marker_is_recomputed_after_merge_and_optimize() {
        use crate::build::{build_image, BuildImageOptions};
        use nydus_format::blob::BlobMetadataCompressor;
        use std::collections::HashSet;

        for (operation, source_has_xattrs, expected_no_xattr) in [
            ("keep", true, false),
            ("without-xattrs", false, true),
            ("whiteout", true, true),
            ("replace", true, true),
            ("opaque", true, true),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let lower = directory.path().join("lower");
            let upper = directory.path().join("upper");
            fs::create_dir_all(lower.join("nested")).unwrap();
            fs::create_dir_all(upper.join("nested")).unwrap();
            fs::write(lower.join("nested/entry"), vec![b'x'; 8193]).unwrap();
            if source_has_xattrs {
                xattr::set(lower.join("nested/entry"), "user.test", b"preserved value").unwrap();
                xattr::set(lower.join("nested/entry"), "user.empty", b"").unwrap();
            }
            let upper_entry = match operation {
                "whiteout" => "nested/.wh.entry",
                "replace" => "nested/entry",
                "opaque" => "nested/.wh..wh..opq",
                _ => "unrelated",
            };
            fs::write(upper.join(upper_entry), b"").unwrap();
            let mut sources = Vec::new();
            for (index, source) in [lower, upper].into_iter().enumerate() {
                let blob = directory.path().join(format!("layer-{index}"));
                let image = build_image(
                    &BuildImageOptions::new(
                        source,
                        EROFS_BLOCK_SIZE,
                        BlobMetadataCompressor::None,
                        HashSet::new(),
                        true,
                    )
                    .unwrap(),
                    fs::File::create(&blob).unwrap(),
                )
                .unwrap();
                let standalone = directory.path().join(format!("bootstrap-{index}"));
                fs::write(&standalone, image.standalone_bootstrap.unwrap()).unwrap();
                for path in [&blob, &standalone] {
                    let reader = ErofsReader::open_metadata_only(path).unwrap();
                    let root_nid = reader.superblock().root_nid();
                    let root = reader.inode(root_nid).unwrap();
                    assert_eq!(
                        reader
                            .read_xattrs(root_nid, &root)
                            .unwrap()
                            .iter()
                            .any(|entry| entry.is_nydus_no_xattr() && entry.value == b"1"),
                        index == 1 || !source_has_xattrs
                    );
                }
                let source = directory.path().join(hex::encode(image.full_blob_digest));
                fs::rename(blob, &source).unwrap();
                sources.push(source);
            }
            let merged = directory.path().join("merged");
            fs::write(
                &merged,
                merge_sources_to_bootstrap_bytes(&sources, WhiteoutSpec::Oci).unwrap(),
            )
            .unwrap();
            let optimized = directory.path().join("optimized");
            fs::write(
                &optimized,
                rewrite_bootstrap_with_ondemand_blob(&merged, &[0x55; 32], 1).unwrap(),
            )
            .unwrap();
            for path in [&merged, &optimized] {
                let reader = ErofsReader::open_metadata_only(path).unwrap();
                let root_nid = reader.superblock().root_nid();
                let root = reader.inode(root_nid).unwrap();
                assert_eq!(
                    reader
                        .read_xattrs(root_nid, &root)
                        .unwrap()
                        .iter()
                        .any(|entry| entry.is_nydus_no_xattr() && entry.value == b"1"),
                    expected_no_xattr,
                    "{operation}: {}",
                    path.display()
                );

                let mut visible_xattrs = BTreeMap::new();
                let mut pending = vec![(Vec::new(), root_nid)];
                while let Some((relative_path, nid)) = pending.pop() {
                    let inode = reader.inode(nid).unwrap();
                    let mut xattrs: Vec<(Vec<u8>, Vec<u8>)> = reader
                        .read_xattrs(nid, &inode)
                        .unwrap()
                        .into_iter()
                        .filter(|entry| nid != root_nid || !entry.is_nydus())
                        .map(|entry| (entry.name(), entry.value))
                        .collect();
                    if !xattrs.is_empty() {
                        xattrs.sort();
                        visible_xattrs.insert(relative_path.clone(), xattrs);
                    }
                    if inode.file_type() == EROFS_FT_DIR {
                        for entry in reader.read_dir(nid, &inode).unwrap() {
                            if entry.name == b"." || entry.name == b".." {
                                continue;
                            }
                            let mut child_path = relative_path.clone();
                            if !child_path.is_empty() {
                                child_path.push(b'/');
                            }
                            child_path.extend_from_slice(&entry.name);
                            pending.push((child_path, entry.nid));
                        }
                    }
                }
                let expected_xattrs = if expected_no_xattr {
                    BTreeMap::new()
                } else {
                    BTreeMap::from([(
                        b"nested/entry".to_vec(),
                        vec![
                            (b"user.empty".to_vec(), Vec::new()),
                            (b"user.test".to_vec(), b"preserved value".to_vec()),
                        ],
                    )])
                };
                assert_eq!(
                    visible_xattrs,
                    expected_xattrs,
                    "{operation}: {}",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn whiteout_semantics_follow_the_oci_rules() {
        type Layers = &'static [&'static [(&'static str, u8)]];
        let cases: [(&str, Layers, &[&str]); 4] = [
            (
                "opaque marker clears lower entries and is dropped",
                &[
                    &[("old.txt", EROFS_FT_REG_FILE), ("subdir", EROFS_FT_DIR)],
                    &[(OPAQUE, EROFS_FT_REG_FILE), ("new.txt", EROFS_FT_REG_FILE)],
                ],
                &["new.txt"],
            ),
            (
                "plain whiteout removes the lower entry and the marker",
                &[
                    &[("kept", EROFS_FT_REG_FILE), ("removed", EROFS_FT_REG_FILE)],
                    &[(".wh.removed", EROFS_FT_REG_FILE)],
                ],
                &["kept"],
            ),
            (
                "bottom layer whiteout markers are never emitted",
                &[&[
                    (".wh.lower-only", EROFS_FT_REG_FILE),
                    (OPAQUE, EROFS_FT_REG_FILE),
                    ("fresh", EROFS_FT_REG_FILE),
                ]],
                &["fresh"],
            ),
            (
                "lower whiteout marker does not delete a later upper entry",
                &[
                    &[(".wh.recreated", EROFS_FT_REG_FILE)],
                    &[("recreated", EROFS_FT_REG_FILE)],
                ],
                &["recreated"],
            ),
        ];

        for (case, layers, expected) in cases {
            let mut merged = BTreeMap::new();
            for (layer_index, layer) in layers.iter().enumerate() {
                merge_layer_entries(&mut merged, entries(layer), layer_index, WhiteoutSpec::Oci);
            }
            assert_eq!(merged_names(&merged), expected, "{case}");
        }
    }

    #[test]
    fn upper_whiteout_does_not_delete_same_layer_dotfile() {
        let mut merged = BTreeMap::new();
        merge_layer_entries(
            &mut merged,
            entries(&[(".dotfile", EROFS_FT_REG_FILE)]),
            0,
            WhiteoutSpec::Oci,
        );
        merge_layer_entries(
            &mut merged,
            entries(&[
                (".dotfile", EROFS_FT_REG_FILE),
                (".wh..dotfile", EROFS_FT_REG_FILE),
            ]),
            1,
            WhiteoutSpec::Oci,
        );
        assert_eq!(merged_names(&merged), vec![".dotfile"]);
        assert_eq!(merged[b".dotfile".as_slice()].top(), (1, 1));
    }

    #[test]
    fn directories_stack_variants_and_files_shadow() {
        let mut merged = BTreeMap::new();
        merge_layer_entries(
            &mut merged,
            entries(&[("dir", EROFS_FT_DIR), ("file", EROFS_FT_REG_FILE)]),
            0,
            WhiteoutSpec::Oci,
        );
        merge_layer_entries(
            &mut merged,
            entries(&[("dir", EROFS_FT_DIR), ("file", EROFS_FT_REG_FILE)]),
            1,
            WhiteoutSpec::Oci,
        );
        let dir = &merged[b"dir".as_slice()];
        assert!(dir.is_dir);
        assert_eq!(dir.variants, vec![(0, 1), (1, 1)]);
        let file = &merged[b"file".as_slice()];
        assert_eq!(file.variants, vec![(1, 2)]);
    }

    #[test]
    fn upper_file_replaces_lower_directory() {
        let mut merged = BTreeMap::new();
        merge_layer_entries(
            &mut merged,
            entries(&[("path", EROFS_FT_DIR)]),
            0,
            WhiteoutSpec::Oci,
        );
        merge_layer_entries(
            &mut merged,
            entries(&[("path", EROFS_FT_REG_FILE)]),
            1,
            WhiteoutSpec::Oci,
        );
        let node = &merged[b"path".as_slice()];
        assert!(!node.is_dir);
        assert_eq!(node.variants, vec![(1, 1)]);
    }

    fn set_mtime(path: &Path, secs: i64, nanoseconds: i64) {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: secs,
                tv_nsec: nanoseconds,
            },
        ];
        let rc = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        assert_eq!(rc, 0, "utimensat failed for {}", path.display());
    }

    /// Guards against the build and merge flatteners drifting apart: building
    /// a directory tree directly and merging a single layer built from that
    /// same tree must emit identical inode sequences (the merged root's
    /// prefetch xattr aside, which is stamped on after flattening).
    #[test]
    fn build_and_single_layer_merge_produce_identical_inodes() {
        use crate::build::{build_image, BuildImageOptions};
        use nydus_core::build::inode::build_tree;
        use nydus_format::blob::BlobMetadataCompressor;
        use std::collections::HashSet;
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir_all(source.join("dir1").join("subdir")).unwrap();
        fs::write(source.join("dir1").join("file_a"), b"hardlinked contents").unwrap();
        fs::write(source.join("file_b"), vec![b'x'; 5000]).unwrap();
        fs::write(source.join("empty"), b"").unwrap();
        fs::hard_link(source.join("dir1").join("file_a"), source.join("link_a")).unwrap();
        std::os::unix::fs::symlink("file_b", source.join("sym")).unwrap();
        let fifo = std::ffi::CString::new(source.join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        // Hardlinks to non-regular files must also survive the merge round
        // trip as shared inodes (on Linux link(2) does not follow symlinks,
        // so `link_sym` shares the symlink's inode).
        fs::hard_link(source.join("fifo"), source.join("link_fifo")).unwrap();
        fs::hard_link(source.join("sym"), source.join("link_sym")).unwrap();
        // `link_a` shares its inode with `dir1/file_a`, so its mtime is set
        // through that path.
        for (i, rel) in [
            "dir1/subdir",
            "dir1/file_a",
            "dir1",
            "file_b",
            "empty",
            "sym",
            "fifo",
        ]
        .iter()
        .enumerate()
        {
            set_mtime(
                &source.join(rel),
                1_700_000_000 + i as i64,
                i as i64 * 123_456_789,
            );
        }

        // Path A: build the tree straight from the host directory.
        let excludes = HashSet::new();
        let scratch_blob = dir.path().join("scratch.blob");
        let mut blob_writer = crate::build::plain_blob_writer(
            fs::File::create(&scratch_blob).unwrap(),
            EROFS_BLOCK_SIZE,
        );
        let mut built = build_tree(&source, &mut blob_writer, EROFS_BLOCK_SIZE, &excludes).unwrap();
        blob_writer.finish().unwrap();
        nydus_core::build::inode::resolve_chunk_addrs(&mut built, &blob_writer).unwrap();

        // Path B: build the same tree into a full blob, then load it back as
        // a single merge layer and flatten it.
        let blob_path = dir.path().join("layer.blob");
        let image = build_image(
            &BuildImageOptions::new(
                source.clone(),
                EROFS_BLOCK_SIZE,
                BlobMetadataCompressor::None,
                excludes.clone(),
                false,
            )
            .unwrap()
            // The same pack geometry `plain_blob_writer` picks for path A.
            .with_chunk_group_min_size(EROFS_BLOCK_SIZE)
            .unwrap(),
            fs::File::create(&blob_path).unwrap(),
        )
        .unwrap();
        let merge_source = dir.path().join(hex::encode(image.full_blob_digest));
        fs::rename(&blob_path, &merge_source).unwrap();

        let source_blob_id = parse_source_blob_id(&merge_source).unwrap();
        let mut device_slots = Vec::new();
        let mut blob_indexes = HashMap::new();
        let reader = ErofsReader::open_metadata_only(&merge_source).unwrap();
        validate_single_layer_blob_source(&merge_source, &reader).unwrap();
        let local_to_global = register_blobs(
            &reader,
            source_blob_id,
            &mut device_slots,
            &mut blob_indexes,
        )
        .unwrap();
        let epoch = reader.superblock().epoch();
        let fixed_nsec = reader.superblock().fixed_nsec();
        let layers = [MergeLayer {
            layer_id: 0,
            epoch,
            fixed_nsec,
            global_device: 0,
            dedup: None,
            local_to_global,
            reader,
            z: None,
        }];
        let root = KWayNode::root_for_rewrite(&layers);
        let mut merged = flatten_tree(root, &mut ()).unwrap();

        // The layer bootstrap carries the prefetch xattr the build stamps on
        // its root after flattening; drop it so the roots compare equal.
        merged[0]
            .xattrs
            .retain(|entry| !entry.is_nydus_prefetch_blobs());

        assert_eq!(built.len(), merged.len(), "inode count differs");
        for (i, (a, b)) in built.iter().zip(merged.iter()).enumerate() {
            assert_eq!(a.mode, b.mode, "mode differs at inode {i}");
            assert_eq!(a.uid, b.uid, "uid differs at inode {i}");
            assert_eq!(a.gid, b.gid, "gid differs at inode {i}");
            assert_eq!(a.size, b.size, "size differs at inode {i}");
            assert_eq!(a.mtime, b.mtime, "mtime differs at inode {i}");
            assert_eq!(
                a.mtime_nsec, b.mtime_nsec,
                "mtime_nsec differs at inode {i}"
            );
            assert_eq!(a.nlink, b.nlink, "nlink differs at inode {i}");
            assert_eq!(a.ino, b.ino, "ino differs at inode {i}");
            assert_eq!(
                a.is_extended, b.is_extended,
                "is_extended differs at inode {i}"
            );
            assert_eq!(a.xattrs, b.xattrs, "xattrs differ at inode {i}");
            match (&a.data, &b.data) {
                (
                    InodeData::RegularFile {
                        chunk_index_entries: chunks_a,
                        chunk_size_bits: bits_a,
                    },
                    InodeData::RegularFile {
                        chunk_index_entries: chunks_b,
                        chunk_size_bits: bits_b,
                    },
                ) => {
                    assert_eq!(bits_a, bits_b, "chunk_size_bits differ at inode {i}");
                    assert_eq!(
                        chunks_a.len(),
                        chunks_b.len(),
                        "chunk count differs at inode {i}"
                    );
                    for (ca, cb) in chunks_a.iter().zip(chunks_b.iter()) {
                        assert_eq!(ca.blkaddr, cb.blkaddr, "chunk blkaddr differs at inode {i}");
                        assert_eq!(
                            ca.device_id, cb.device_id,
                            "chunk device differs at inode {i}"
                        );
                    }
                }
                (InodeData::Directory(dir_a), InodeData::Directory(dir_b)) => {
                    let children_a = &dir_a.children;
                    let children_b = &dir_b.children;
                    assert_eq!(
                        children_a.len(),
                        children_b.len(),
                        "child count differs at inode {i}"
                    );
                    for (ca, cb) in children_a.iter().zip(children_b.iter()) {
                        assert_eq!(ca.name, cb.name, "child name differs at inode {i}");
                        assert_eq!(
                            ca.file_type, cb.file_type,
                            "child type differs at inode {i}"
                        );
                        assert_eq!(
                            ca.inode_index, cb.inode_index,
                            "child index differs at inode {i}"
                        );
                    }
                }
                (
                    InodeData::Symlink {
                        target: target_a,
                        startblk: startblk_a,
                    },
                    InodeData::Symlink {
                        target: target_b,
                        startblk: startblk_b,
                    },
                ) => {
                    assert_eq!(target_a, target_b, "symlink target differs at inode {i}");
                    assert_eq!(
                        startblk_a, startblk_b,
                        "symlink startblk differs at inode {i}"
                    );
                }
                (InodeData::Device { rdev: rdev_a }, InodeData::Device { rdev: rdev_b }) => {
                    assert_eq!(rdev_a, rdev_b, "rdev differs at inode {i}");
                }
                (InodeData::FifoOrSocket, InodeData::FifoOrSocket) => {}
                _ => panic!("inode {i} kind differs between build and merge"),
            }
        }

        // Pin the directory policy host-independently: nlink counts `.`, the
        // parent's entry, and one `..` per subdirectory, and the format
        // decision uses the computed values — whatever the host filesystem
        // reports for directories.
        let mut directories = 0;
        for (i, inode) in built.iter().enumerate() {
            if let InodeData::Directory(dir) = &inode.data {
                let children = &dir.children;
                directories += 1;
                let subdirs = children
                    .iter()
                    .filter(|child| child.file_type == EROFS_FT_DIR)
                    .count() as u32;
                assert_eq!(
                    inode.nlink,
                    2 + subdirs,
                    "directory nlink policy at inode {i}"
                );
                assert_eq!(
                    inode.is_extended,
                    ErofsInodeExtended::is_needed(0, inode.uid, inode.gid, inode.nlink as u64),
                    "directory format policy at inode {i}"
                );
            }
        }
        assert_eq!(directories, 3);

        let merged_bytes = BootstrapBuilder::new(&mut merged)
            .device_slots(&device_slots)
            .flattened()
            .build()
            .unwrap();
        let merged_path = dir.path().join("merged.bootstrap");
        fs::write(&merged_path, merged_bytes).unwrap();
        let reader = ErofsReader::open_metadata_only(&merged_path).unwrap();
        for (expected, rendered) in built.iter().zip(&merged) {
            let inode = reader.inode(rendered.nid).unwrap();
            assert_eq!(inode.mtime(reader.superblock().epoch()), expected.mtime);
            assert_eq!(
                inode.mtime_nsec(reader.superblock().fixed_nsec()),
                expected.mtime_nsec
            );
        }
        let optimized_path = dir.path().join("optimized.bootstrap");
        fs::write(
            &optimized_path,
            rewrite_bootstrap_with_ondemand_blob(&merged_path, &[0xab; EROFS_BLOB_ID_SIZE], 1)
                .unwrap(),
        )
        .unwrap();
        let optimized = ErofsReader::open_metadata_only(&optimized_path).unwrap();
        let optimized_layer = [MergeLayer {
            layer_id: 0,
            epoch: optimized.superblock().epoch(),
            fixed_nsec: optimized.superblock().fixed_nsec(),
            global_device: 0,
            dedup: None,
            local_to_global: [(1, 1), (2, 2)].into_iter().collect(),
            reader: optimized,
            z: None,
        }];
        let optimized_root = KWayNode::root(&optimized_layer, WhiteoutSpec::Oci);
        let optimized_inodes = flatten_tree(optimized_root, &mut ()).unwrap();
        assert_eq!(built.len(), optimized_inodes.len());
        for (expected, actual) in built.iter().zip(optimized_inodes) {
            assert_eq!(actual.mtime, expected.mtime);
            assert_eq!(actual.mtime_nsec, expected.mtime_nsec);
        }
    }

    /// Hardlink groups must survive a multi-layer merge: links within one
    /// layer keep sharing a single merged inode (special files included),
    /// and an upper layer shadowing one name splits only that name out of
    /// its group.
    #[test]
    fn merge_preserves_hardlink_groups_across_layers() {
        use crate::build::{build_image, BuildImageOptions};
        use nydus_format::blob::BlobMetadataCompressor;
        use std::collections::HashSet;
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let build_layer = |source: &Path, scratch: &str| -> PathBuf {
            let blob_path = dir.path().join(scratch);
            let image = build_image(
                &BuildImageOptions::new(
                    source.to_path_buf(),
                    EROFS_BLOCK_SIZE,
                    BlobMetadataCompressor::None,
                    HashSet::new(),
                    false,
                )
                .unwrap(),
                fs::File::create(&blob_path).unwrap(),
            )
            .unwrap();
            // Merge sources are named by their full blob digest.
            let merge_source = dir.path().join(hex::encode(image.full_blob_digest));
            fs::rename(&blob_path, &merge_source).unwrap();
            merge_source
        };

        // Lower layer: a hardlinked fifo pair and a hardlinked regular pair.
        let lower = dir.path().join("lower");
        fs::create_dir_all(&lower).unwrap();
        let fifo = std::ffi::CString::new(lower.join("fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        fs::hard_link(lower.join("fifo"), lower.join("fifo_link")).unwrap();
        fs::write(lower.join("shared_a"), b"lower contents").unwrap();
        fs::hard_link(lower.join("shared_a"), lower.join("shared_b")).unwrap();

        // Upper layer: shadows one name of the regular pair and carries its
        // own hardlinked symlink pair.
        let upper = dir.path().join("upper");
        fs::create_dir_all(&upper).unwrap();
        fs::write(upper.join("shared_b"), b"upper replacement").unwrap();
        std::os::unix::fs::symlink("shared_a", upper.join("sym")).unwrap();
        fs::hard_link(upper.join("sym"), upper.join("sym_link")).unwrap();

        let sources = [
            build_layer(&lower, "lower.blob"),
            build_layer(&upper, "upper.blob"),
        ];

        let mut device_slots = Vec::new();
        let mut blob_indexes = HashMap::new();
        let mut layers = Vec::new();
        for (layer_id, source) in sources.iter().enumerate() {
            let source_blob_id = parse_source_blob_id(source).unwrap();
            let reader = ErofsReader::open_metadata_only(source).unwrap();
            let local_to_global = register_blobs(
                &reader,
                source_blob_id,
                &mut device_slots,
                &mut blob_indexes,
            )
            .unwrap();
            layers.push(MergeLayer {
                layer_id: layer_id as u32,
                epoch: reader.superblock().epoch(),
                fixed_nsec: reader.superblock().fixed_nsec(),
                global_device: 0,
                dedup: None,
                local_to_global,
                reader,
                z: None,
            });
        }
        let root = KWayNode::root_for_rewrite(&layers);
        let inodes = flatten_tree(root, &mut ()).unwrap();

        let InodeData::Directory(dir) = &inodes[0].data else {
            panic!("root should be a directory")
        };
        let children = &dir.children;
        let index_of = |name: &str| {
            children
                .iter()
                .find(|child| child.name == name.as_bytes())
                .unwrap_or_else(|| panic!("missing root entry {name}"))
                .inode_index
        };

        assert_eq!(
            index_of("fifo"),
            index_of("fifo_link"),
            "hardlinked fifo pair split by merge"
        );
        assert_eq!(
            index_of("sym"),
            index_of("sym_link"),
            "hardlinked symlink pair split by merge"
        );
        assert_ne!(
            index_of("shared_a"),
            index_of("shared_b"),
            "shadowed name must not share the lower group's inode"
        );
        assert_eq!(
            inodes[index_of("shared_b")].size,
            b"upper replacement".len() as u64,
            "shared_b must come from the upper layer"
        );
    }

    /// Writes an OCI layer tarball with the given regular files (`.wh.` names
    /// are whiteouts) and returns its path.
    fn write_tar_layer(dir: &Path, name: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let path = dir.join(name);
        let mut builder = tar::Builder::new(fs::File::create(&path).unwrap());
        for (rel, data) in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(1_700_000_000);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append_data(&mut header, rel, *data).unwrap();
        }
        builder.finish().unwrap();
        path
    }

    /// The block address of every lcluster index of a file of `size` bytes,
    /// `None` for indexes that address no data (NONHEAD and EOF indexes).
    fn lcluster_addrs(tail: &[u8], size: u64) -> Vec<Option<u32>> {
        tail[Z_EROFS_MAP_HEADER_SIZE + 8..]
            .chunks_exact(8)
            .enumerate()
            .map(|(i, index)| {
                let index = nydus_format::erofs::ZErofsLclusterIndex::from_bytes(index).unwrap();
                index.addresses_data(i, size).then_some(index.blkaddr())
            })
            .collect()
    }

    #[test]
    fn z_layers_merge_into_one_device_table_with_relocated_addresses() {
        use crate::build::{build_image_from_tar_layer, BuildImageOptions, NativeLayout};
        use nydus_format::blob::BlobMetadataCompressor;
        use nydus_format::erofs::{
            ZErofsCompressor, EROFS_FT_REG_FILE, Z_EROFS_FRAGMENT_INODE_FLAG,
        };
        use std::collections::HashSet;

        let dir = tempfile::tempdir().unwrap();
        // Incompressible data so the big files keep one PLAIN/HEAD lcluster per
        // block and stay above the 64KiB fragment threshold.
        let noise: Vec<u8> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        let lower = write_tar_layer(
            dir.path(),
            "lower.tar",
            &[
                ("big_lower", &noise[..100_000]),
                ("small_lower", b"lower small file"),
                ("gone", b"to be whited out"),
            ],
        );
        let upper = write_tar_layer(
            dir.path(),
            "upper.tar",
            &[
                ("big_upper", &noise[100_000..]),
                ("small_upper", b"upper small file, a bit longer"),
                ("empty_upper", b""),
                (".wh.gone", b""),
            ],
        );

        let options = BuildImageOptions::new(
            PathBuf::from("/unused"),
            EROFS_BLOCK_SIZE,
            BlobMetadataCompressor::None,
            HashSet::new(),
            true,
        )
        .unwrap()
        .with_native(NativeLayout::Compressed(ZErofsCompressor::Lz4), 0)
        .unwrap();

        // Merge sources are the full blobs named by their digest, like chunk
        // layers; the standalone bootstraps only serve the per-layer checks.
        let store = dir.path().join("store");
        fs::create_dir(&store).unwrap();
        let mut sources = Vec::new();
        let mut layer_packed_sizes = Vec::new();
        for (index, layer) in [lower, upper].iter().enumerate() {
            let tmp_path = dir.path().join(format!("blob{index}"));
            let layer =
                build_image_from_tar_layer(&options, layer, fs::File::create(&tmp_path).unwrap())
                    .unwrap();
            let blob_path = store.join(hex::encode(layer.full_blob_digest));
            fs::rename(&tmp_path, &blob_path).unwrap();
            // A full blob: the layer data leads, a footer trails.
            let footer = nydus_format::blob::BlobFooter::from_blob_path(&blob_path).unwrap();
            assert_eq!(footer, layer.blob_footer);
            let bootstrap = layer.standalone_bootstrap.expect("requested");
            let meta_path = dir.path().join(format!("layer{index}.meta"));
            fs::write(&meta_path, &bootstrap).unwrap();

            let reader = ErofsReader::open_metadata_only(&meta_path).unwrap();
            let [info] = reader.blob_infos().unwrap() else {
                panic!("one device per layer");
            };
            assert_eq!(info.blob_id, layer.full_blob_digest);
            assert_eq!(
                info.blocks * EROFS_BLOCK_SIZE as u64,
                footer.compressed_data_size()
            );
            assert!(
                info.mapped_blkaddr * EROFS_BLOCK_SIZE as u64 >= bootstrap.len() as u64,
                "layer device must start past its bootstrap"
            );
            let packed_nid = reader.superblock().packed_nid().expect("fragments enabled");
            let packed = reader.inode(packed_nid).unwrap();
            assert_eq!(
                packed.size() % EROFS_BLOCK_SIZE as u64,
                0,
                "packed inode is block padded"
            );
            layer_packed_sizes.push(packed.size());
            sources.push(blob_path);
        }

        let merged = merge_sources_to_bootstrap_bytes(&sources, WhiteoutSpec::Oci).unwrap();
        let merged_path = dir.path().join("merged.img");
        fs::write(&merged_path, &merged).unwrap();
        let reader = ErofsReader::open_metadata_only(&merged_path).unwrap();
        let infos = reader.blob_infos().unwrap();
        assert_eq!(infos.len(), 2);
        assert!(infos[0].mapped_blkaddr * EROFS_BLOCK_SIZE as u64 >= merged.len() as u64);
        assert_eq!(
            infos[1].mapped_blkaddr,
            (infos[0].mapped_blkaddr + infos[0].blocks)
                .next_multiple_of(FLATTENED_BLOB_ALIGNMENT / EROFS_BLOCK_SIZE as u64)
        );

        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        let mut names: Vec<Vec<u8>> = reader
            .read_dir(root_nid, &root)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.name != b"." && entry.name != b"..")
            .map(|entry| entry.name)
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                b"big_lower".to_vec(),
                b"big_upper".to_vec(),
                b"empty_upper".to_vec(),
                b"small_lower".to_vec(),
                b"small_upper".to_vec(),
            ],
            "whiteout applied, marker dropped"
        );

        let lookup = |name: &[u8]| {
            let nid = reader
                .lookup_dir_entry(root_nid, &root, name)
                .unwrap()
                .unwrap();
            let inode = reader.inode(nid).unwrap();
            assert_eq!(inode.file_type(), EROFS_FT_REG_FILE);
            assert_eq!(inode.data_layout(), EROFS_INODE_COMPRESSED_FULL);
            let tail = reader.read_z_inode_tail(nid, &inode).unwrap().to_vec();
            (inode.size(), tail)
        };
        // Big files: every lcluster address lies inside its layer's device.
        for (name, info) in [
            (&b"big_lower"[..], &infos[0]),
            (&b"big_upper"[..], &infos[1]),
        ] {
            let (size, tail) = lookup(name);
            assert_eq!(size, 100_000);
            let addrs = lcluster_addrs(&tail, size);
            assert_eq!(addrs.len(), 25);
            // An EOF index survives the merge with its block address 0.
            let last = &tail[tail.len() - 8..];
            if u16::from_le_bytes([last[2], last[3]]) != 0 {
                assert_eq!(addrs[24], None);
                assert_eq!(&last[4..8], &[0; 4]);
            }
            for addr in addrs.into_iter().flatten() {
                let addr = addr as u64;
                assert!(
                    addr >= info.mapped_blkaddr && addr < info.mapped_blkaddr + info.blocks,
                    "{} lcluster {addr} outside device [{}, {})",
                    String::from_utf8_lossy(name),
                    info.mapped_blkaddr,
                    info.mapped_blkaddr + info.blocks
                );
            }
        }
        // Small files: fragments whose offsets are shifted by the packed
        // streams merged before their layer.
        let fragment_offset = |name: &[u8]| {
            let (_, tail) = lookup(name);
            assert_eq!(tail.len(), Z_EROFS_MAP_HEADER_SIZE);
            let head = u64::from_le_bytes(tail.try_into().unwrap());
            assert_ne!(head & Z_EROFS_FRAGMENT_INODE_FLAG, 0);
            head ^ Z_EROFS_FRAGMENT_INODE_FLAG
        };
        assert_eq!(fragment_offset(b"small_lower"), 0);
        assert_eq!(fragment_offset(b"small_upper"), layer_packed_sizes[0]);
        // Empty files are z inodes too, with no lclusters and no fragment.
        let (size, tail) = lookup(b"empty_upper");
        assert_eq!(size, 0);
        assert_eq!(tail.len(), Z_EROFS_MAP_HEADER_SIZE + 8);

        let packed_nid = reader.superblock().packed_nid().unwrap();
        let packed = reader.inode(packed_nid).unwrap();
        assert_eq!(packed.size(), layer_packed_sizes.iter().sum::<u64>());
        let packed_tail = reader.read_z_inode_tail(packed_nid, &packed).unwrap();
        let packed_addrs = lcluster_addrs(packed_tail, packed.size());
        assert_eq!(
            packed_addrs.len(),
            (packed.size() / EROFS_BLOCK_SIZE as u64) as usize
        );
        let head_addrs: Vec<u64> = packed_addrs.into_iter().flatten().map(u64::from).collect();
        assert!(head_addrs.iter().any(
            |a| *a >= infos[0].mapped_blkaddr && *a < infos[0].mapped_blkaddr + infos[0].blocks
        ));
        assert!(head_addrs.iter().any(
            |a| *a >= infos[1].mapped_blkaddr && *a < infos[1].mapped_blkaddr + infos[1].blocks
        ));
    }

    fn try_merge_native_tar_layers(dir: &Path, tar_layers: &[&Path]) -> Result<ErofsReader> {
        let options = crate::build::BuildImageOptions::new(
            PathBuf::from("/unused"),
            EROFS_BLOCK_SIZE,
            nydus_format::blob::BlobMetadataCompressor::None,
            std::collections::HashSet::new(),
            true,
        )
        .unwrap()
        .with_native(
            crate::build::NativeLayout::Compressed(nydus_format::erofs::ZErofsCompressor::Lz4),
            0,
        )
        .unwrap();

        let sources: Vec<PathBuf> = tar_layers
            .iter()
            .map(|tar_path| {
                let mut blob_bytes = Vec::new();
                let image =
                    crate::build::build_image_from_tar_layer(&options, tar_path, &mut blob_bytes)
                        .unwrap();
                let path = dir.join(BlobId::from(image.full_blob_digest).to_string());
                fs::write(&path, &blob_bytes).unwrap();
                path
            })
            .collect();

        let bootstrap = merge_sources_to_bootstrap_bytes(&sources, WhiteoutSpec::Oci)?;
        let boot_path = dir.join("merged.boot");
        fs::write(&boot_path, &bootstrap).unwrap();

        Ok(ErofsReader::open_metadata_only(&boot_path).unwrap())
    }

    fn merge_native_tar_layers(dir: &Path, tar_layers: &[&Path]) -> ErofsReader {
        try_merge_native_tar_layers(dir, tar_layers).unwrap()
    }

    #[test]
    fn merge_preserves_directory_named_wh_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let lower_tar = write_tar_layer(dir.path(), "lower.tar", &[("etc/passwd", b"inside")]);
        let upper_tar = write_tar_layer(dir.path(), "upper.tar", &[(".wh.etc/somefile", b"keep")]);

        let reader = merge_native_tar_layers(dir.path(), &[&lower_tar, &upper_tar]);
        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        assert!(
            reader
                .lookup_dir_entry(root_nid, &root, b"etc")
                .unwrap()
                .is_some(),
            "directory named .wh.etc must not whiteout lower etc/"
        );

        let wh_dir_nid = reader
            .lookup_dir_entry(root_nid, &root, b".wh.etc")
            .unwrap()
            .expect(".wh.etc directory must survive merge");
        let wh_dir = reader.inode(wh_dir_nid).unwrap();
        assert_eq!(wh_dir.file_type(), EROFS_FT_DIR);
        assert!(reader
            .lookup_dir_entry(wh_dir_nid, &wh_dir, b"somefile")
            .unwrap()
            .is_some());
    }

    #[test]
    fn merge_implicit_upper_parent_preserves_lower_dir_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let lower_tar = dir.path().join("lower.tar");
        {
            let file = fs::File::create(&lower_tar).unwrap();
            let mut builder = ::tar::Builder::new(file);

            let mut dir_header = ::tar::Header::new_gnu();
            dir_header.set_entry_type(::tar::EntryType::Directory);
            dir_header.set_mode(0o700);
            dir_header.set_uid(1000);
            dir_header.set_gid(1001);
            dir_header.set_size(0);
            dir_header.set_mtime(1_700_000_000);
            dir_header.set_cksum();
            builder
                .append_data(&mut dir_header, "d1/", std::io::empty())
                .unwrap();

            let mut file_header = ::tar::Header::new_gnu();
            file_header.set_entry_type(::tar::EntryType::Regular);
            file_header.set_mode(0o644);
            file_header.set_size(2);
            file_header.set_mtime(1_700_000_000);
            file_header.set_cksum();
            builder
                .append_data(&mut file_header, "d1/lower", &b"lo"[..])
                .unwrap();
            builder.finish().unwrap();
        }
        let upper_tar = write_tar_layer(dir.path(), "upper.tar", &[("d1/upper", b"hi")]);

        let reader = merge_native_tar_layers(dir.path(), &[&lower_tar, &upper_tar]);
        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        let d1_nid = reader
            .lookup_dir_entry(root_nid, &root, b"d1")
            .unwrap()
            .unwrap();
        let d1 = reader.inode(d1_nid).unwrap();

        assert_eq!(d1.mode() & 0o7777, 0o700);
        assert_eq!(d1.uid(), 1000);
        assert_eq!(d1.gid(), 1001);

        let xattrs = reader.read_xattrs(d1_nid, &d1).unwrap();
        assert!(!xattrs.iter().any(XattrEntry::is_nydus_dir_implicit));
        assert!(reader
            .lookup_dir_entry(d1_nid, &d1, b"lower")
            .unwrap()
            .is_some());
        assert!(reader
            .lookup_dir_entry(d1_nid, &d1, b"upper")
            .unwrap()
            .is_some());
    }

    /// Deterministic high-entropy content, so repeated builds hash alike and
    /// identical payloads cannot be coincidences.
    fn chunk_test_data(len: usize, seed: u32) -> Vec<u8> {
        (0..len as u32)
            .map(|i| (i.wrapping_mul(2_654_435_761).wrapping_add(seed) >> 11) as u8)
            .collect()
    }

    fn merge_chunk_layers(
        directory: &Path,
        sources: &[PathBuf],
        level: ChunkDedup,
        name: &str,
    ) -> (PathBuf, MergeDedupStats) {
        let bootstrap = directory.join(name);
        let mut output = fs::File::create(&bootstrap).unwrap();
        let stats = merge_sources_to_bootstrap_writer_with_chunk_dedup(
            sources,
            WhiteoutSpec::Oci,
            level,
            &mut output,
        )
        .unwrap();
        (bootstrap, stats)
    }

    fn open_merged(directory: &Path, bootstrap: &Path, cache: &str) -> ErofsReader {
        use nydus_backend::Local;
        use std::sync::Arc;

        ErofsReader::open_bootstrap(
            bootstrap,
            Arc::new(Local::new(
                directory.to_path_buf(),
                Arc::new(nydus_core::Metrics::new()),
            )),
            Some(&directory.join(cache)),
            None,
            nydus_core::CacheOptions::default(),
        )
        .unwrap()
    }

    /// The merged file's chunk indexes and contents, read back through the
    /// real reader and the local backend serving both source blobs.
    fn merged_file(reader: &ErofsReader, name: &[u8]) -> (Vec<ErofsChunkAddr>, Vec<u8>) {
        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        let nid = reader
            .lookup_dir_entry(root_nid, &root, name)
            .unwrap()
            .unwrap();
        let inode = reader.inode(nid).unwrap();
        let entries = reader.read_chunk_index_entries(nid, &inode).unwrap();
        let mut contents = Vec::new();
        reader
            .write_file_data_to(nid, &inode, 0, inode.size() as u32, &mut contents)
            .unwrap();
        (entries, contents)
    }

    /// Builds two layers holding the same 2 MiB + 12345-byte file. The lone
    /// 2 MiB chunk forms a group of its own; the 12345-byte tail is a pack
    /// of one chunk, below the group minimum.
    fn build_two_equal_chunk_layers(directory: &Path) -> (Vec<PathBuf>, Vec<u8>) {
        let data = chunk_test_data((2 << 20) + 12345, 7);
        let mut sources = Vec::new();
        for (name, file) in [("lower", "lower-copy"), ("upper", "upper-copy")] {
            sources.push(build_merge_layer_with(
                directory,
                name,
                None,
                2 << 20,
                None,
                &[(file, data.as_slice())],
            ));
        }
        (sources, data)
    }

    /// `lone-chunk` aliases every duplicate group of an upper layer to the
    /// lowest layer's copy when the group stands alone (one chunk of at least
    /// the group minimum): both files' chunk indexes come out identical, the
    /// data reads back through the real reader, and the result is
    /// deterministic across runs.
    #[test]
    fn merge_lone_chunk_aliases_duplicate_groups_across_layers() {
        let directory = tempfile::tempdir().unwrap();
        let (sources, data) = build_two_equal_chunk_layers(directory.path());

        let (bootstrap, stats) =
            merge_chunk_layers(directory.path(), &sources, ChunkDedup::LoneChunk, "lone-1");
        assert_eq!(stats.aliased_groups, 1, "the 2 MiB lone chunk");
        assert_eq!(stats.aliased_bytes, 2 << 20);
        let (again, stats_again) =
            merge_chunk_layers(directory.path(), &sources, ChunkDedup::LoneChunk, "lone-2");
        assert_eq!(stats, stats_again);
        assert_eq!(
            fs::read(&bootstrap).unwrap(),
            fs::read(&again).unwrap(),
            "the alias plan is deterministic"
        );

        let reader = open_merged(directory.path(), &bootstrap, "cache-lone");
        let (lower_entries, lower_contents) = merged_file(&reader, b"lower-copy");
        let (upper_entries, upper_contents) = merged_file(&reader, b"upper-copy");
        assert_eq!(lower_contents, data);
        assert_eq!(upper_contents, data);
        assert_eq!(upper_entries[0], lower_entries[0], "the lone chunk aliases");
        assert_ne!(
            upper_entries[1], lower_entries[1],
            "the packed tail keeps its own copy"
        );
    }

    /// Compressed groups alias like uncompressed ones: the digest covers the
    /// payload and the logical layout does not depend on the compressor.
    #[test]
    fn merge_aliases_compressed_groups() {
        use nydus_format::blob::BlobMetadataCompressor;

        let directory = tempfile::tempdir().unwrap();
        // Compressible, non-zero data so the groups really are stored zstd.
        let data = vec![b'q'; (2 << 20) + 12345];
        let mut sources = Vec::new();
        for (name, file) in [("lower", "lower-copy"), ("upper", "upper-copy")] {
            sources.push(build_merge_layer_with_compressor(
                directory.path(),
                name,
                None,
                BlobMetadataCompressor::Zstd,
                2 << 20,
                None,
                &[(file, data.as_slice())],
                ChunkDedup::LoneChunk,
            ));
        }
        let (bootstrap, stats) = merge_chunk_layers(
            directory.path(),
            &sources,
            ChunkDedup::LoneChunk,
            "compressed",
        );
        assert_eq!(stats.aliased_groups, 1);

        let reader = open_merged(directory.path(), &bootstrap, "cache-compressed");
        let (lower_entries, lower_contents) = merged_file(&reader, b"lower-copy");
        let (upper_entries, upper_contents) = merged_file(&reader, b"upper-copy");
        assert_eq!(lower_contents, data);
        assert_eq!(upper_contents, data);
        assert_eq!(upper_entries[0], lower_entries[0]);
    }

    /// A chunk size above the group minimum leaves lone groups whose block
    /// count is not an index-stride multiple, so the next group starts inside
    /// a stride and an alias into it resolves through the group lookup's
    /// forward correction.
    #[test]
    fn merge_aliases_a_group_starting_inside_a_stride() {
        let directory = tempfile::tempdir().unwrap();
        let lone = chunk_test_data(12288, 13);
        let packed = chunk_test_data(4096, 17);
        let mut sources = Vec::new();
        for (name, lone_name, packed_name) in [
            ("lower", "lower-lone", "lower-packed"),
            ("upper", "upper-lone", "upper-packed"),
        ] {
            sources.push(build_merge_layer_with(
                directory.path(),
                name,
                None,
                16384,
                Some(8192),
                &[
                    (lone_name, lone.as_slice()),
                    (packed_name, packed.as_slice()),
                ],
            ));
        }
        // The premise: a 3-block lone group at 0..3, the 1-block pack at
        // 3..4, and a 2-block index stride, so group 1 starts mid-stride.
        let metadata = load_source_blob_metadata(&sources[1]).unwrap().unwrap();
        assert_eq!(metadata.blocks_per_chunk_group_index(), 2);
        assert_eq!(metadata.chunk_group_count(), 2);
        assert_eq!(metadata.chunk_group(1).unwrap().logical_block_offset(), 3);

        let (bootstrap, stats) = merge_chunk_layers(
            directory.path(),
            &sources,
            ChunkDedup::LoneChunk,
            "stride-lone",
        );
        assert_eq!(stats.aliased_groups, 1);
        assert_eq!(stats.aliased_bytes, 3 * u64::from(EROFS_BLOCK_SIZE));
        let reader = open_merged(directory.path(), &bootstrap, "cache-stride-lone");
        let (lower_entries, lower_contents) = merged_file(&reader, b"lower-lone");
        let (upper_entries, upper_contents) = merged_file(&reader, b"upper-lone");
        assert_eq!(lower_contents, lone);
        assert_eq!(upper_contents, lone);
        assert_eq!(upper_entries, lower_entries);
    }

    /// The first occurrence is the target for every layer above it: with
    /// three identical layers both upper ones alias the lowest copy, not the
    /// middle one, and both are counted.
    #[test]
    fn merge_aliases_through_a_chain_of_three_layers() {
        let directory = tempfile::tempdir().unwrap();
        let data = chunk_test_data((2 << 20) + 12345, 21);
        let mut sources = Vec::new();
        for (name, file) in [
            ("lower", "lower-copy"),
            ("middle", "middle-copy"),
            ("upper", "upper-copy"),
        ] {
            sources.push(build_merge_layer_with(
                directory.path(),
                name,
                None,
                2 << 20,
                None,
                &[(file, data.as_slice())],
            ));
        }

        let (bootstrap, stats) =
            merge_chunk_layers(directory.path(), &sources, ChunkDedup::LoneChunk, "chain");
        assert_eq!(stats.aliased_groups, 2, "one lone group per upper layer");
        assert_eq!(stats.aliased_bytes, 2 * (2 << 20));

        let reader = open_merged(directory.path(), &bootstrap, "cache-chain");
        let (lower_entries, lower_contents) = merged_file(&reader, b"lower-copy");
        let (middle_entries, middle_contents) = merged_file(&reader, b"middle-copy");
        let (upper_entries, upper_contents) = merged_file(&reader, b"upper-copy");
        assert_eq!(lower_contents, data);
        assert_eq!(middle_contents, data);
        assert_eq!(upper_contents, data);
        assert_eq!(middle_entries[0], lower_entries[0]);
        assert_eq!(
            upper_entries[0], lower_entries[0],
            "the top layer follows the lowest copy, not the middle one"
        );
        assert_ne!(upper_entries[1], lower_entries[1], "the tail keeps a copy");
    }

    /// Equal group digests alone do not alias: the same 2 MiB payload is one
    /// lone chunk in the upper layer and two 1 MiB chunks packed into one
    /// group in the lower layer. A chunk address must resolve against the same
    /// chunk layout, so the upper copy keeps its own group.
    #[test]
    fn merge_does_not_alias_groups_cut_into_different_chunks() {
        let directory = tempfile::tempdir().unwrap();
        let data = chunk_test_data(2 << 20, 31);
        let lone = build_merge_layer_with(
            directory.path(),
            "lone",
            None,
            2 << 20,
            None,
            &[("lone-copy", data.as_slice())],
        );
        let packed = build_merge_layer_with(
            directory.path(),
            "packed",
            None,
            1 << 20,
            None,
            &[("packed-copy", data.as_slice())],
        );

        let lone_metadata = load_source_blob_metadata(&lone).unwrap().unwrap();
        let packed_metadata = load_source_blob_metadata(&packed).unwrap().unwrap();
        assert_eq!(
            lone_metadata.chunk_group_digest(0).unwrap(),
            packed_metadata.chunk_group_digest(0).unwrap(),
            "the payloads hash alike"
        );
        assert_eq!(
            (
                lone_metadata.chunk_group(0).unwrap().chunk_count(),
                packed_metadata.chunk_group(0).unwrap().chunk_count()
            ),
            (1, 2),
            "but the chunk boundaries differ"
        );

        let sources = [packed, lone];
        let (bootstrap, stats) = merge_chunk_layers(
            directory.path(),
            &sources,
            ChunkDedup::LoneChunk,
            "mismatch",
        );
        assert_eq!(stats, MergeDedupStats::default());

        let reader = open_merged(directory.path(), &bootstrap, "cache-mismatch");
        let (packed_entries, packed_contents) = merged_file(&reader, b"packed-copy");
        let (lone_entries, lone_contents) = merged_file(&reader, b"lone-copy");
        assert_eq!(packed_contents, data);
        assert_eq!(lone_contents, data);
        assert_eq!((packed_entries.len(), lone_entries.len()), (2, 1));
        assert_ne!(lone_entries[0].device_id, packed_entries[0].device_id);
    }

    /// Duplicate groups inside one layer are left alone: within-layer dedup
    /// belongs to build time, and the layer's first group (not its second
    /// copy) is what the layers above alias to. The lower layer is built
    /// with build-time dedup off, since a default build would already have
    /// collapsed its two identical files onto one group.
    #[test]
    fn merge_leaves_duplicate_groups_within_one_layer() {
        let directory = tempfile::tempdir().unwrap();
        let data = chunk_test_data(2 << 20, 11);
        let lower = build_merge_layer_with_compressor(
            directory.path(),
            "lower",
            None,
            nydus_format::blob::BlobMetadataCompressor::None,
            2 << 20,
            None,
            &[("a", data.as_slice()), ("b", data.as_slice())],
            ChunkDedup::Off,
        );
        let upper = build_merge_layer_with(
            directory.path(),
            "upper",
            None,
            2 << 20,
            None,
            &[("c", data.as_slice())],
        );
        let lower_metadata = load_source_blob_metadata(&lower).unwrap().unwrap();
        assert_eq!(
            lower_metadata.chunk_group_digest(0),
            lower_metadata.chunk_group_digest(1),
            "the lower layer really holds two identical groups"
        );
        assert_eq!(lower_metadata.chunk_group_count(), 2);
        let sources = [lower, upper];
        let (bootstrap, stats) = merge_chunk_layers(
            directory.path(),
            &sources,
            ChunkDedup::LoneChunk,
            "dup-lone",
        );
        assert_eq!(stats.aliased_groups, 1);
        assert_eq!(stats.aliased_bytes, 2 << 20);

        let reader = open_merged(directory.path(), &bootstrap, "dup-lone-cache");
        let (a_entries, a_contents) = merged_file(&reader, b"a");
        let (b_entries, b_contents) = merged_file(&reader, b"b");
        let (c_entries, c_contents) = merged_file(&reader, b"c");
        assert_eq!(a_contents, data);
        assert_eq!(b_contents, data);
        assert_eq!(c_contents, data);
        assert_eq!(
            c_entries, a_entries,
            "the upper group aliases the first copy"
        );
        assert_ne!(
            b_entries, a_entries,
            "the layer's own duplicate keeps its copy"
        );
    }

    /// A source blob built without group digests cannot be deduplicated: the
    /// merge goes ahead and keeps every copy instead of failing.
    #[test]
    fn merge_skips_dedup_without_chunk_group_digests() {
        use crate::build::{build_image, BuildImageOptions};
        use nydus_format::blob::BlobMetadataCompressor;
        use std::collections::HashSet;

        let directory = tempfile::tempdir().unwrap();
        let no_digests = |name: &str| {
            let source = directory.path().join(name);
            fs::create_dir(&source).unwrap();
            fs::write(source.join("file"), chunk_test_data(9000, 9)).unwrap();
            let options = BuildImageOptions::new(
                source,
                4096,
                BlobMetadataCompressor::None,
                HashSet::new(),
                true,
            )
            .unwrap()
            .with_digester(None);
            let blob = directory.path().join(format!("{name}.blob"));
            let image = build_image(&options, fs::File::create(&blob).unwrap()).unwrap();
            let path = directory.path().join(hex::encode(image.full_blob_digest));
            fs::rename(blob, &path).unwrap();
            path
        };
        let sources = [no_digests("lower"), no_digests("upper")];
        assert!(load_source_blob_metadata(&sources[0]).unwrap().is_none());
        let stats = merge_sources_to_bootstrap_writer_with_chunk_dedup(
            &sources,
            WhiteoutSpec::Oci,
            ChunkDedup::LoneChunk,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(stats, MergeDedupStats::default());
    }

    #[test]
    fn merge_skips_dedup_for_z_layers() {
        use nydus_format::erofs::ZErofsCompressor;

        let directory = tempfile::tempdir().unwrap();
        let lower = build_merge_layer(
            directory.path(),
            "lower",
            Some(ZErofsCompressor::Lz4),
            &[("a", &b"lower"[..])],
        );
        let upper = build_merge_layer(
            directory.path(),
            "upper",
            Some(ZErofsCompressor::Lz4),
            &[("b", &b"upper"[..])],
        );
        let sources = [lower, upper];
        let stats = merge_sources_to_bootstrap_writer_with_chunk_dedup(
            &sources,
            WhiteoutSpec::Oci,
            ChunkDedup::LoneChunk,
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(stats, MergeDedupStats::default());
    }

    /// A plain `erofs-none` source is a raw device: it carries no blob meta at
    /// all, so there is nothing to alias. It differs from a chunk layer whose
    /// blob meta is present but digest-less (that skip is covered by
    /// `merge_skips_dedup_without_chunk_group_digests`) and from a z layer,
    /// which returns before the dedup loader; this raw-device skip is asserted
    /// here through the reader.
    #[test]
    fn merge_skips_dedup_for_raw_device_layers() {
        let directory = tempfile::tempdir().unwrap();
        let data = chunk_test_data(9000, 41);
        let sources = [
            build_raw_device_merge_layer(directory.path(), "lower", "lower-copy", &data),
            build_raw_device_merge_layer(directory.path(), "upper", "upper-copy", &data),
        ];
        // The premise: there is no blob meta to deduplicate.
        assert!(load_source_blob_metadata(&sources[0]).unwrap().is_none());

        let (bootstrap, stats) = merge_chunk_layers(
            directory.path(),
            &sources,
            ChunkDedup::LoneChunk,
            "raw-device",
        );
        assert_eq!(stats, MergeDedupStats::default());

        let reader = open_merged(directory.path(), &bootstrap, "cache-raw-device");
        let (lower_entries, lower_contents) = merged_file(&reader, b"lower-copy");
        let (upper_entries, upper_contents) = merged_file(&reader, b"upper-copy");
        assert_eq!(lower_contents, data);
        assert_eq!(upper_contents, data);
        assert_ne!(
            lower_entries[0].device_id, upper_entries[0].device_id,
            "each raw-device layer keeps its own copy"
        );
    }

    /// Merge-level `Off` stores the duplicate lone chunk instead of aliasing
    /// it, even though the same layers under `lone-chunk` share one group.
    #[test]
    fn merge_chunk_dedup_off_keeps_every_copy() {
        let directory = tempfile::tempdir().unwrap();
        let (sources, data) = build_two_equal_chunk_layers(directory.path());

        let (bootstrap, stats) =
            merge_chunk_layers(directory.path(), &sources, ChunkDedup::Off, "dedup-off");
        assert_eq!(stats, MergeDedupStats::default());

        let reader = open_merged(directory.path(), &bootstrap, "cache-dedup-off");
        let (lower_entries, lower_contents) = merged_file(&reader, b"lower-copy");
        let (upper_entries, upper_contents) = merged_file(&reader, b"upper-copy");
        assert_eq!(lower_contents, data);
        assert_eq!(upper_contents, data);
        assert_ne!(
            upper_entries[0], lower_entries[0],
            "off keeps the duplicate lone chunk instead of aliasing it"
        );
    }

    fn append_tar_dir(builder: &mut ::tar::Builder<fs::File>, path: &str, mode: u32) {
        let mut hdr = ::tar::Header::new_gnu();
        hdr.set_entry_type(::tar::EntryType::Directory);
        hdr.set_mode(mode);
        hdr.set_size(0);
        hdr.set_mtime(1_700_000_000);
        hdr.set_cksum();
        builder
            .append_data(&mut hdr, path, std::io::empty())
            .unwrap();
    }

    fn append_tar_file(builder: &mut ::tar::Builder<fs::File>, path: &str, data: &[u8]) {
        let mut hdr = ::tar::Header::new_gnu();
        hdr.set_entry_type(::tar::EntryType::Regular);
        hdr.set_mode(0o644);
        hdr.set_size(data.len() as u64);
        hdr.set_mtime(1_700_000_000);
        hdr.set_cksum();
        builder.append_data(&mut hdr, path, data).unwrap();
    }

    fn lookup_path(reader: &ErofsReader, components: &[&[u8]]) -> Option<u64> {
        let mut nid = reader.superblock().root_nid();
        for comp in components {
            let inode = reader.inode(nid).unwrap();
            nid = reader.lookup_dir_entry(nid, &inode, comp).unwrap()?;
        }
        Some(nid)
    }

    #[test]
    fn merge_z_erofs_skips_empty_layers_and_deduplicates_identical_blobs() {
        use nydus_format::erofs::ZErofsCompressor;

        let dir = tempfile::tempdir().unwrap();
        let layer1 = build_merge_layer(
            dir.path(),
            "layer1",
            Some(ZErofsCompressor::Lz4),
            &[("frag1", &vec![b'a'; 6000]), ("big1", &vec![b'b'; 70_000])],
        );
        let empty1 = build_merge_layer(dir.path(), "empty1", Some(ZErofsCompressor::Lz4), &[]);
        let empty2 = build_merge_layer(dir.path(), "empty2", Some(ZErofsCompressor::Lz4), &[]);
        let layer2 = build_merge_layer(
            dir.path(),
            "layer2",
            Some(ZErofsCompressor::Lz4),
            &[("frag2", &vec![b'c'; 5000])],
        );

        // Merge with two empty layers and one duplicate blob: only 2 device slots should remain.
        let merged = merge_sources_to_bootstrap_bytes(
            &[
                layer1.clone(),
                empty1.clone(),
                empty2.clone(),
                layer1.clone(),
                layer2.clone(),
            ],
            WhiteoutSpec::Oci,
        )
        .unwrap();
        let merged_path = dir.path().join("merged.bootstrap");
        fs::write(&merged_path, &merged).unwrap();
        let reader = open_merged(dir.path(), &merged_path, "z-dedup-cache");
        assert_eq!(
            reader.blob_infos().unwrap().len(),
            2,
            "empty layers must be skipped and duplicate z_erofs blobs deduplicated"
        );
        for (name, expected) in [
            (&b"frag1"[..], vec![b'a'; 6000]),
            (&b"big1"[..], vec![b'b'; 70_000]),
            (&b"frag2"[..], vec![b'c'; 5000]),
        ] {
            let nid = lookup_path(&reader, &[name]).unwrap();
            let inode = reader.inode(nid).unwrap();
            let mut got = Vec::new();
            reader
                .write_file_data_to(nid, &inode, 0, inode.size() as u32, &mut got)
                .unwrap();
            assert_eq!(got, expected);
        }

        // Merging ONLY empty z_erofs layers produces a valid zero-device bootstrap.
        let all_empty =
            merge_sources_to_bootstrap_bytes(&[empty1, empty2], WhiteoutSpec::Oci).unwrap();
        let all_empty_path = dir.path().join("empty.bootstrap");
        fs::write(&all_empty_path, &all_empty).unwrap();
        let empty_reader = ErofsReader::open_metadata_only(&all_empty_path).unwrap();
        assert!(empty_reader.blob_infos().unwrap().is_empty());
    }

    #[test]
    fn merge_packed_inode_multi_block_and_extended_size_boundary() {
        use nydus_format::erofs::ZErofsCompressor;

        let dir = tempfile::tempdir().unwrap();
        let mut sources = Vec::new();
        let mut expected: Vec<(String, Vec<u8>)> = Vec::new();
        for layer_idx in 0..4usize {
            let mut files = Vec::new();
            for file_idx in 0..8usize {
                let name = format!("l{layer_idx}_f{file_idx}");
                let payload =
                    chunk_test_data(3000 + file_idx * 313, (layer_idx * 100 + file_idx) as u32);
                files.push((name.clone(), payload.clone()));
                expected.push((name, payload));
            }
            let refs: Vec<(&str, &[u8])> = files
                .iter()
                .map(|(n, b)| (n.as_str(), b.as_slice()))
                .collect();
            sources.push(build_merge_layer(
                dir.path(),
                &format!("packed_l{layer_idx}"),
                Some(ZErofsCompressor::Lz4),
                &refs,
            ));
        }

        let merged = merge_sources_to_bootstrap_bytes(&sources, WhiteoutSpec::Oci).unwrap();
        let merged_path = dir.path().join("packed_merged.bootstrap");
        fs::write(&merged_path, &merged).unwrap();
        let reader = open_merged(dir.path(), &merged_path, "packed-cache");
        let packed_nid = reader
            .superblock()
            .packed_nid()
            .expect("merged bootstrap must carry packed inode");
        let packed = reader.inode(packed_nid).unwrap();
        assert!(
            packed.size() > 16 * EROFS_BLOCK_SIZE as u64,
            "merged packed inode must span multiple blocks (got {})",
            packed.size()
        );
        for (name, data) in &expected {
            let nid = lookup_path(&reader, &[name.as_bytes()]).unwrap();
            let inode = reader.inode(nid).unwrap();
            let mut got = Vec::new();
            reader
                .write_file_data_to(nid, &inode, 0, inode.size() as u32, &mut got)
                .unwrap();
            assert_eq!(&got, data, "fragment mismatch for {name}");
        }

        // Verify packed_inode promotes to extended inode format above 4 GiB.
        let huge_size = u32::MAX as u64 + EROFS_BLOCK_SIZE as u64;
        let extended = packed_inode(&[], vec![0u8; 16], 1, huge_size, 0);
        assert!(extended.is_extended);
        assert_eq!(extended.size, huge_size);
    }

    #[test]
    fn merge_permissive_same_layer_whiteout_handling() {
        let dir = tempfile::tempdir().unwrap();
        let lower_tar = dir.path().join("lower.tar");
        {
            let mut b = ::tar::Builder::new(fs::File::create(&lower_tar).unwrap());
            append_tar_dir(&mut b, "b/", 0o755);
            append_tar_dir(&mut b, "b/x/", 0o755);
            append_tar_file(&mut b, "b/keep", b"gone");
            b.finish().unwrap();
        }
        let late_wh_tar = dir.path().join("late_wh.tar");
        {
            let mut b = ::tar::Builder::new(fs::File::create(&late_wh_tar).unwrap());
            // `b/.wh.x` creates implicit `b/` before `.wh.b`.
            // Permitting this cleanly removes same-layer `b/` and hides lower `b/`.
            append_tar_file(&mut b, "b/.wh.x", b"");
            append_tar_file(&mut b, ".wh.b", b"");
            b.finish().unwrap();
        }
        let wh_before_implicit_tar = dir.path().join("wh_before_implicit.tar");
        {
            let mut b = ::tar::Builder::new(fs::File::create(&wh_before_implicit_tar).unwrap());
            // `.wh.b` before `b/new` without an explicit `b/` header:
            // wipes lower `b/` and keeps upper `b/new` without blocking builds.
            append_tar_file(&mut b, ".wh.b", b"");
            append_tar_file(&mut b, "b/new", b"ok");
            b.finish().unwrap();
        }

        // Layer 0 accepts both sequences.
        let r0 = merge_native_tar_layers(dir.path(), &[&late_wh_tar]);
        assert!(lookup_path(&r0, &[b"b"]).is_none());
        let r0_imp = merge_native_tar_layers(dir.path(), &[&wh_before_implicit_tar]);
        assert!(lookup_path(&r0_imp, &[b"b", b"new"]).is_some());

        // Layer > 0 also succeeds permissively and produces a clean merged view.
        let r_late = merge_native_tar_layers(dir.path(), &[&lower_tar, &late_wh_tar]);
        assert!(lookup_path(&r_late, &[b"b"]).is_none());

        let r_imp = merge_native_tar_layers(dir.path(), &[&lower_tar, &wh_before_implicit_tar]);
        assert!(lookup_path(&r_imp, &[b"b", b"keep"]).is_none());
        assert!(lookup_path(&r_imp, &[b"b", b"new"]).is_some());

        let r_repeat =
            merge_native_tar_layers(dir.path(), &[&late_wh_tar, &lower_tar, &late_wh_tar]);
        assert!(lookup_path(&r_repeat, &[b"b"]).is_none());
    }

    #[test]
    fn merge_z_erofs_sandwich_duplicate_layers_with_whiteout_and_hardlinks() {
        use crate::build::{BuildImageOptions, NativeLayout};
        use nydus_format::blob::BlobMetadataCompressor;
        use nydus_format::erofs::ZErofsCompressor;
        use std::collections::HashSet;

        let dir = tempfile::tempdir().unwrap();
        let frag_payload = chunk_test_data(5000, 7);
        let big_payload = chunk_test_data(80_000, 9);
        let layer_a_tar = dir.path().join("a.tar");
        {
            let mut b = ::tar::Builder::new(fs::File::create(&layer_a_tar).unwrap());
            append_tar_file(&mut b, "frag", &frag_payload);
            let mut link_hdr = ::tar::Header::new_gnu();
            link_hdr.set_entry_type(::tar::EntryType::Link);
            link_hdr.set_mode(0o644);
            link_hdr.set_size(0);
            link_hdr.set_mtime(1_700_000_000);
            b.append_link(&mut link_hdr, "frag_link", "frag").unwrap();
            append_tar_file(&mut b, "big", &big_payload);
            b.finish().unwrap();
        }
        let wh_tar = dir.path().join("wh.tar");
        {
            let mut b = ::tar::Builder::new(fs::File::create(&wh_tar).unwrap());
            append_tar_file(&mut b, ".wh.frag", b"");
            append_tar_file(&mut b, ".wh.big", b"");
            b.finish().unwrap();
        }

        let options = BuildImageOptions::new(
            dir.path().to_path_buf(),
            EROFS_BLOCK_SIZE,
            BlobMetadataCompressor::None,
            HashSet::new(),
            true,
        )
        .unwrap()
        .with_native(NativeLayout::Compressed(ZErofsCompressor::Lz4), 0)
        .unwrap();

        let build_tar = |tar_path: &Path| -> PathBuf {
            let mut blob_bytes = Vec::new();
            let image =
                crate::build::build_image_from_tar_layer(&options, tar_path, &mut blob_bytes)
                    .unwrap();
            let path = dir.path().join(hex::encode(image.full_blob_digest));
            fs::write(&path, &blob_bytes).unwrap();
            path
        };

        let blob_a = build_tar(&layer_a_tar);
        let blob_wh = build_tar(&wh_tar);
        // Sandwich: [A, wh, A] — whiteout layer is empty-data (skipped), duplicate A shares 1 slot.
        let merged =
            merge_sources_to_bootstrap_bytes(&[blob_a.clone(), blob_wh, blob_a], WhiteoutSpec::Oci)
                .unwrap();
        let boot_path = dir.path().join("sandwich.boot");
        fs::write(&boot_path, &merged).unwrap();
        let reader = open_merged(dir.path(), &boot_path, "sandwich-cache");
        assert_eq!(reader.blob_infos().unwrap().len(), 1);

        let frag_nid = lookup_path(&reader, &[b"frag"]).unwrap();
        let frag_link_nid = lookup_path(&reader, &[b"frag_link"]).unwrap();
        assert_eq!(
            frag_nid, frag_link_nid,
            "reintroduced hardlinks must share one nid"
        );
        let frag_inode = reader.inode(frag_nid).unwrap();
        assert_eq!(frag_inode.nlink(), 2);
        let mut got_frag = Vec::new();
        reader
            .write_file_data_to(
                frag_nid,
                &frag_inode,
                0,
                frag_inode.size() as u32,
                &mut got_frag,
            )
            .unwrap();
        assert_eq!(got_frag, frag_payload);

        let big_nid = lookup_path(&reader, &[b"big"]).unwrap();
        let big_inode = reader.inode(big_nid).unwrap();
        let mut got_big = Vec::new();
        reader
            .write_file_data_to(
                big_nid,
                &big_inode,
                0,
                big_inode.size() as u32,
                &mut got_big,
            )
            .unwrap();
        assert_eq!(got_big, big_payload);
    }

    #[test]
    fn merge_erofs_none_skips_empty_layers() {
        use crate::build::{build_image, BuildImageOptions, NativeLayout};
        use nydus_format::blob::BlobMetadataCompressor;
        use std::collections::HashSet;

        let dir = tempfile::tempdir().unwrap();
        let data = chunk_test_data(9000, 51);
        let data_layer = build_raw_device_merge_layer(dir.path(), "data", "file", &data);

        let empty_src = dir.path().join("empty_raw");
        fs::create_dir(&empty_src).unwrap();
        fs::create_dir(empty_src.join("emptydir")).unwrap();
        let opts = BuildImageOptions::new(
            empty_src,
            EROFS_BLOCK_SIZE,
            BlobMetadataCompressor::None,
            HashSet::new(),
            true,
        )
        .unwrap()
        .with_native(NativeLayout::Plain, 0)
        .unwrap();
        let empty_blob = dir.path().join("empty_raw.blob");
        let image = build_image(&opts, fs::File::create(&empty_blob).unwrap()).unwrap();
        let empty_layer = dir.path().join(hex::encode(image.full_blob_digest));
        fs::rename(empty_blob, &empty_layer).unwrap();

        let (bootstrap, _) = merge_chunk_layers(
            dir.path(),
            &[data_layer, empty_layer],
            ChunkDedup::Off,
            "raw-with-empty",
        );
        let reader = open_merged(dir.path(), &bootstrap, "cache-raw-empty");
        assert_eq!(
            reader.blob_infos().unwrap().len(),
            1,
            "empty erofs-none layer must not allocate a device slot"
        );
        let (_, got) = merged_file(&reader, b"file");
        assert_eq!(got, data);
        assert!(lookup_path(&reader, &[b"emptydir"]).is_some());
    }

    #[test]
    fn rewrite_bootstrap_preserves_acl_cleared_subdir() {
        use nydus_core::build::inode::{build_tree, resolve_chunk_addrs};
        use nydus_format::erofs::{
            EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
        };
        use std::collections::HashSet;

        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(src.join("p/sub")).unwrap();
        fs::write(src.join("p/sub/f"), b"hello").unwrap();

        let mut writer = crate::build::plain_blob_writer(
            fs::File::create(dir.path().join("data.blob")).unwrap(),
            EROFS_BLOCK_SIZE,
        );
        let mut inodes = build_tree(&src, &mut writer, EROFS_BLOCK_SIZE, &HashSet::new()).unwrap();
        writer.finish().unwrap();
        resolve_chunk_addrs(&mut inodes, &writer).unwrap();

        // Attach a default ACL to `p/` while leaving `p/sub/` with no ACLs
        // (matching an already-merged bootstrap where `p/sub/` pre-dated `p/`'s
        // default ACL or explicitly cleared it).
        let mut def_acl = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in [
            (0x01u16, 7u16, u32::MAX),
            (0x02, 7, 1000),
            (0x04, 5, u32::MAX),
            (0x10, 7, u32::MAX),
            (0x20, 0, u32::MAX),
        ] {
            def_acl.extend_from_slice(&tag.to_le_bytes());
            def_acl.extend_from_slice(&perm.to_le_bytes());
            def_acl.extend_from_slice(&id.to_le_bytes());
        }
        let p_idx = match &inodes[0].data {
            InodeData::Directory(dir) => {
                dir.children
                    .iter()
                    .find(|c| c.name == b"p")
                    .unwrap()
                    .inode_index
            }
            _ => panic!("root must be a directory"),
        };
        inodes[p_idx].xattrs.push(XattrEntry {
            name_index: EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
            suffix: Vec::new(),
            value: def_acl.clone(),
        });

        let boot_path = dir.path().join("parent.boot");
        let slot = ErofsDeviceSlot::with_blob_id(1, &[0x11; 32]).unwrap();
        let boot_bytes = BootstrapBuilder::new(&mut inodes)
            .device_slots(&[slot])
            .build()
            .unwrap();
        fs::write(&boot_path, &boot_bytes).unwrap();

        let rewritten = rewrite_bootstrap_with_ondemand_blob(&boot_path, &[0x22; 32], 1).unwrap();
        let rewritten_path = dir.path().join("rewritten.boot");
        fs::write(&rewritten_path, &rewritten).unwrap();
        let reader = ErofsReader::open_metadata_only(&rewritten_path).unwrap();

        let p_nid = lookup_path(&reader, &[b"p"]).unwrap();
        let p_xattrs = reader
            .read_xattrs(p_nid, &reader.inode(p_nid).unwrap())
            .unwrap();
        assert!(p_xattrs
            .iter()
            .any(|e| e.name_index == EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT && e.value == def_acl));

        let sub_nid = lookup_path(&reader, &[b"p", b"sub"]).unwrap();
        let sub_xattrs = reader
            .read_xattrs(sub_nid, &reader.inode(sub_nid).unwrap())
            .unwrap();
        assert!(
            sub_xattrs.iter().all(|e| {
                e.name_index != EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT
                    && e.name_index != EROFS_XATTR_INDEX_POSIX_ACL_ACCESS
            }),
            "rewriting an already-merged bootstrap must not inject parent default ACLs onto child dirs"
        );
    }
}
