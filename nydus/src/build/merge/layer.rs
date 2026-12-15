//! Source-layer readers, OCI whiteout classification, directory merging, and
//! cached single-layer path resolution for containerd `mkparent` copy-up.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};

use nydus_core::build::bootstrap::ZRelocation;
use nydus_core::build::inode::NodeAttrs;
use nydus_core::reader::RawDirEntry;
use nydus_core::ErofsReader;
use nydus_error::{Context, Error, Result};
use nydus_format::erofs::{
    ErofsChunkAddr, ErofsInode, XattrEntry, EROFS_FT_CHRDEV, EROFS_FT_DIR, EROFS_FT_SYMLINK,
    EROFS_NULL_ADDR,
};

use super::tree::{LayerInode, LayerStack};
use crate::build::path::{
    resolve_root_path, split_components, RootPathLstat, OCI_OPAQUE_MARKER, OCI_WHITEOUT_PREFIX,
};

/// Whiteout convention interpreted during multi-layer merging.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WhiteoutSpec {
    /// OCI image-spec `.wh.<name>` and `.wh..wh..opq` markers.
    Oci,
}

/// Raw whiteout classification of one directory entry name.
enum WhiteoutKind<'a> {
    Opaque,
    Target(&'a [u8]),
}

/// Full classification of one raw directory entry in a [`MergeLayer`].
enum ClassifiedEntry<'a> {
    Skip,
    Visible,
    Whiteout(WhiteoutKind<'a>),
    /// An implicit whiteout-named directory carrying `trusted.nydus.merge.dir.whiteout`:
    /// both emits a whiteout/opaque event and remains visible as a directory.
    VisibleAndWhiteout(WhiteoutKind<'a>),
}

impl WhiteoutSpec {
    /// Returns whether `name` begins with the spec's whiteout prefix.
    fn has_whiteout_prefix(self, name: &[u8]) -> bool {
        match self {
            Self::Oci => name.starts_with(OCI_WHITEOUT_PREFIX),
        }
    }

    /// Classifies `name` as an opaque marker or targeted whiteout, if any.
    fn whiteout_kind<'a>(self, name: &'a [u8]) -> Option<WhiteoutKind<'a>> {
        match self {
            Self::Oci if name == OCI_OPAQUE_MARKER => Some(WhiteoutKind::Opaque),
            Self::Oci => name
                .strip_prefix(OCI_WHITEOUT_PREFIX)
                .map(WhiteoutKind::Target),
        }
    }
}

/// Identifies a hardlink group across layers by its home layer and inode nid.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct MergeLinkId {
    pub(super) layer_id: u32,
    pub(super) nid: u64,
}

/// One cached visible child entry inside a [`CachedDirIndex`].
#[derive(Clone, Copy)]
struct CachedChild {
    file_type: u8,
    nid: u64,
}

/// Pre-classified entries of one directory in a [`MergeLayer`], populated lazily
/// on the first `lookup_for_mkparent` query that visits that directory.
struct CachedDirIndex {
    entries: HashMap<Box<[u8]>, CachedChild>,
    whiteouts: HashSet<Box<[u8]>>,
}

/// Single-layer `lstat` outcome used by [`MergeLayer::lookup_for_mkparent`].
enum LayerLstat {
    NotFound,
    IntermediateNotDir,
    Dir(u64),
    Symlink(Vec<u8>),
    NonDir,
}

/// Result of resolving a path inside one source layer, mirroring
/// `continuity/fs.RootPath` + `os.Lstat` in containerd's `archive.mkparent`.
pub(super) enum LayerPathLookup {
    /// Path does not exist in this layer; keep checking lower layers.
    NotFound,

    /// Path resolves to a directory in this layer at `resolved_path`.
    Dir {
        nid: u64,
        resolved_path: Vec<Vec<u8>>,
    },

    /// Path resolves to a non-directory (including an OCI whiteout) or fails
    /// with `ENOTDIR` / symlink limit; stop checking lower layers.
    NonDir,
}

/// Attributes copied up from a physical lower layer directory by containerd's
/// `archive.mkparent` (`copyDirInfo` + `copyUpXAttrs`).
pub(super) struct MkparentCopyUp {
    pub(super) mode: u16,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) xattrs: Vec<XattrEntry>,
}

/// One source layer participating in the k-way merge.
pub(super) struct MergeLayer {
    pub(super) layer_id: u32,
    pub(super) reader: ErofsReader,
    pub(super) epoch: u64,
    pub(super) fixed_nsec: u32,
    device_id_map: HashMap<u16, u16>,

    /// Large chunks repeating a lower layer's copy, keyed by local block address.
    deduplicated_chunks: HashMap<u64, ErofsChunkAddr>,

    /// Set for z_erofs layers to relocate compressed block and fragment offsets.
    pub(super) z_relocation: Option<ZRelocation>,

    /// Lazy per-directory index for `lookup_for_mkparent`.
    mkparent_dir_cache: RefCell<HashMap<u64, CachedDirIndex>>,
}

impl MergeLayer {
    /// Wraps a source layer reader with its device-index mapping, dedup table,
    /// and optional z_erofs relocation.
    pub(super) fn new(
        layer_id: u32,
        reader: ErofsReader,
        device_id_map: HashMap<u16, u16>,
        deduplicated_chunks: HashMap<u64, ErofsChunkAddr>,
        z_relocation: Option<ZRelocation>,
    ) -> Self {
        let epoch = reader.superblock().epoch();
        let fixed_nsec = reader.superblock().fixed_nsec();
        Self {
            layer_id,
            reader,
            epoch,
            fixed_nsec,
            device_id_map,
            deduplicated_chunks,
            z_relocation,
            mkparent_dir_cache: RefCell::new(HashMap::new()),
        }
    }

    /// Builds [`NodeAttrs`] from `inode` using this layer's superblock epoch
    /// and fixed timestamp nanoseconds.
    pub(super) fn node_attrs(
        &self,
        inode: &ErofsInode<'_>,
        mode: u16,
        uid: u32,
        gid: u32,
        xattrs: Vec<XattrEntry>,
    ) -> NodeAttrs {
        NodeAttrs {
            mode,
            uid,
            gid,
            size: inode.size(),
            mtime: inode.mtime(self.epoch),
            mtime_nsec: inode.mtime_nsec(self.fixed_nsec),
            nlink: inode.nlink(),
            xattrs,
        }
    }

    /// Reads an inode by `nid` with path-independent error context.
    pub(super) fn read_inode(&self, nid: u64) -> Result<ErofsInode<'_>> {
        self.reader
            .inode(nid)
            .with_context(|| format!("failed to read inode: {nid}"))
    }

    /// Reads all raw directory entries of `nid`.
    pub(super) fn read_dir_entries(&self, nid: u64) -> Result<Vec<RawDirEntry>> {
        let inode = self.read_inode(nid)?;
        Ok(self.reader.read_dir(nid, &inode)?)
    }

    /// Returns whether any xattr on `nid` satisfies `predicate`.
    fn has_xattr(&self, nid: u64, predicate: impl Fn(&XattrEntry) -> bool) -> Result<bool> {
        let inode = self.read_inode(nid)?;
        Ok(self.reader.read_xattrs(nid, &inode)?.iter().any(predicate))
    }

    /// Returns whether `nid` is an implicit or promoted directory.
    fn is_implicit_or_promoted_dir(&self, nid: u64) -> Result<bool> {
        self.has_xattr(nid, |entry| {
            entry.is_nydus_merge_dir_implicit() || entry.nydus_merge_dir_promoted_order().is_some()
        })
    }

    /// Remaps a chunk address from this layer's device table to the merged
    /// table, applying cross-layer chunk deduplication when available.
    pub(super) fn remap_chunk_addr(&self, index: ErofsChunkAddr) -> Result<ErofsChunkAddr> {
        // Hole chunks carry no blob reference (their device_id bits are part of
        // the null sentinel), so pass them through unchanged.
        if index.blkaddr == EROFS_NULL_ADDR || index.device_id == 0 {
            return Ok(index);
        }

        let mapped = self
            .device_id_map
            .get(&index.device_id)
            .copied()
            .ok_or_else(|| {
                Error::InvalidImage(format!(
                    "missing global blob index mapping for source blob {}",
                    index.device_id
                ))
            })?;

        Ok(self
            .deduplicated_chunks
            .get(&index.blkaddr)
            .copied()
            .unwrap_or(ErofsChunkAddr {
                blkaddr: index.blkaddr,
                device_id: mapped,
            }))
    }

    /// Classifies one directory entry from this layer in a single pass.
    ///
    /// Explicit empty whiteout-named directories act as whiteouts (matching
    /// containerd `archive.Apply`), implicit whiteout-named directories stay
    /// visible (and also emit their whiteout event when flagged with
    /// `trusted.nydus.merge.dir.whiteout`), and `0:0` character devices act as
    /// OverlayFS whiteouts when `overlay_whiteouts` is true.
    fn classify_dir_entry<'a>(
        &self,
        entry: &'a RawDirEntry,
        spec: WhiteoutSpec,
        overlay_whiteouts: bool,
    ) -> Result<ClassifiedEntry<'a>> {
        if entry.is_dot() {
            return Ok(ClassifiedEntry::Skip);
        }

        if entry.file_type == EROFS_FT_DIR {
            if let Some(kind) = spec
                .has_whiteout_prefix(&entry.name)
                .then(|| spec.whiteout_kind(&entry.name))
                .flatten()
            {
                let inode = self.read_inode(entry.nid)?;
                let xattrs = self.reader.read_xattrs(entry.nid, &inode)?;
                if xattrs.iter().any(XattrEntry::is_nydus_merge_dir_whiteout) {
                    return Ok(ClassifiedEntry::VisibleAndWhiteout(kind));
                }

                let is_implicit = xattrs.iter().any(XattrEntry::is_nydus_merge_dir_implicit);
                if !is_implicit
                    && self
                        .reader
                        .read_dir(entry.nid, &inode)?
                        .iter()
                        .all(RawDirEntry::is_dot)
                {
                    return Ok(ClassifiedEntry::Whiteout(kind));
                }
            }

            return Ok(ClassifiedEntry::Visible);
        }

        if let Some(kind) = spec.whiteout_kind(&entry.name) {
            return Ok(ClassifiedEntry::Whiteout(kind));
        }

        if overlay_whiteouts
            && entry.file_type == EROFS_FT_CHRDEV
            && self.read_inode(entry.nid)?.rdev() == 0
        {
            return Ok(ClassifiedEntry::Whiteout(WhiteoutKind::Target(&entry.name)));
        }

        Ok(ClassifiedEntry::Visible)
    }

    /// Looks up `component` in directory `dir_nid`, populating `mkparent_dir_cache`
    /// on first visit. Returns `(found_child, whited_out)`.
    fn lookup_cached_child(
        &self,
        dir_nid: u64,
        component: &[u8],
        spec: WhiteoutSpec,
    ) -> Result<(Option<CachedChild>, bool)> {
        if let Some(cached) = self.mkparent_dir_cache.borrow().get(&dir_nid) {
            return Ok((
                cached.entries.get(component).copied(),
                cached.whiteouts.contains(component),
            ));
        }

        let raw = self.read_dir_entries(dir_nid)?;
        let mut entries = HashMap::with_capacity(raw.len());
        let mut whiteouts = HashSet::new();

        for entry in &raw {
            let child = CachedChild {
                file_type: entry.file_type,
                nid: entry.nid,
            };

            match self.classify_dir_entry(entry, spec, false)? {
                ClassifiedEntry::Skip => continue,
                ClassifiedEntry::Visible => {
                    entries.insert(entry.name.as_slice().into(), child);
                }
                ClassifiedEntry::Whiteout(WhiteoutKind::Opaque) => {}
                ClassifiedEntry::Whiteout(WhiteoutKind::Target(target)) => {
                    whiteouts.insert(target.into());
                }
                ClassifiedEntry::VisibleAndWhiteout(kind) => {
                    if let WhiteoutKind::Target(target) = kind {
                        whiteouts.insert(target.into());
                    }
                    entries.insert(entry.name.as_slice().into(), child);
                }
            }
        }

        let result = (
            entries.get(component).copied(),
            whiteouts.contains(component),
        );
        self.mkparent_dir_cache
            .borrow_mut()
            .insert(dir_nid, CachedDirIndex { entries, whiteouts });

        Ok(result)
    }

    /// Resolves `path` strictly within this layer, mirroring containerd's
    /// `archive.mkparent` (`RootPath` + `Lstat`).
    pub(super) fn lookup_for_mkparent(
        &self,
        path: &[Vec<u8>],
        spec: WhiteoutSpec,
    ) -> Result<LayerPathLookup> {
        let root_nid = self.reader.superblock().root_nid();
        if path.is_empty() {
            return Ok(LayerPathLookup::Dir {
                nid: root_nid,
                resolved_path: Vec::new(),
            });
        }

        // Fast path: walk cached directory indexes directly when no symlink is hit.
        let mut dir_nid = root_nid;
        let mut saw_symlink = false;
        for component in path {
            let (found, whited_out) = self.lookup_cached_child(dir_nid, component, spec)?;
            match found {
                Some(CachedChild {
                    file_type: EROFS_FT_DIR,
                    nid,
                }) => dir_nid = nid,
                Some(CachedChild {
                    file_type: EROFS_FT_SYMLINK,
                    ..
                }) => {
                    saw_symlink = true;
                    break;
                }
                Some(_) => return Ok(LayerPathLookup::NonDir),
                None => {
                    return Ok(if self.has_effective_whiteout(whited_out) {
                        LayerPathLookup::NonDir
                    } else {
                        LayerPathLookup::NotFound
                    });
                }
            }
        }

        if !saw_symlink {
            return Ok(LayerPathLookup::Dir {
                nid: dir_nid,
                resolved_path: path.to_vec(),
            });
        }

        let mut joined = Vec::new();
        for component in path {
            joined.push(b'/');
            joined.extend_from_slice(component);
        }

        let Some(final_path) = resolve_root_path(&joined, |cleaned| {
            let comps = split_components(cleaned);
            Ok(match self.lstat_in_layer(&comps, spec)? {
                LayerLstat::NotFound | LayerLstat::Dir(_) | LayerLstat::NonDir => {
                    RootPathLstat::Continue
                }
                LayerLstat::IntermediateNotDir => RootPathLstat::Stop,
                LayerLstat::Symlink(target) => RootPathLstat::Symlink(target),
            })
        })?
        else {
            return Ok(LayerPathLookup::NonDir);
        };

        let comps = split_components(&final_path);
        match self.lstat_in_layer(&comps, spec)? {
            LayerLstat::Dir(nid) => Ok(LayerPathLookup::Dir {
                nid,
                resolved_path: comps.into_iter().map(Vec::from).collect(),
            }),
            LayerLstat::NotFound => Ok(LayerPathLookup::NotFound),
            LayerLstat::IntermediateNotDir | LayerLstat::Symlink(_) | LayerLstat::NonDir => {
                Ok(LayerPathLookup::NonDir)
            }
        }
    }

    fn has_effective_whiteout(&self, whited_out: bool) -> bool {
        whited_out && self.layer_id > 0
    }

    fn lstat_in_layer(&self, comps: &[&[u8]], spec: WhiteoutSpec) -> Result<LayerLstat> {
        let mut dir_nid = self.reader.superblock().root_nid();
        if comps.is_empty() {
            return Ok(LayerLstat::Dir(dir_nid));
        }

        for (idx, component) in comps.iter().enumerate() {
            let (found, whited_out) = self.lookup_cached_child(dir_nid, component, spec)?;
            let is_last = idx + 1 == comps.len();

            let Some(child) = found else {
                return Ok(if self.has_effective_whiteout(whited_out) {
                    if is_last {
                        LayerLstat::NonDir
                    } else {
                        LayerLstat::IntermediateNotDir
                    }
                } else {
                    LayerLstat::NotFound
                });
            };

            if is_last {
                return Ok(match child.file_type {
                    EROFS_FT_DIR => LayerLstat::Dir(child.nid),
                    EROFS_FT_SYMLINK => {
                        let inode = self.read_inode(child.nid)?;
                        LayerLstat::Symlink(self.reader.read_symlink(child.nid, &inode)?)
                    }
                    _ => LayerLstat::NonDir,
                });
            }

            if child.file_type != EROFS_FT_DIR {
                return Ok(LayerLstat::IntermediateNotDir);
            }

            dir_nid = child.nid;
        }

        Ok(LayerLstat::Dir(dir_nid))
    }
}

/// Accumulated directory entries across stacked layers in lower..upper order,
/// applying OCI whiteout, opaque, shadowing, and directory-merging semantics.
#[derive(Default)]
pub(super) struct MergedDir {
    entries: BTreeMap<Vec<u8>, LayerStack>,
}

impl MergedDir {
    /// Applies one layer's directory entries onto the accumulated directory.
    pub(super) fn apply_layer(
        &mut self,
        layer: &MergeLayer,
        layer_index: usize,
        dir_nid: u64,
        spec: WhiteoutSpec,
        overlay_whiteouts: bool,
        is_root: bool,
    ) -> Result<()> {
        let raw_entries = layer.read_dir_entries(dir_nid)?;
        let mut opaque = false;
        let mut whited_out: HashSet<Vec<u8>> = HashSet::new();
        let mut regular = Vec::with_capacity(raw_entries.len());

        for entry in raw_entries {
            match layer.classify_dir_entry(&entry, spec, overlay_whiteouts)? {
                ClassifiedEntry::Skip => continue,
                ClassifiedEntry::Visible => regular.push(entry),
                ClassifiedEntry::Whiteout(WhiteoutKind::Opaque) => opaque = true,
                ClassifiedEntry::Whiteout(WhiteoutKind::Target(target)) => {
                    whited_out.insert(target.to_vec());
                }
                ClassifiedEntry::VisibleAndWhiteout(kind) => {
                    match kind {
                        WhiteoutKind::Opaque => opaque = true,
                        WhiteoutKind::Target(target) => {
                            whited_out.insert(target.to_vec());
                        }
                    }
                    regular.push(entry);
                }
            }
        }
        // Linux OverlayFS ignores `trusted.overlay.opaque` on the layer root
        // directory, so a root-level `.wh..wh..opq` hides itself without
        // clearing lower root entries.
        self.apply_partitioned(
            layer_index,
            opaque && !is_root,
            &whited_out,
            regular,
            Some(layer),
        )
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

        // Under containerd's overlayfs Apply, a same-layer `.wh.<dir>` followed
        // by an explicit `<dir>/` removes the whiteout and runs `mkdir` without
        // `trusted.overlay.opaque`, so lower children still merge unless `<dir>/`
        // itself carries `.wh..wh..opq`.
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
            let item = LayerInode {
                layer_index,
                nid: entry.nid,
            };

            match self.entries.get_mut(&entry.name) {
                Some(existing) if is_dir && existing.is_dir => {
                    existing.entries.push(item);
                }
                _ => {
                    self.entries.insert(
                        entry.name,
                        LayerStack {
                            entries: vec![item],
                            is_dir,
                        },
                    );
                }
            }
        }

        Ok(())
    }

    /// Consumes the merged directory and returns its sorted child map.
    pub(super) fn into_entries(self) -> BTreeMap<Vec<u8>, LayerStack> {
        self.entries
    }

    #[cfg(test)]
    fn apply_raw(&mut self, entries: Vec<RawDirEntry>, layer_index: usize, spec: WhiteoutSpec) {
        let mut opaque = false;
        let mut whited_out: HashSet<Vec<u8>> = HashSet::new();
        let mut regular = Vec::with_capacity(entries.len());

        for entry in entries {
            if entry.is_dot() {
                continue;
            }

            if entry.file_type == EROFS_FT_DIR {
                regular.push(entry);
                continue;
            }

            match spec.whiteout_kind(&entry.name) {
                Some(WhiteoutKind::Opaque) => opaque = true,
                Some(WhiteoutKind::Target(target)) => {
                    whited_out.insert(target.to_vec());
                }
                None => regular.push(entry),
            }
        }

        self.apply_partitioned(layer_index, opaque, &whited_out, regular, None)
            .expect("infallible without layer lookup");
    }
}

#[cfg(test)]
mod tests {
    use nydus_format::erofs::EROFS_FT_REG_FILE;

    use super::super::tree::LayerInode;
    use super::*;

    const OPAQUE: &str = ".wh..wh..opq";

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

    fn merged_names(merged: &BTreeMap<Vec<u8>, LayerStack>) -> Vec<String> {
        merged
            .keys()
            .map(|k| String::from_utf8_lossy(k).into_owned())
            .collect()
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
            let mut dir = MergedDir::default();
            for (layer_index, layer) in layers.iter().enumerate() {
                dir.apply_raw(entries(layer), layer_index, WhiteoutSpec::Oci);
            }
            let merged = dir.into_entries();
            assert_eq!(merged_names(&merged), expected, "{case}");
        }
    }

    #[test]
    fn upper_whiteout_does_not_delete_same_layer_dotfile() {
        let mut dir = MergedDir::default();
        dir.apply_raw(
            entries(&[(".dotfile", EROFS_FT_REG_FILE)]),
            0,
            WhiteoutSpec::Oci,
        );
        dir.apply_raw(
            entries(&[
                (".dotfile", EROFS_FT_REG_FILE),
                (".wh..dotfile", EROFS_FT_REG_FILE),
            ]),
            1,
            WhiteoutSpec::Oci,
        );
        let merged = dir.into_entries();
        assert_eq!(merged_names(&merged), vec![".dotfile"]);
        assert_eq!(
            merged[b".dotfile".as_slice()].entries,
            vec![LayerInode {
                layer_index: 1,
                nid: 1
            }]
        );
    }

    #[test]
    fn directories_stack_variants_and_files_shadow() {
        let mut dir = MergedDir::default();
        dir.apply_raw(
            entries(&[("dir", EROFS_FT_DIR), ("file", EROFS_FT_REG_FILE)]),
            0,
            WhiteoutSpec::Oci,
        );
        dir.apply_raw(
            entries(&[("dir", EROFS_FT_DIR), ("file", EROFS_FT_REG_FILE)]),
            1,
            WhiteoutSpec::Oci,
        );
        let merged = dir.into_entries();
        let d = &merged[b"dir".as_slice()];
        assert!(d.is_dir);
        assert_eq!(
            d.entries,
            vec![
                LayerInode {
                    layer_index: 0,
                    nid: 1
                },
                LayerInode {
                    layer_index: 1,
                    nid: 1
                },
            ]
        );
        let file = &merged[b"file".as_slice()];
        assert_eq!(
            file.entries,
            vec![LayerInode {
                layer_index: 1,
                nid: 2
            }]
        );
    }

    #[test]
    fn upper_file_replaces_lower_directory() {
        let mut dir = MergedDir::default();
        dir.apply_raw(entries(&[("path", EROFS_FT_DIR)]), 0, WhiteoutSpec::Oci);
        dir.apply_raw(
            entries(&[("path", EROFS_FT_REG_FILE)]),
            1,
            WhiteoutSpec::Oci,
        );
        let merged = dir.into_entries();
        let node = &merged[b"path".as_slice()];
        assert!(!node.is_dir);
        assert_eq!(
            node.entries,
            vec![LayerInode {
                layer_index: 1,
                nid: 1
            }]
        );
    }
}
