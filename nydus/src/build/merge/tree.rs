//! Lazy k-way merged tree (`MergedNode`) implementing `TreeNode` for streaming
//! bootstrap flattening, including overlayfs attribute/xattr/ACL/setgid
//! inheritance resolution.

use std::rc::Rc;

use nydus_core::build::inode::{InodeData, NamedChildren, NodeAttrs, TreeNode};
use nydus_error::{Error, Result};
use nydus_format::erofs::{
    ErofsInode, XattrEntry, EROFS_FT_BLKDEV, EROFS_FT_CHRDEV, EROFS_FT_FIFO, EROFS_FT_REG_FILE,
    EROFS_FT_SOCK, EROFS_FT_SYMLINK, EROFS_INODE_CHUNK_BASED, EROFS_INODE_COMPRESSED_FULL,
    EROFS_XATTR_INDEX_POSIX_ACL_ACCESS, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT,
    EROFS_XATTR_INDEX_TRUSTED, NYDUS_ACL_ACCESS_BIT, NYDUS_ACL_DEFAULT_BIT,
    NYDUS_XATTR_MERGE_ACL_CLEAR, NYDUS_XATTR_MERGE_DIR_IMPLICIT, NYDUS_XATTR_MERGE_DIR_PROMOTED,
    NYDUS_XATTR_MERGE_GID_INHERIT, NYDUS_XATTR_MERGE_LINK_ORIGIN, NYDUS_XATTR_MERGE_TAR_ORDER,
    NYDUS_XATTR_MERGE_UID_INHERIT,
};

use super::layer::{
    LayerPathLookup, MergeLayer, MergeLinkId, MergedDir, MkparentCopyUp, WhiteoutSpec,
};
use crate::build::acl::{
    acl_inherited_mask, apply_inherited_acls, chmod_access_acl_in_xattrs, find_acl,
};
use crate::build::path::split_components;

/// One `(layer_index, nid)` entry in a [`LayerStack`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct LayerInode {
    pub(super) layer_index: usize,
    pub(super) nid: u64,
}

/// Stacked `(layer, nid)` entries for one merged path, in lower..upper order.
/// Directories keep every stacked directory variant; non-directories keep only
/// the topmost variant.
pub(super) struct LayerStack {
    pub(super) entries: Vec<LayerInode>,
    pub(super) is_dir: bool,
}

impl LayerStack {
    fn top(&self) -> LayerInode {
        *self
            .entries
            .last()
            .expect("a merged path always has at least one variant")
    }
}

/// One point in a directory's inheritable attribute timeline (`setgid` group
/// and POSIX default ACL), ordered by `(layer_index, tar_order)`.
#[derive(Clone, Debug)]
struct DirInheritancePoint {
    layer_index: usize,
    tar_order: Option<u32>,
    setgid_gid: Option<u32>,
    default_acl: Option<Vec<u8>>,
}

/// Shared timeline of inheritable attributes on a merged parent directory.
#[derive(Clone, Default)]
struct DirInheritanceTimeline(Rc<[DirInheritancePoint]>);

impl DirInheritanceTimeline {
    fn from_points(points: Vec<DirInheritancePoint>) -> Self {
        Self(Rc::from(points))
    }

    fn at(&self, layer_index: usize, tar_order: Option<u32>) -> Option<&DirInheritancePoint> {
        self.0.iter().rev().find(|point| {
            point.layer_index < layer_index
                || (point.layer_index == layer_index
                    && match (point.tar_order, tar_order) {
                        (Some(parent_order), Some(child_order)) => parent_order <= child_order,
                        _ => true,
                    })
        })
    }

    fn setgid_gid_at(&self, layer_index: usize, tar_order: Option<u32>) -> Option<u32> {
        self.at(layer_index, tar_order)
            .and_then(|point| point.setgid_gid)
    }

    fn default_acl_at(&self, layer_index: usize, tar_order: Option<u32>) -> Option<&[u8]> {
        self.at(layer_index, tar_order)
            .and_then(|point| point.default_acl.as_deref())
    }
}

/// Per-layer internal merge hints decoded in a single pass from `trusted.nydus.merge.*`.
#[derive(Default)]
struct MergeXattrHints {
    tar_order: Option<u32>,
    is_implicit: bool,
    promoted_order: Option<u32>,
    acl_clear: u8,
    inherit_uid: bool,
    inherit_gid: bool,
    link_origin: Option<Vec<u8>>,
}

impl MergeXattrHints {
    fn from_xattrs(xattrs: &[XattrEntry]) -> Self {
        let mut hints = Self::default();
        for entry in xattrs {
            let Some(key) = entry.nydus_key() else {
                continue;
            };
            match key {
                NYDUS_XATTR_MERGE_TAR_ORDER => {
                    hints.tar_order = entry.nydus_merge_tar_order();
                }
                NYDUS_XATTR_MERGE_DIR_IMPLICIT => {
                    hints.is_implicit = true;
                }
                NYDUS_XATTR_MERGE_DIR_PROMOTED => {
                    hints.promoted_order = entry.nydus_merge_dir_promoted_order();
                }
                NYDUS_XATTR_MERGE_ACL_CLEAR => {
                    if let Some(mask) = entry.nydus_merge_acl_clear_mask() {
                        hints.acl_clear = mask;
                    }
                }
                NYDUS_XATTR_MERGE_UID_INHERIT => {
                    hints.inherit_uid = true;
                }
                NYDUS_XATTR_MERGE_GID_INHERIT => {
                    hints.inherit_gid = true;
                }
                NYDUS_XATTR_MERGE_LINK_ORIGIN => {
                    hints.link_origin = Some(entry.value.clone());
                }
                _ => {}
            }
        }
        hints
    }
}

/// Working state folded across stacked directory variants in [`MergedNode::resolve_dir_attrs`].
struct DirAttrState<'a> {
    mode: u16,
    uid: u32,
    gid: u32,
    xattrs: Vec<XattrEntry>,
    timeline: Vec<DirInheritancePoint>,
    explicit_inode: Option<(&'a MergeLayer, ErofsInode<'a>)>,
    first_implicit_inode: Option<(&'a MergeLayer, ErofsInode<'a>)>,
    has_copy_up: bool,
}

impl Default for DirAttrState<'_> {
    fn default() -> Self {
        Self {
            mode: 0o040755,
            uid: 0,
            gid: 0,
            xattrs: Vec::new(),
            timeline: Vec::new(),
            explicit_inode: None,
            first_implicit_inode: None,
            has_copy_up: false,
        }
    }
}

/// Lazily expanded node of the merged tree. Children are produced on demand
/// during flattening, so peak memory stays bounded to one directory's entries
/// plus the DFS path.
pub(super) struct MergedNode<'a> {
    layers: &'a [MergeLayer],
    whiteout_spec: WhiteoutSpec,
    /// Path components from root for directories in multi-layer merges.
    path: Vec<Vec<u8>>,
    stack: LayerStack,
    parent_inheritance: DirInheritanceTimeline,
    resolved_inheritance: Option<DirInheritanceTimeline>,
    /// True when rewriting an already-merged bootstrap (`nydus optimize`),
    /// preserving final directory xattrs without re-running inheritance.
    preserve_merged_attrs: bool,
}

impl<'a> MergedNode<'a> {
    /// Creates the root node for a multi-layer merge.
    pub(super) fn root(layers: &'a [MergeLayer], whiteout_spec: WhiteoutSpec) -> Self {
        Self::root_with_mode(layers, whiteout_spec, false)
    }

    /// Creates the root node for rewriting an already-merged bootstrap.
    pub(super) fn root_for_rewrite(layers: &'a [MergeLayer]) -> Self {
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
            stack: LayerStack {
                entries: layers
                    .iter()
                    .enumerate()
                    .map(|(layer_index, layer)| LayerInode {
                        layer_index,
                        nid: layer.reader.superblock().root_nid(),
                    })
                    .collect(),
                is_dir: true,
            },
            parent_inheritance: DirInheritanceTimeline::default(),
            resolved_inheritance: None,
            preserve_merged_attrs,
        }
    }

    fn top_layer_and_nid(&self) -> (&'a MergeLayer, u64) {
        let top = self.stack.top();
        (&self.layers[top.layer_index], top.nid)
    }

    /// Strips POSIX ACLs synthesized during single-layer tar build so multi-layer
    /// merge recomputes inheritance against the full stack.
    fn strip_inherited_acls(xattrs: &mut Vec<XattrEntry>) {
        let inherited = acl_inherited_mask(xattrs);
        if inherited == 0 {
            return;
        }
        xattrs.retain(|entry| {
            let drop_access = inherited & NYDUS_ACL_ACCESS_BIT != 0
                && entry.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_ACCESS);
            let drop_default = inherited & NYDUS_ACL_DEFAULT_BIT != 0
                && entry.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT);
            !(drop_access || drop_default)
        });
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
    /// if the path resolves to a directory.
    fn find_dir_at_layer(
        &self,
        comps: &[Vec<u8>],
        max_layer: usize,
    ) -> Result<Option<MergedNode<'a>>> {
        let mut current = MergedNode::root(&self.layers[..=max_layer], self.whiteout_spec);
        for component in comps {
            let Some(children) = current.children(&mut ())? else {
                return Ok(None);
            };
            let Some((_, next)) = children.into_iter().find(|(name, _)| name == component) else {
                return Ok(None);
            };
            if !next.stack.is_dir {
                return Ok(None);
            }
            current = next;
        }
        Ok(Some(current))
    }

    /// Resolves the active inheritance point of `origin_comps` at `(target_layer, target_order)`
    /// for cross-directory hardlinks carrying `trusted.nydus.merge.link.origin`.
    fn resolve_origin_inheritance(
        &self,
        origin_comps: &[Vec<u8>],
        target_layer: usize,
        target_order: Option<u32>,
    ) -> Result<Option<DirInheritancePoint>> {
        if let Some(mut dir) = self.find_dir_at_layer(origin_comps, target_layer)? {
            dir.resolve_dir_attrs()?;
            return Ok(dir
                .resolved_inheritance
                .as_ref()
                .and_then(|timeline| timeline.at(target_layer, target_order).cloned()));
        }
        if target_layer > 0 {
            if let Some(mut lower) = self.find_dir_at_layer(origin_comps, target_layer - 1)? {
                lower.resolve_dir_attrs()?;
                return Ok(lower
                    .resolved_inheritance
                    .as_ref()
                    .and_then(|timeline| timeline.at(target_layer - 1, None).cloned()));
            }
        }
        Ok(None)
    }

    /// Overlays `header_xattrs` onto copied-up `base_xattrs` (dropping `trusted.*`
    /// and any ACL cleared by `acl_clear`) and applies `posix_acl_chmod`.
    fn overlay_xattrs_with_chmod(
        base_xattrs: Vec<XattrEntry>,
        header_xattrs: Vec<XattrEntry>,
        acl_clear: u8,
        mode: u16,
    ) -> Vec<XattrEntry> {
        let mut merged: Vec<XattrEntry> = base_xattrs
            .into_iter()
            .filter(|entry| {
                let drop = entry.is_nydus_merge_internal()
                    || entry.name_index == EROFS_XATTR_INDEX_TRUSTED
                    || (acl_clear & NYDUS_ACL_ACCESS_BIT != 0
                        && entry.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_ACCESS))
                    || (acl_clear & NYDUS_ACL_DEFAULT_BIT != 0
                        && entry.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT));
                !drop
            })
            .collect();
        for entry in header_xattrs {
            merged.retain(|e| (e.name_index, &e.suffix) != (entry.name_index, &entry.suffix));
            merged.push(entry);
        }
        chmod_access_acl_in_xattrs(&mut merged, mode);
        merged
    }

    /// Mirrors containerd's `archive.mkparent` lookup across physical parent
    /// layers `0..before_layer` (highest to lowest) to copy up mode, uid, gid,
    /// and non-`trusted.*` xattrs without resurrecting lower children.
    fn mkparent_copy_up(
        &self,
        path: &[Vec<u8>],
        before_layer: usize,
    ) -> Result<Option<MkparentCopyUp>> {
        if path.is_empty() || before_layer == 0 {
            return Ok(None);
        }
        for layer_index in (0..before_layer).rev() {
            match self.layers[layer_index].lookup_for_mkparent(path, self.whiteout_spec)? {
                LayerPathLookup::NotFound => continue,
                LayerPathLookup::NonDir => return Ok(None),
                LayerPathLookup::Dir { nid, resolved_path } => {
                    if !resolved_path.is_empty() {
                        if let Some(mut dir) =
                            self.find_dir_at_layer(&resolved_path, layer_index)?
                        {
                            let attrs = dir.resolve_dir_attrs()?;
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
                    let (_, inode, xattrs) = self.read_variant(layer_index, nid)?;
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
        state: &mut DirAttrState<'a>,
        layer_index: usize,
        tar_order: Option<u32>,
    ) {
        let Some(parent_default_acl) = self
            .parent_inheritance
            .default_acl_at(layer_index, tar_order)
        else {
            return;
        };
        let had_default = find_acl(&state.xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT).is_some();
        apply_inherited_acls(&mut state.xattrs, parent_default_acl, state.mode, true, 0);
        if !had_default {
            let setgid_gid = state.timeline.last().and_then(|point| point.setgid_gid);
            state.timeline.push(DirInheritancePoint {
                layer_index,
                tar_order,
                setgid_gid,
                default_acl: Some(parent_default_acl.to_vec()),
            });
        }
    }

    /// Initializes `state` from the lowest visible directory variant, running
    /// `mkparent_copy_up` when an implicit or promoted directory starts above layer 0.
    fn init_from_first_variant(
        &self,
        state: &mut DirAttrState<'a>,
        creating_layer: usize,
        creating_order: Option<u32>,
        inode: &ErofsInode<'a>,
        hints: &MergeXattrHints,
    ) -> Result<()> {
        state.mode = inode.mode();
        state.uid = inode.uid();
        state.gid = inode.gid();
        if creating_layer == 0 || (!hints.is_implicit && hints.promoted_order.is_none()) {
            return Ok(());
        }
        let Some(copy_up) = self.mkparent_copy_up(&self.path, creating_layer)? else {
            return Ok(());
        };
        state.mode = copy_up.mode;
        state.uid = copy_up.uid;
        state.gid = copy_up.gid;
        state.xattrs = copy_up.xattrs;
        state.has_copy_up = true;
        let default_acl =
            find_acl(&state.xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT).map(Vec::from);
        if (copy_up.mode & 0o2000 != 0) || default_acl.is_some() {
            state.timeline.push(DirInheritancePoint {
                layer_index: creating_layer,
                tar_order: creating_order,
                setgid_gid: (copy_up.mode & 0o2000 != 0).then_some(copy_up.gid),
                default_acl,
            });
        }
        Ok(())
    }

    /// Applies an implicit upper directory variant (created by `mkparent`).
    fn apply_implicit_dir(
        &self,
        state: &mut DirAttrState<'a>,
        is_first: bool,
        layer_index: usize,
        creating_order: Option<u32>,
        tar_order: Option<u32>,
        inode: ErofsInode<'a>,
    ) {
        if is_first && !state.has_copy_up && state.gid == 0 {
            if let Some(inherited_gid) = self
                .parent_inheritance
                .setgid_gid_at(layer_index, creating_order)
            {
                state.gid = inherited_gid;
            }
        }
        self.inherit_parent_default_acl(state, layer_index, tar_order);
        if state.first_implicit_inode.is_none() {
            state.first_implicit_inode = Some((&self.layers[layer_index], inode));
        }
    }

    /// Applies an explicit (or promoted explicit) directory header onto `state`.
    fn apply_explicit_dir(
        &self,
        state: &mut DirAttrState<'a>,
        is_first: bool,
        layer_index: usize,
        inode: ErofsInode<'a>,
        header_xattrs: Vec<XattrEntry>,
        hints: &MergeXattrHints,
    ) {
        state.mode = inode.mode();
        let mkdir_order = hints.promoted_order.or(hints.tar_order);
        let promoted_over_lower =
            hints.promoted_order.is_some() && (!is_first || state.has_copy_up);

        if promoted_over_lower {
            self.inherit_parent_default_acl(state, layer_index, mkdir_order);
            let base = std::mem::take(&mut state.xattrs);
            state.xattrs =
                Self::overlay_xattrs_with_chmod(base, header_xattrs, hints.acl_clear, state.mode);
        } else {
            state.xattrs = header_xattrs;
            if let Some(parent_default_acl) = self
                .parent_inheritance
                .default_acl_at(layer_index, mkdir_order)
            {
                if hints.promoted_order.is_some() {
                    state.timeline.push(DirInheritancePoint {
                        layer_index,
                        tar_order: mkdir_order,
                        setgid_gid: None,
                        default_acl: Some(parent_default_acl.to_vec()),
                    });
                }
                apply_inherited_acls(
                    &mut state.xattrs,
                    parent_default_acl,
                    state.mode,
                    true,
                    hints.acl_clear,
                );
            }
            chmod_access_acl_in_xattrs(&mut state.xattrs, state.mode);
        }

        if !(hints.inherit_uid && promoted_over_lower) {
            state.uid = inode.uid();
        }
        state.gid = if hints.inherit_gid {
            if promoted_over_lower {
                state.gid
            } else {
                self.parent_inheritance
                    .setgid_gid_at(layer_index, mkdir_order)
                    .unwrap_or(inode.gid())
            }
        } else {
            inode.gid()
        };

        let default_acl =
            find_acl(&state.xattrs, EROFS_XATTR_INDEX_POSIX_ACL_DEFAULT).map(Vec::from);
        state.timeline.push(DirInheritancePoint {
            layer_index,
            tar_order: hints.tar_order,
            setgid_gid: (state.mode & 0o2000 != 0).then_some(state.gid),
            default_acl,
        });
        state.explicit_inode = Some((&self.layers[layer_index], inode));
    }

    fn resolve_dir_attrs(&mut self) -> Result<NodeAttrs> {
        if self.preserve_merged_attrs {
            let top = self.stack.top();
            let (layer, inode, mut xattrs) = self.read_variant_raw(top.layer_index, top.nid)?;
            xattrs.retain(|entry| !entry.is_nydus_merge_internal());
            self.resolved_inheritance = Some(DirInheritanceTimeline::default());
            return Ok(node_attrs_from_inode(
                layer,
                &inode,
                inode.mode(),
                inode.uid(),
                inode.gid(),
                xattrs,
            ));
        }

        let mut state = DirAttrState::default();
        let mut creating_order = None;
        for (pos, &entry) in self.stack.entries.iter().enumerate() {
            let is_first = pos == 0;
            let (_, inode, mut xattrs) = self.read_variant(entry.layer_index, entry.nid)?;
            let hints = MergeXattrHints::from_xattrs(&xattrs);
            if is_first {
                creating_order = hints.promoted_order.or(hints.tar_order);
                self.init_from_first_variant(
                    &mut state,
                    entry.layer_index,
                    creating_order,
                    &inode,
                    &hints,
                )?;
            }
            if hints.is_implicit {
                self.apply_implicit_dir(
                    &mut state,
                    is_first,
                    entry.layer_index,
                    creating_order,
                    hints.tar_order,
                    inode,
                );
            } else {
                xattrs.retain(|e| !e.is_nydus_merge_internal());
                self.apply_explicit_dir(
                    &mut state,
                    is_first,
                    entry.layer_index,
                    inode,
                    xattrs,
                    &hints,
                );
            }
        }

        let (layer, inode) = state
            .explicit_inode
            .or(state.first_implicit_inode)
            .expect("a non-empty directory stack always resolves an inode");
        self.resolved_inheritance = Some(DirInheritanceTimeline::from_points(state.timeline));
        state
            .xattrs
            .retain(|entry| !entry.is_nydus_merge_internal());
        XattrEntry::sort(&mut state.xattrs);

        Ok(node_attrs_from_inode(
            layer,
            &inode,
            state.mode,
            state.uid,
            state.gid,
            state.xattrs,
        ))
    }

    fn resolve_non_dir_attrs(&self) -> Result<NodeAttrs> {
        let top = self.stack.top();
        let (layer, inode, mut xattrs) = self.read_variant_raw(top.layer_index, top.nid)?;
        let mode = inode.mode();
        let is_symlink = inode.file_type() == EROFS_FT_SYMLINK;
        let hints = MergeXattrHints::from_xattrs(&xattrs);
        let clear_access = hints.acl_clear & NYDUS_ACL_ACCESS_BIT != 0;
        let mut gid = inode.gid();

        if top.layer_index == 0 {
            if !is_symlink {
                if clear_access {
                    xattrs.retain(|e| !e.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_ACCESS));
                } else {
                    chmod_access_acl_in_xattrs(&mut xattrs, mode);
                }
            }
        } else {
            Self::strip_inherited_acls(&mut xattrs);
            let needs_access_acl = !is_symlink
                && !clear_access
                && find_acl(&xattrs, EROFS_XATTR_INDEX_POSIX_ACL_ACCESS).is_none();
            let parent_point = if hints.inherit_gid || needs_access_acl {
                if let Some(origin) = hints.link_origin {
                    let comps: Vec<Vec<u8>> = split_components(&origin)
                        .into_iter()
                        .map(Vec::from)
                        .collect();
                    self.resolve_origin_inheritance(&comps, top.layer_index, hints.tar_order)?
                } else {
                    self.parent_inheritance
                        .at(top.layer_index, hints.tar_order)
                        .cloned()
                }
            } else {
                None
            };

            if hints.inherit_gid {
                if let Some(inherited_gid) = parent_point.as_ref().and_then(|p| p.setgid_gid) {
                    gid = inherited_gid;
                }
            }
            if !is_symlink {
                if clear_access {
                    xattrs.retain(|e| !e.is_posix_acl(EROFS_XATTR_INDEX_POSIX_ACL_ACCESS));
                } else if needs_access_acl {
                    if let Some(default_acl) =
                        parent_point.as_ref().and_then(|p| p.default_acl.as_deref())
                    {
                        apply_inherited_acls(&mut xattrs, default_acl, mode, false, 0);
                    }
                } else {
                    chmod_access_acl_in_xattrs(&mut xattrs, mode);
                }
            }
        }

        xattrs.retain(|entry| !entry.is_nydus_merge_internal());
        XattrEntry::sort(&mut xattrs);
        Ok(node_attrs_from_inode(
            layer,
            &inode,
            mode,
            inode.uid(),
            gid,
            xattrs,
        ))
    }
}

fn node_attrs_from_inode(
    layer: &MergeLayer,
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
        mtime: inode.mtime(layer.epoch),
        mtime_nsec: inode.mtime_nsec(layer.fixed_nsec),
        nlink: inode.nlink(),
        xattrs,
    }
}

impl TreeNode<()> for MergedNode<'_> {
    type LinkKey = MergeLinkId;

    fn attrs(&mut self) -> Result<NodeAttrs> {
        if self.stack.is_dir {
            self.resolve_dir_attrs()
        } else {
            self.resolve_non_dir_attrs()
        }
    }

    fn link_key(&mut self) -> Result<Option<MergeLinkId>> {
        if self.stack.is_dir {
            return Ok(None);
        }
        let (layer, nid) = self.top_layer_and_nid();
        let inode = layer.read_inode(nid)?;
        Ok((inode.nlink() > 1).then_some(MergeLinkId {
            layer_id: layer.layer_id,
            nid,
        }))
    }

    fn children(&mut self, _ctx: &mut ()) -> Result<Option<NamedChildren<Self>>> {
        if !self.stack.is_dir {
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
        let is_root = self.path.is_empty();
        let mut merged = MergedDir::default();
        for &entry in &self.stack.entries {
            let layer = &self.layers[entry.layer_index];
            merged.apply_layer(
                layer,
                entry.layer_index,
                entry.nid,
                self.whiteout_spec,
                overlay_whiteouts,
                is_root,
            )?;
        }
        Ok(Some(
            merged
                .into_entries()
                .into_iter()
                .map(|(name, stack)| {
                    let child_path = if stack.is_dir && self.layers.len() > 1 {
                        let mut path = Vec::with_capacity(self.path.len() + 1);
                        path.extend_from_slice(&self.path);
                        path.push(name.clone());
                        path
                    } else {
                        Vec::new()
                    };
                    (
                        name,
                        MergedNode {
                            layers: self.layers,
                            whiteout_spec: self.whiteout_spec,
                            path: child_path,
                            stack,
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
        let (layer, nid) = self.top_layer_and_nid();
        let inode = layer.read_inode(nid)?;
        Ok(match inode.file_type() {
            EROFS_FT_REG_FILE if inode.data_layout() == EROFS_INODE_COMPRESSED_FULL => {
                let relocation = layer.z_relocation.as_ref().ok_or_else(|| {
                    Error::InvalidImage(
                        "compressed inode in a layer without a z_erofs device".to_string(),
                    )
                })?;
                let tail = layer.reader.read_z_inode_tail(nid, &inode)?;
                InodeData::ZFile {
                    tail: relocation.relocate_tail(tail, inode.size())?,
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
                    .map(|index| layer.remap_chunk_addr(index))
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
