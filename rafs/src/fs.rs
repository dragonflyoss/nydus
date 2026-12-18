// Copyright 2020 Ant Group. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0
//
// A container image Registry Acceleration File System.

//! The Rafs API layer to glue fuse, storage backend and filesystem metadata together.
//!
//! This module is core to glue fuse, filesystem format and storage backend. The main API provided
//! by this module is the [Rafs](struct.Rafs.html) structures, which implements the
//! `fuse_backend_rs::FileSystem` trait, so an instance of [Rafs] could be registered to a fuse
//! backend server. A [Rafs] instance receives fuse requests from a fuse backend server, parsing
//! the request and filesystem metadata, and eventually ask the storage backend to fetch requested
//! data. There are also [FsPrefetchControl](struct.FsPrefetchControl.html) and
//! [RafsConfig](struct.RafsConfig.html) to configure an [Rafs] instance.

use std::any::Any;
use std::cmp;
use std::ffi::{CStr, OsStr, OsString};
use std::io::Result;
use std::ops::Deref;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use fuse_backend_rs::abi::fuse_abi::Attr;
use fuse_backend_rs::abi::fuse_abi::{stat64, statvfs64};
use fuse_backend_rs::api::filesystem::*;
use fuse_backend_rs::api::BackendFileSystem;
use nix::unistd::{getegid, geteuid};

use nydus_api::ConfigV2;
use nydus_storage::device::{BlobDevice, BlobIoVec, BlobPrefetchRequest};
use nydus_storage::{RAFS_DEFAULT_CHUNK_SIZE, RAFS_MAX_CHUNK_SIZE};
use nydus_utils::{
    div_round_up,
    metrics::{self, FopRecorder, StatsFop::*},
};

use crate::metadata::{
    Inode, RafsInode, RafsInodeWalkAction, RafsSuper, RafsSuperMeta, DOT, DOTDOT,
};
use crate::prefetch::BlobPrefetcher;
use crate::{RafsError, RafsIoReader, RafsResult};

/// Type of RAFS fuse handle.
pub type Handle = u64;

/// Rafs default attribute timeout value.
pub const RAFS_DEFAULT_ATTR_TIMEOUT: u64 = 1 << 32;
/// Rafs default entry timeout value.
pub const RAFS_DEFAULT_ENTRY_TIMEOUT: u64 = RAFS_DEFAULT_ATTR_TIMEOUT;

/// The `d_type` of a readdir entry for an inode of `mode`: the `S_IFMT` bits shifted down, which
/// is how Linux numbers `DT_*`. Readers that trust `d_type` without an lstat fallback, such as
/// bun, would otherwise see every entry as `DT_UNKNOWN`.
fn dirent_type(mode: u32) -> u32 {
    crate::metadata::file_type_bits(mode) >> 12
}

/// Struct to glue fuse, storage backend and filesystem metadata together.
///
/// The [Rafs](struct.Rafs.html) structure implements the `fuse_backend_rs::FileSystem` trait,
/// so an instance of [Rafs] could be registered to a fuse backend server. A [Rafs] instance
/// receives fuse requests from a fuse backend server, parsing the request and filesystem metadata,
/// and eventually ask the storage backend to fetch requested data.
pub struct Rafs {
    id: String,
    device: BlobDevice,
    ios: Arc<metrics::FsIoStats>,
    sb: Arc<RafsSuper>,

    initialized: bool,
    digest_validate: bool,
    fs_prefetch: bool,
    prefetch_all: bool,
    xattr_enabled: bool,
    user_io_batch_size: u32,
    prefetch_batch_size: u64,

    // Streaming blob prefetcher for Dragonfly proxy optimization
    blob_prefetcher: Option<Arc<BlobPrefetcher>>,
    stream_prefetch: bool,
    // Set by the first `stop_prefetch()`: `BlobCache::stop_prefetch` pairs with each
    // `start_prefetch`, so stopping twice would release another mount's prefetch.
    prefetch_stopped: AtomicBool,
    prefetch_threads: usize,
    prefetch_bandwidth_limit: u32,

    // static inode attributes
    i_uid: u32,
    i_gid: u32,
    i_time: u64,
}

impl Rafs {
    /// Create a new instance of `Rafs`.
    pub fn new(
        cfg: &Arc<ConfigV2>,
        mountpoint: &str,
        metadata_path: &Path,
    ) -> RafsResult<(Self, RafsIoReader)> {
        // Assume all meta/data blobs are accessible, otherwise it will always cause IO errors.
        cfg.internal.set_blob_accessible(true);

        let cache_cfg = cfg.get_cache_config().map_err(RafsError::LoadConfig)?;
        let rafs_cfg = cfg.get_rafs_config().map_err(RafsError::LoadConfig)?;
        let (sb, reader) = RafsSuper::load_from_file(metadata_path, cfg.clone(), false)
            .map_err(RafsError::FillSuperBlock)?;
        let blob_infos = sb.superblock.get_blob_infos();
        let device =
            BlobDevice::new(cfg, &blob_infos, mountpoint).map_err(RafsError::CreateDevice)?;

        if cfg.is_chunk_validation_enabled() && sb.meta.has_inlined_chunk_digest() {
            sb.superblock.set_blob_device(device.clone());
        }

        let rafs = Rafs {
            id: mountpoint.to_string(),
            device,
            ios: metrics::FsIoStats::new(mountpoint),
            sb: Arc::new(sb),

            initialized: false,
            digest_validate: rafs_cfg.validate,
            fs_prefetch: rafs_cfg.prefetch.enable,
            user_io_batch_size: rafs_cfg.user_io_batch_size as u32,
            prefetch_batch_size: rafs_cfg.prefetch.batch_size as u64,
            prefetch_all: rafs_cfg.prefetch.prefetch_all,
            xattr_enabled: rafs_cfg.enable_xattr,

            blob_prefetcher: None,
            stream_prefetch: rafs_cfg.prefetch.stream_prefetch,
            prefetch_stopped: AtomicBool::new(false),
            prefetch_threads: rafs_cfg.prefetch.threads_count,
            prefetch_bandwidth_limit: rafs_cfg.prefetch.bandwidth_limit,

            i_uid: geteuid().into(),
            i_gid: getegid().into(),
            i_time: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        };

        // Rafs v6 does must store chunk info into local file cache. So blob cache is required
        if rafs.metadata().is_v6() {
            if cache_cfg.cache_type != "blobcache" && cache_cfg.cache_type != "filecache" {
                return Err(RafsError::Configure(
                    "Rafs v6 must have local blobcache configured".to_string(),
                ));
            }

            if rafs_cfg.validate {
                return Err(RafsError::Configure(
                    "Rafs v6 doesn't support integrity validation yet".to_string(),
                ));
            }
        }

        rafs.ios.toggle_files_recording(rafs_cfg.iostats_files);
        rafs.ios.toggle_access_pattern(rafs_cfg.access_pattern);
        rafs.ios
            .toggle_latest_read_files_recording(rafs_cfg.latest_read_files);

        Ok((rafs, reader))
    }

    /// Update storage backend for blobs.
    pub fn update(
        &self,
        r: &mut RafsIoReader,
        conf: &Arc<ConfigV2>,
        mountpoint: &str,
    ) -> RafsResult<()> {
        info!("update");
        if !self.initialized {
            warn!("Rafs is not yet initialized");
            return Err(RafsError::Uninitialized);
        }

        // TODO: seems no need to do self.sb.update()
        // step 1: update sb.
        // No lock is needed thanks to ArcSwap.
        self.sb.update(r).map_err(|e| {
            error!("update failed due to {:?}", e);
            e
        })?;
        info!("update sb is successful");

        // step 2: update device (only localfs is supported)
        let blob_infos = self.sb.superblock.get_blob_infos();
        self.device
            .update(
                conf,
                &blob_infos,
                self.fs_prefetch && !self.stream_prefetch,
                mountpoint,
            )
            .map_err(RafsError::SwapBackend)?;
        info!("update device is successful");

        Ok(())
    }

    /// Import an rafs bootstrap to initialize the filesystem instance.
    pub fn import(
        &mut self,
        r: RafsIoReader,
        prefetch_files: Option<Vec<PathBuf>>,
    ) -> RafsResult<()> {
        if self.initialized {
            return Err(RafsError::AlreadyMounted);
        }
        if self.fs_prefetch {
            if self.stream_prefetch {
                // When stream_prefetch is enabled, send rangeless GET requests to
                // the Dragonfly proxy to cache entire blobs. Skip fs prefetch as
                // the proxy will handle the caching.
                info!(
                    "stream_prefetch: enabled=true, threads={}, bandwidth={}",
                    self.prefetch_threads, self.prefetch_bandwidth_limit,
                );
                let caches = self.device.get_blobs();
                if !caches.is_empty() {
                    let prefetcher = BlobPrefetcher::new(
                        self.sb.clone(),
                        caches,
                        self.prefetch_threads,
                        self.prefetch_bandwidth_limit as u64,
                    );
                    match prefetcher.start() {
                        Ok(()) => {
                            info!("BlobPrefetcher started for streaming prefetch");
                            self.blob_prefetcher = Some(prefetcher);
                        }
                        Err(e) => error!("Failed to start BlobPrefetcher: {:?}", e),
                    }
                }
            } else {
                // Device should be ready before any prefetch.
                self.device.start_prefetch();
                self.prefetch(r, prefetch_files);
            }
        }

        self.initialized = true;

        Ok(())
    }

    /// Umount a mounted Rafs Fuse filesystem.
    pub fn destroy(&mut self) -> Result<()> {
        info!("Destroy rafs");

        if self.initialized {
            self.stop_prefetch();
            self.blob_prefetcher = None;

            Arc::get_mut(&mut self.sb)
                .expect("Superblock is no longer used")
                .destroy();
            self.device.close()?;
            self.initialized = false;
        }

        Ok(())
    }

    /// Stop the background prefetch `import()` started, streaming or filesystem.
    ///
    /// Unmounting must call this: queued prefetch work holds the instance's blob caches, so
    /// without it prefetch keeps reading into them after the unmount and `BLOB_FACTORY.gc()`
    /// can't release them. Only the first call stops anything.
    pub fn stop_prefetch(&self) {
        if !self.initialized
            || !self.fs_prefetch
            || self.prefetch_stopped.swap(true, Ordering::AcqRel)
        {
            return;
        }
        if self.stream_prefetch {
            if let Some(ref prefetcher) = self.blob_prefetcher {
                prefetcher.stop();
            }
        } else {
            self.device.stop_prefetch();
        }
    }

    /// Get id of the filesystem instance.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Get the cached file system super block metadata.
    pub fn metadata(&self) -> &RafsSuperMeta {
        &self.sb.meta
    }

    fn xattr_supported(&self) -> bool {
        self.xattr_enabled || self.sb.meta.has_xattr()
    }

    fn do_readdir(
        &self,
        ino: Inode,
        size: u32,
        offset: u64,
        add_entry: &mut dyn FnMut(DirEntry) -> Result<usize>,
    ) -> Result<()> {
        if size == 0 {
            return Ok(());
        }

        let parent = self.sb.get_inode(ino, self.digest_validate)?;
        if !parent.is_dir() {
            return Err(enotdir!());
        }

        let mut handler = |inode: Option<Arc<dyn RafsInode>>, name: OsString, ino, offset| {
            let mode = match inode {
                Some(inode) => Some(inode.get_attr().mode),
                None => self
                    .sb
                    .get_inode(ino, self.digest_validate)
                    .ok()
                    .map(|inode| inode.get_attr().mode),
            };
            match add_entry(DirEntry {
                ino,
                offset,
                type_: mode.map_or(0, dirent_type),
                name: name.as_os_str().as_bytes(),
            }) {
                Ok(0) => {
                    self.ios.new_file_counter(ino);
                    Ok(RafsInodeWalkAction::Break)
                }
                Ok(_) => {
                    self.ios.new_file_counter(ino);
                    Ok(RafsInodeWalkAction::Continue)
                } // TODO: should we check `size` here?
                Err(e) => Err(e),
            }
        };

        parent.walk_children_inodes(offset, &mut handler)?;

        Ok(())
    }

    fn negative_entry(&self) -> Entry {
        Entry {
            attr: Attr {
                ..Default::default()
            }
            .into(),
            inode: 0,
            generation: 0,
            attr_flags: 0,
            attr_timeout: self.sb.meta.attr_timeout,
            entry_timeout: self.sb.meta.entry_timeout,
        }
    }

    fn get_inode_attr(&self, ino: u64) -> Result<Attr> {
        let inode = self.sb.get_inode(ino, false)?;
        let mut attr = inode.get_attr();

        // override uid/gid if there is no explicit inode uid/gid
        if !self.sb.meta.explicit_uidgid() {
            attr.uid = self.i_uid;
            attr.gid = self.i_gid;
        }

        // Older rafs image or the root inode doesn't include mtime, in such cases
        // we use runtime timestamp.
        if attr.mtime == 0 {
            attr.atime = self.i_time;
            attr.ctime = self.i_time;
            attr.mtime = self.i_time;
        }

        // Only touch permissions bits. This trick is some sort of workaround
        // since nydusify gives root directory permission of 0o750 and fuse mount
        // options `rootmode=` does not affect root directory's permission bits, ending
        // up with preventing other users from accessing the container rootfs.
        let root_ino = self.root_ino();
        if attr.ino == root_ino {
            attr.mode = attr.mode & !0o777 | 0o755;
        }

        Ok(attr)
    }

    fn get_inode_entry<I: Deref<Target = dyn RafsInode>>(&self, inode: I) -> Entry {
        let mut entry = inode.get_entry();

        // override uid/gid if there is no explicit inode uid/gid
        if !self.sb.meta.explicit_uidgid() {
            entry.attr.st_uid = self.i_uid;
            entry.attr.st_gid = self.i_gid;
        }

        // Older rafs image doesn't include mtime, in such case we use runtime timestamp.
        if entry.attr.st_mtime == 0 {
            entry.attr.st_atime = self.i_time as i64;
            entry.attr.st_ctime = self.i_time as i64;
            entry.attr.st_mtime = self.i_time as i64;
        }

        // Only touch permissions bits. This trick is some sort of workaround
        // since nydusify gives root directory permission of 0o750 and fuse mount
        // options `rootmode=` does not affect root directory's permission bits, ending
        // up with preventing other users from accessing the container rootfs.
        if entry.inode == ROOT_ID {
            entry.attr.st_mode = entry.attr.st_mode & !0o777 | 0o755;
        }

        entry
    }
}

impl Rafs {
    fn prefetch(&self, reader: RafsIoReader, prefetch_files: Option<Vec<PathBuf>>) {
        let sb = self.sb.clone();
        let device = self.device.clone();
        let prefetch_all = self.prefetch_all;
        let root_ino = self.root_ino();
        let prefetch_batch_size = self.prefetch_batch_size;

        let _ = std::thread::spawn(move || {
            Self::do_prefetch(
                root_ino,
                reader,
                prefetch_files,
                prefetch_all,
                prefetch_batch_size,
                sb,
                device,
            );
        });
    }

    /// for blobfs
    pub fn fetch_range_synchronous(&self, prefetches: &[BlobPrefetchRequest]) -> Result<()> {
        self.device.fetch_range_synchronous(prefetches)
    }

    fn root_ino(&self) -> u64 {
        self.sb.superblock.root_ino()
    }

    pub fn get_root_inode(&self) -> Result<Arc<dyn RafsInode>> {
        let root_ino = self.root_ino();
        self.sb.get_inode(root_ino, self.digest_validate)
    }

    fn do_prefetch(
        root_ino: u64,
        mut reader: RafsIoReader,
        prefetch_files: Option<Vec<PathBuf>>,
        prefetch_all: bool,
        prefetch_batch_size: u64,
        sb: Arc<RafsSuper>,
        device: BlobDevice,
    ) {
        let blob_infos = sb.superblock.get_blob_infos();

        // First do range based prefetch for rafs v6.
        if sb.meta.is_v6() {
            let mut prefetches = Vec::new();

            for blob in &blob_infos {
                let sz = blob.prefetch_size();
                if sz > 0 {
                    let mut offset = 0;
                    while offset < sz {
                        let len = cmp::min(sz - offset, RAFS_DEFAULT_CHUNK_SIZE);
                        prefetches.push(BlobPrefetchRequest {
                            blob_id: blob.blob_id().to_owned(),
                            offset,
                            len,
                        });
                        offset += len;
                    }
                }
            }
            if !prefetches.is_empty() {
                device.prefetch(&[], &prefetches).unwrap_or_else(|e| {
                    warn!("Prefetch error, {:?}", e);
                });
            }
        }

        let fetcher = |desc: &mut BlobIoVec, last: bool| {
            if desc.size() > RAFS_MAX_CHUNK_SIZE || desc.len() > 1024 || (last && desc.size() > 0) {
                trace!(
                    "fs prefetch: 0x{:x} bytes for {} descriptors",
                    desc.size(),
                    desc.len()
                );
                device.prefetch(&[desc], &[]).unwrap_or_else(|e| {
                    warn!("Prefetch error, {:?}", e);
                });
                desc.reset();
            }
        };

        // Bootstrap has non-empty prefetch table indicating a full prefetch
        let inlay_prefetch_all = sb
            .is_inlay_prefetch_all(&mut reader)
            .map_err(|e| error!("Detect prefetch table error {}", e))
            .unwrap_or_default();

        // Nydusd has a CLI option indicating a full prefetch
        let startup_prefetch_all = prefetch_files
            .as_ref()
            .map(|f| f.len() == 1 && f[0].as_os_str() == "/")
            .unwrap_or(false);

        let mut ignore_prefetch_all = false;

        // User specified prefetch files have high priority to be prefetched.
        // Moreover, user specified prefetch files list will override those on-disk prefetch table.
        if !startup_prefetch_all && !inlay_prefetch_all {
            // Then do file based prefetch based on:
            // - prefetch listed passed in by user
            // - or file prefetch list in metadata
            let inodes = prefetch_files.map(|files| Self::convert_file_list(&files, &sb));
            let res = sb.prefetch_files(&device, &mut reader, root_ino, inodes, &fetcher);
            match res {
                Ok(true) => {
                    ignore_prefetch_all = true;
                    info!("Root inode was found, but it should not prefetch all files!")
                }
                Ok(false) => {}
                Err(e) => info!("No file to be prefetched {:?}", e),
            }
        }

        // Perform different policy for v5 format and v6 format as rafs v6's blobs are capable to
        // download chunks and decompress them all by themselves. For rafs v6, directly perform
        // chunk based full prefetch
        if !ignore_prefetch_all && (inlay_prefetch_all || prefetch_all || startup_prefetch_all) {
            if sb.meta.is_v6() {
                let batch_size = if prefetch_batch_size == 0 {
                    RAFS_DEFAULT_CHUNK_SIZE
                } else {
                    prefetch_batch_size
                };
                for blob in &blob_infos {
                    let blob_size = blob.compressed_data_size();
                    let count = div_round_up(blob_size, batch_size);

                    let mut pre_offset = 0u64;

                    for _i in 0..count {
                        let req = BlobPrefetchRequest {
                            blob_id: blob.blob_id().to_owned(),
                            offset: pre_offset,
                            len: cmp::min(batch_size, blob_size - pre_offset),
                        };
                        device
                            .prefetch(&[], &[req])
                            .map_err(|e| warn!("failed to prefetch blob data, {}", e))
                            .unwrap_or_default();
                        pre_offset += batch_size;
                        if pre_offset > blob_size {
                            break;
                        }
                    }
                }
            } else {
                let root = vec![root_ino];
                let res = sb.prefetch_files(&device, &mut reader, root_ino, Some(root), &fetcher);
                if let Err(e) = res {
                    info!("No file to be prefetched {:?}", e);
                }
            }
        }
    }

    fn convert_file_list(files: &[PathBuf], sb: &Arc<RafsSuper>) -> Vec<Inode> {
        let mut inodes = Vec::<Inode>::with_capacity(files.len());

        for f in files {
            if let Ok(inode) = sb.ino_from_path(f.as_path()) {
                inodes.push(inode);
            }
        }

        inodes
    }
}

impl BackendFileSystem for Rafs {
    fn mount(&self) -> Result<(Entry, u64)> {
        let root_inode = self.sb.get_inode(self.root_ino(), self.digest_validate)?;
        self.ios.new_file_counter(root_inode.ino());
        let e = self.get_inode_entry(root_inode);
        Ok((e, self.sb.get_max_ino()))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl FileSystem for Rafs {
    type Inode = Inode;
    type Handle = Handle;

    #[cfg(target_os = "macos")]
    fn init(&self, _opts: FsOptions) -> Result<FsOptions> {
        Ok(
            // These fuse features are supported by rafs by default.
            FsOptions::ASYNC_READ | FsOptions::BIG_WRITES | FsOptions::ATOMIC_O_TRUNC,
        )
    }

    #[cfg(target_os = "linux")]
    fn init(&self, _opts: FsOptions) -> Result<FsOptions> {
        Ok(
            // These fuse features are supported by rafs by default.
            FsOptions::ASYNC_READ
                | FsOptions::PARALLEL_DIROPS
                | FsOptions::BIG_WRITES
                | FsOptions::HANDLE_KILLPRIV
                | FsOptions::ASYNC_DIO
                | FsOptions::HAS_IOCTL_DIR
                | FsOptions::WRITEBACK_CACHE
                | FsOptions::ZERO_MESSAGE_OPEN
                | FsOptions::ATOMIC_O_TRUNC
                | FsOptions::CACHE_SYMLINKS
                | FsOptions::ZERO_MESSAGE_OPENDIR,
        )
    }

    fn destroy(&self) {}

    fn lookup(&self, _ctx: &Context, ino: u64, name: &CStr) -> Result<Entry> {
        let mut rec = FopRecorder::settle(Lookup, ino, &self.ios);
        let target = OsStr::from_bytes(name.to_bytes());
        let parent = self.sb.get_inode(ino, self.digest_validate)?;
        if !parent.is_dir() {
            return Err(enotdir!());
        }

        rec.mark_success(0);
        if target == DOT || (ino == ROOT_ID && target == DOTDOT) {
            let mut entry = self.get_inode_entry(parent);
            entry.inode = ino;
            Ok(entry)
        } else if target == DOTDOT {
            let parent = self.sb.get_extended_inode(parent.ino(), false)?;
            Ok(self
                .sb
                .get_inode(parent.parent(), self.digest_validate)
                .map(|i| self.get_inode_entry(i))
                .unwrap_or_else(|_| self.negative_entry()))
        } else {
            Ok(parent
                .get_child_by_name(target)
                .map(|i| {
                    self.ios.new_file_counter(i.ino());
                    self.get_inode_entry(i.as_inode())
                })
                .unwrap_or_else(|_| self.negative_entry()))
        }
    }

    fn forget(&self, _ctx: &Context, _inode: u64, _count: u64) {}

    fn batch_forget(&self, ctx: &Context, requests: Vec<(u64, u64)>) {
        for (inode, count) in requests {
            self.forget(ctx, inode, count)
        }
    }

    fn getattr(
        &self,
        _ctx: &Context,
        ino: u64,
        _handle: Option<u64>,
    ) -> Result<(stat64, Duration)> {
        let mut recorder = FopRecorder::settle(Getattr, ino, &self.ios);

        let attr = self.get_inode_attr(ino).inspect(|_r| {
            recorder.mark_success(0);
        })?;

        Ok((attr.into(), self.sb.meta.attr_timeout))
    }

    fn readlink(&self, _ctx: &Context, ino: u64) -> Result<Vec<u8>> {
        let mut rec = FopRecorder::settle(Readlink, ino, &self.ios);
        let inode = self.sb.get_inode(ino, self.digest_validate)?;

        Ok(inode
            .get_symlink()
            .inspect(|_r| {
                rec.mark_success(0);
            })?
            .as_bytes()
            .to_vec())
    }

    #[allow(clippy::too_many_arguments)]
    fn read(
        &self,
        _ctx: &Context,
        ino: u64,
        _handle: u64,
        w: &mut dyn ZeroCopyWriter,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _flags: u32,
    ) -> Result<usize> {
        if offset.checked_add(size as u64).is_none() {
            return Err(einval!("offset + size wraps around."));
        }

        let inode = self.sb.get_inode(ino, false)?;
        let inode_size = inode.size();
        let mut recorder = FopRecorder::settle(Read, ino, &self.ios);
        // Check for zero size read.
        if size == 0 || offset >= inode_size {
            recorder.mark_success(0);
            return Ok(0);
        }

        let real_size = cmp::min(size as u64, inode_size - offset);
        let mut result = 0;
        let mut io_vecs = inode.alloc_bio_vecs(&self.device, offset, real_size as usize, true)?;
        assert!(!io_vecs.is_empty() && !io_vecs[0].is_empty());

        // Try to amplify user io for Rafs v5, to improve performance.
        let user_io_batch_size =
            cmp::min(self.user_io_batch_size as usize, w.available_bytes()) as u32;
        if self.sb.meta.is_v5() && size < user_io_batch_size {
            let all_chunks_ready = self.device.all_chunks_ready(&io_vecs);
            if !all_chunks_ready {
                let chunk_mask = self.metadata().chunk_size as u64 - 1;
                let next_chunk_base = (offset + (size as u64) + chunk_mask) & !chunk_mask;
                let window_base = cmp::min(next_chunk_base, inode_size);
                let actual_size = window_base - (offset & !chunk_mask);
                if actual_size < user_io_batch_size as u64 {
                    let window_size = user_io_batch_size as u64 - actual_size;
                    let orig_cnt = io_vecs.iter().fold(0, |s, d| s + d.len());
                    self.sb.amplify_user_io(
                        &self.device,
                        user_io_batch_size,
                        &mut io_vecs,
                        &inode,
                        window_base,
                        window_size,
                    )?;
                    let new_cnt = io_vecs.iter().fold(0, |s, d| s + d.len());
                    trace!(
                        "amplify RAFS v5 read from {} to {} chunks",
                        orig_cnt,
                        new_cnt
                    );
                }
            }
        }

        let start = self.ios.latency_start();
        for io_vec in io_vecs.iter_mut() {
            assert!(!io_vec.is_empty());
            assert_ne!(io_vec.size(), 0);

            // Avoid copying `desc`
            let r = self.device.read_to(w, io_vec)?;
            result += r;
            recorder.mark_success(r);
            if r as u64 != io_vec.size() {
                break;
            }
        }
        self.ios.latency_end(&start, Read);

        Ok(result)
    }

    fn open(
        &self,
        _ctx: &Context,
        _inode: Self::Inode,
        _flags: u32,
        _fuse_flags: u32,
    ) -> Result<(Option<Self::Handle>, OpenOptions, Option<u32>)> {
        // Keep cache since we are readonly
        Ok((None, OpenOptions::KEEP_CACHE, None))
    }

    fn release(
        &self,
        _ctx: &Context,
        _inode: u64,
        _flags: u32,
        _handle: u64,
        _flush: bool,
        _flock_release: bool,
        _lock_owner: Option<u64>,
    ) -> Result<()> {
        Ok(())
    }

    fn statfs(&self, _ctx: &Context, _inode: u64) -> Result<statvfs64> {
        // Safe because we are zero-initializing a struct with only POD fields.
        let mut st: statvfs64 = unsafe { std::mem::zeroed() };

        // This matches the behavior of libfuse as it returns these values if the
        // filesystem doesn't implement this method.
        st.f_namemax = 255;
        st.f_bsize = 512;
        st.f_fsid = self.sb.meta.magic as u64;
        #[cfg(target_os = "macos")]
        {
            st.f_files = self.sb.meta.inodes_count as u32;
        }

        #[cfg(target_os = "linux")]
        {
            st.f_files = self.sb.meta.inodes_count;
        }

        Ok(st)
    }

    fn getxattr(
        &self,
        _ctx: &Context,
        inode: u64,
        name: &CStr,
        size: u32,
    ) -> Result<GetxattrReply> {
        let mut recorder = FopRecorder::settle(Getxattr, inode, &self.ios);

        if !self.xattr_supported() {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
        }

        let name = OsStr::from_bytes(name.to_bytes());
        let inode = self.sb.get_inode(inode, false)?;
        let value = inode.get_xattr(name)?;
        let r = match value {
            Some(value) => match size {
                0 => Ok(GetxattrReply::Count((value.len() + 1) as u32)),
                x if x < value.len() as u32 => Err(std::io::Error::from_raw_os_error(libc::ERANGE)),
                _ => Ok(GetxattrReply::Value(value)),
            },
            None => {
                // TODO: Hopefully, we can have a 'decorator' procedure macro in
                // the future to wrap this method thus to handle different reasonable
                // errors in a clean way.
                recorder.mark_success(0);
                Err(std::io::Error::from_raw_os_error(libc::ENODATA))
            }
        };

        r.inspect(|_v| {
            recorder.mark_success(0);
        })
    }

    fn listxattr(&self, _ctx: &Context, inode: u64, size: u32) -> Result<ListxattrReply> {
        let mut rec = FopRecorder::settle(Listxattr, inode, &self.ios);
        if !self.xattr_supported() {
            return Err(std::io::Error::from_raw_os_error(libc::ENOSYS));
        }

        let inode = self.sb.get_inode(inode, false)?;
        let mut count = 0;
        let mut buf = Vec::new();
        for mut name in inode.get_xattrs()? {
            count += name.len() + 1;
            if size != 0 {
                buf.append(&mut name);
                buf.append(&mut vec![0u8; 1]);
            }
        }

        rec.mark_success(0);

        match size {
            0 => Ok(ListxattrReply::Count(count as u32)),
            x if x < count as u32 => Err(std::io::Error::from_raw_os_error(libc::ERANGE)),
            _ => Ok(ListxattrReply::Names(buf)),
        }
    }

    fn readdir(
        &self,
        _ctx: &Context,
        inode: u64,
        _handle: u64,
        size: u32,
        offset: u64,
        add_entry: &mut dyn FnMut(DirEntry) -> Result<usize>,
    ) -> Result<()> {
        let mut rec = FopRecorder::settle(Readdir, inode, &self.ios);

        self.do_readdir(inode, size, offset, add_entry)
            .inspect(|_r| {
                rec.mark_success(0);
            })
    }

    fn readdirplus(
        &self,
        _ctx: &Context,
        ino: u64,
        _handle: u64,
        size: u32,
        offset: u64,
        add_entry: &mut dyn FnMut(DirEntry, Entry) -> Result<usize>,
    ) -> Result<()> {
        let mut rec = FopRecorder::settle(Readdirplus, ino, &self.ios);

        self.do_readdir(ino, size, offset, &mut |dir_entry| {
            let inode = self.sb.get_inode(dir_entry.ino, self.digest_validate)?;
            add_entry(dir_entry, self.get_inode_entry(inode))
        })
        .inspect(|_r| {
            rec.mark_success(0);
        })
    }

    fn opendir(
        &self,
        _ctx: &Context,
        _inode: Self::Inode,
        _flags: u32,
    ) -> Result<(Option<Self::Handle>, OpenOptions)> {
        // Cache dir since we are readonly
        #[cfg(target_os = "macos")]
        return Ok((None, OpenOptions::KEEP_CACHE));
        #[cfg(target_os = "linux")]
        return Ok((None, OpenOptions::CACHE_DIR | OpenOptions::KEEP_CACHE));
    }

    fn releasedir(&self, _ctx: &Context, _inode: u64, _flags: u32, _handle: u64) -> Result<()> {
        Ok(())
    }

    fn access(&self, ctx: &Context, ino: u64, mask: u32) -> Result<()> {
        let mut rec = FopRecorder::settle(Access, ino, &self.ios);
        let st = self.get_inode_attr(ino)?;
        let mode = mask as i32 & (libc::R_OK | libc::W_OK | libc::X_OK);

        if mode == libc::F_OK {
            rec.mark_success(0);
            return Ok(());
        }

        if (mode & libc::R_OK) != 0
            && ctx.uid != 0
            && (st.uid != ctx.uid || st.mode & 0o400 == 0)
            && (st.gid != ctx.gid || st.mode & 0o040 == 0)
            && st.mode & 0o004 == 0
        {
            return Err(eacces!("permission denied"));
        }

        if (mode & libc::W_OK) != 0
            && ctx.uid != 0
            && (st.uid != ctx.uid || st.mode & 0o200 == 0)
            && (st.gid != ctx.gid || st.mode & 0o020 == 0)
            && st.mode & 0o002 == 0
        {
            return Err(eacces!("permission denied"));
        }

        // root can only execute something if it is executable by one of the owner, the group, or
        // everyone.
        if (mode & libc::X_OK) != 0
            && (ctx.uid != 0 || st.mode & 0o111 == 0)
            && (st.uid != ctx.uid || st.mode & 0o100 == 0)
            && (st.gid != ctx.gid || st.mode & 0o010 == 0)
            && st.mode & 0o001 == 0
        {
            return Err(eacces!("permission denied"));
        }

        rec.mark_success(0);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
// Let Rafs works as an OverlayFs layer.
impl Layer for Rafs {
    fn root_inode(&self) -> Self::Inode {
        self.root_ino()
    }
}

// Comment the test since clippy will complain about unexpected-cfgs code.
// And the code is nerver used before.

// #[cfg(all(test, feature = "backend-oss"))]
// pub(crate) mod tests {
//     use super::*;
//     use std::str::FromStr;

//     pub fn new_rafs_backend() -> Box<Rafs> {
//         let config = r#"
//         version = 2
//         id = "test"
//         [backend]
//         type = "oss"
//         [backend.oss]
//         endpoint = "test"
//         access_key_id = "test"
//         access_key_secret = "test"
//         bucket_name = "antsys-nydus"
//         object_prefix = "nydus_v2/"
//         scheme = "http"
//         [cache]
//         type = "filecache"
//         [cache.filecache]
//         work_dir = "."
//         [rafs]
//         mode = "direct"
//         validate = false
//         enable_xattr = true
//         [rafs.prefetch]
//         enable = true
//         threads = 10
//         batch_size = 131072
//         bandwidth_limit = 10485760
//         "#;
//         let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
//         let mut source_path = PathBuf::from(root_dir);
//         source_path.push("../tests/texture/bootstrap/rafs-v5.boot");
//         let mountpoint = "/mnt";
//         let config = Arc::new(ConfigV2::from_str(config).unwrap());
//         let bootstrapfile = source_path.to_str().unwrap();
//         let (mut rafs, reader) = Rafs::new(&config, mountpoint, Path::new(bootstrapfile)).unwrap();
//         rafs.import(reader, Some(vec![std::path::PathBuf::new()]))
//             .unwrap();
//         Box::new(rafs)
//     }

//     #[test]
//     fn it_should_create_new_rafs_fs() {
//         let rafs = new_rafs_backend();
//         let attr = rafs.get_inode_attr(1).unwrap();
//         assert_eq!(attr.ino, 1);
//         assert_eq!(attr.blocks, 8);
//         assert_eq!(attr.uid, 0);
//         // Root inode mode must be 0755
//         assert_eq!(attr.mode & 0o777, 0o755);
//     }

//     #[test]
//     fn it_should_access() {
//         let rafs = new_rafs_backend();
//         let ctx = &Context {
//             gid: 0,
//             pid: 1,
//             uid: 0,
//         };
//         if rafs.access(ctx, 1, 0).is_err() {
//             panic!("failed to access inode 1");
//         }
//     }

//     #[test]
//     fn it_should_listxattr() {
//         let rafs = new_rafs_backend();
//         let ctx = &Context {
//             gid: 0,
//             pid: 1,
//             uid: 0,
//         };
//         match rafs.listxattr(ctx, 1, 0) {
//             Ok(reply) => match reply {
//                 ListxattrReply::Count(c) => assert_eq!(c, 0),
//                 _ => panic!(),
//             },
//             Err(_) => panic!("failed to access inode 1"),
//         }
//     }

//     #[test]
//     fn it_should_get_statfs() {
//         let rafs = new_rafs_backend();
//         let ctx = &Context {
//             gid: 0,
//             pid: 1,
//             uid: 0,
//         };
//         match rafs.statfs(ctx, 1) {
//             Ok(statfs) => {
//                 assert_eq!(statfs.f_files, 43082);
//                 assert_eq!(statfs.f_bsize, 512);
//                 assert_eq!(statfs.f_namemax, 255);
//                 assert_eq!(statfs.f_fsid, 1380009555);
//                 assert_eq!(statfs.f_ffree, 0);
//             }
//             Err(_) => panic!("failed to statfs"),
//         }
//     }

//     #[test]
//     fn it_should_enable_xattr() {
//         let rafs = new_rafs_backend();
//         assert!(rafs.xattr_enabled);
//         assert!(rafs.xattr_supported());
//     }

//     #[test]
//     fn it_should_lookup_entry() {
//         let rafs = new_rafs_backend();
//         let ctx = &Context {
//             gid: 0,
//             pid: 1,
//             uid: 0,
//         };
//         match rafs.lookup(ctx, 1, &std::ffi::CString::new("/etc").unwrap()) {
//             Err(_e) => {
//                 panic!("failed to lookup /etc from ino 1");
//             }
//             Ok(e) => {
//                 assert_eq!(e.inode, 0);
//             }
//         }
//     }
// }

#[cfg(test)]
mod tests {
    use nydus_utils::metrics::FsIoStats;

    use super::*;

    #[test]
    fn test_dirent_type() {
        for (mode, dt) in [
            (libc::S_IFREG | 0o644, libc::DT_REG),
            (libc::S_IFDIR | 0o755, libc::DT_DIR),
            (libc::S_IFLNK | 0o777, libc::DT_LNK),
            (libc::S_IFCHR, libc::DT_CHR),
            (libc::S_IFBLK, libc::DT_BLK),
            (libc::S_IFIFO, libc::DT_FIFO),
            (libc::S_IFSOCK, libc::DT_SOCK),
        ] {
            assert_eq!(dirent_type(crate::metadata::mode_bits(mode)), u32::from(dt));
        }
        assert_eq!(dirent_type(0o644), u32::from(libc::DT_UNKNOWN));
    }

    #[test]
    fn test_readdir_reports_entry_types() {
        // v6 walks hand the handler each entry's inode; v5 walks hand none.
        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        for boot in ["rafs-v5.boot", "rafs-v6-2.2.boot"] {
            let bootstrap = PathBuf::from(root_dir)
                .join("../tests/texture/bootstrap")
                .join(boot);
            let (sb, _) =
                RafsSuper::load_from_file(bootstrap, Arc::new(ConfigV2::default()), false).unwrap();
            let mut rafs = make_test_rafs();
            rafs.sb = Arc::new(sb);
            let root = rafs.sb.superblock.root_ino();

            let mut entries = Vec::new();
            rafs.do_readdir(root, u32::MAX, 0, &mut |entry| {
                entries.push((entry.ino, entry.type_));
                Ok(1)
            })
            .unwrap();

            assert!(entries.len() > 2, "{boot}");
            for (ino, type_) in entries {
                let mode = rafs.sb.get_inode(ino, false).unwrap().get_attr().mode;
                assert_ne!(type_, u32::from(libc::DT_UNKNOWN), "{boot}: inode {ino}");
                assert_eq!(type_, dirent_type(mode), "{boot}: inode {ino}");
            }
        }
    }

    #[test]
    fn test_rafs() {
        let rafs = Rafs {
            id: "foo".into(),
            device: BlobDevice::default(),
            ios: FsIoStats::default().into(),
            sb: Arc::new(RafsSuper::default()),
            initialized: false,
            digest_validate: false,
            fs_prefetch: false,
            prefetch_all: false,
            xattr_enabled: false,
            user_io_batch_size: 0,
            prefetch_batch_size: 0,
            blob_prefetcher: None,
            stream_prefetch: false,
            prefetch_stopped: AtomicBool::new(false),
            prefetch_threads: 0,
            prefetch_bandwidth_limit: 0,
            i_uid: 0,
            i_gid: 0,
            i_time: 0,
        };
        assert_eq!(rafs.id(), "foo");
        assert!(!rafs.xattr_supported());
        let ent = rafs.negative_entry();
        assert_eq!(ent.inode, 0);
        assert_eq!(ent.generation, 0);
        assert_eq!(ent.attr_flags, 0);
        #[cfg(target_os = "linux")]
        rafs.init(FsOptions::ASYNC_DIO).unwrap();
        rafs.open(&Context::default(), Inode::default(), 0, 0)
            .unwrap();
        rafs.release(
            &Context::default(),
            Inode::default(),
            0,
            Handle::default(),
            false,
            false,
            Some(0),
        )
        .unwrap();
        rafs.statfs(&Context::default(), Inode::default()).unwrap();
        rafs.destroy();
    }

    fn make_test_rafs() -> Rafs {
        use nydus_utils::metrics::FsIoStats;
        Rafs {
            id: "test-id".into(),
            device: BlobDevice::default(),
            ios: FsIoStats::default().into(),
            sb: Arc::new(RafsSuper::default()),
            initialized: false,
            digest_validate: false,
            fs_prefetch: false,
            prefetch_all: false,
            xattr_enabled: true,
            user_io_batch_size: 64,
            prefetch_batch_size: 128,
            blob_prefetcher: None,
            stream_prefetch: false,
            prefetch_stopped: AtomicBool::new(false),
            prefetch_threads: 0,
            prefetch_bandwidth_limit: 0,
            i_uid: 1000,
            i_gid: 1000,
            i_time: 12345678,
        }
    }

    fn make_stream_prefetch_rafs() -> (Rafs, Arc<BlobPrefetcher>) {
        let mut rafs = make_test_rafs();
        rafs.fs_prefetch = true;
        rafs.stream_prefetch = true;
        let prefetcher = BlobPrefetcher::new(Arc::new(RafsSuper::default()), Vec::new(), 1, 0);
        rafs.blob_prefetcher = Some(prefetcher.clone());
        (rafs, prefetcher)
    }

    #[test]
    fn test_stop_prefetch_stops_the_stream_prefetcher_once() {
        let (mut rafs, prefetcher) = make_stream_prefetch_rafs();
        rafs.initialized = true;

        rafs.stop_prefetch();
        assert!(prefetcher.is_stopped());
        assert!(rafs.prefetch_stopped.load(Ordering::Acquire));

        // `destroy()` takes the same path and doesn't stop it a second time.
        Rafs::destroy(&mut rafs).unwrap();
        assert!(rafs.blob_prefetcher.is_none());
        assert!(!rafs.initialized);
    }

    #[test]
    fn test_stop_prefetch_does_nothing_before_import() {
        let (rafs, prefetcher) = make_stream_prefetch_rafs();

        rafs.stop_prefetch();
        assert!(!prefetcher.is_stopped());
        assert!(!rafs.prefetch_stopped.load(Ordering::Acquire));
    }

    #[test]
    fn test_stop_prefetch_does_nothing_without_fs_prefetch() {
        let mut rafs = make_test_rafs();
        rafs.initialized = true;

        rafs.stop_prefetch();
        assert!(!rafs.prefetch_stopped.load(Ordering::Acquire));
    }

    #[test]
    fn test_rafs_metadata_accessible() {
        let rafs = make_test_rafs();
        // metadata() should return a valid RafsSuperMeta reference
        let meta = rafs.metadata();
        // Default superblock should have default meta values
        assert_eq!(meta.magic, 0);
    }

    #[test]
    fn test_rafs_xattr_supported() {
        let rafs = make_test_rafs();
        // We set xattr_enabled = true
        assert!(rafs.xattr_supported());
    }

    #[test]
    fn test_rafs_forget_noop() {
        let rafs = make_test_rafs();
        // forget is a no-op, just verify it doesn't panic
        rafs.forget(&Context::default(), Inode::default(), 1);
    }

    #[test]
    fn test_rafs_batch_forget_noop() {
        let rafs = make_test_rafs();
        // batch_forget is also a no-op
        rafs.batch_forget(&Context::default(), vec![(1, 1), (2, 1)]);
    }

    #[test]
    fn test_rafs_negative_entry_timeouts() {
        let rafs = make_test_rafs();
        let ent = rafs.negative_entry();
        assert_eq!(ent.inode, 0);
        assert_eq!(ent.generation, 0);
        // attr_timeout and entry_timeout come from sb.meta (default = 0)
        assert_eq!(ent.attr_timeout, rafs.sb.meta.attr_timeout);
        assert_eq!(ent.entry_timeout, rafs.sb.meta.entry_timeout);
    }

    #[test]
    fn test_rafs_id_reflects_constructor_value() {
        use nydus_utils::metrics::FsIoStats;
        let rafs = Rafs {
            id: "my-rafs-instance".into(),
            device: BlobDevice::default(),
            ios: FsIoStats::default().into(),
            sb: Arc::new(RafsSuper::default()),
            initialized: false,
            digest_validate: false,
            fs_prefetch: false,
            prefetch_all: false,
            xattr_enabled: false,
            user_io_batch_size: 0,
            prefetch_batch_size: 0,
            blob_prefetcher: None,
            stream_prefetch: false,
            prefetch_stopped: AtomicBool::new(false),
            prefetch_threads: 0,
            prefetch_bandwidth_limit: 0,
            i_uid: 0,
            i_gid: 0,
            i_time: 0,
        };
        assert_eq!(rafs.id(), "my-rafs-instance");
    }

    #[test]
    fn test_convert_file_list_empty() {
        let rafs = make_test_rafs();
        let files: Vec<PathBuf> = vec![];
        let result = Rafs::convert_file_list(&files, &rafs.sb);
        assert!(result.is_empty());
    }
}
