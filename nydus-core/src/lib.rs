//! Expose a nydus image as a mountable EROFS filesystem.
//!
//! Every view this crate assembles from the data plane
//! (`nydus-storage`/`nydus-backend`) exists to let a kernel or FUSE mount
//! the image: the file-tree reader ([`reader`] + [`entry`]) behind FUSE and
//! image inspection, and the flattened device views ([`NydusCore`] /
//! [`Blobs`]) that NBD / ublk / fanotify / userfaultfd hand to the kernel
//! EROFS driver.
//!
//! Naming gradient: `Erofs*` types (in `nydus-format`) are zero-copy on-disk
//! views, `Raw*` types here are minimally-parsed lifetime-free forms, and
//! bare names ([`DirEntry`](entry::DirEntry), [`BlobInfo`]) are the owned,
//! user-facing API.
//!
//! # NydusCore and virtio-pmem
//!
//! A guest kernel mounts the nydus bootstrap as an EROFS image whose external
//! devices are virtio-pmem devices backed by the host-side cache data files
//! (`{cache_dir}/{hex}.blob.data`). Each cache file mirrors the blob's dense
//! decoded block address space, so a guest read of block `N` lands at byte
//! `N * 4096` of the backing file. [`NydusCore`] exposes the device
//! table needed to wire up those pmem devices and a [`blobs.fetch`] entry point
//! that guarantees a block-aligned range is decoded and resident before the
//! guest touches it.
//!
//! [`blobs.fetch`]: crate::blob::Blobs::fetch

#![warn(unreachable_pub)]

pub mod blob;
#[doc(hidden)]
pub mod build;
pub mod entry;
pub mod extent;
pub mod flat;
mod layout;
pub mod reader;
pub mod writer;

pub use blob::{BlobId, BlobInfo, Blobs};
pub use entry::FileType;
pub use extent::{Extent, ResolveMode};
pub use flat::FlatImage;
pub use nydus_storage::cache::CacheOptions;
pub use nydus_storage::ondemand::OndemandRecorder;
pub use nydus_telemetry::metrics::Metrics;
pub use reader::ErofsReader;
pub use writer::{
    CreateFileOptions, EncodeOptions, IncrementalWriter, IncrementalWriterOptions, RepackResult,
    StagingLayout,
};

use std::fs::{File, OpenOptions};
use std::os::fd::{AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use nydus_config::Config;
use nydus_error::{Context, Error, Result};
use tokio::runtime::Handle;

use entry::ImageFs;
use extent::{BlobRangeSpec, ExtentResolver};
use layout::{FlatLayout, Segment};
use nydus_backend::Backend;
use nydus_config::PrefetchScope;
use nydus_storage::ondemand::OndemandDocument;
use nydus_storage::prefetch::BlobPrefetcher;

/// Separate from ResolveMode to limit chunk group expansion to flat-device callers.
#[derive(Clone, Copy, PartialEq)]
enum FlatResolveMode {
    Fetch,
    FetchChunkGroups,
    Probe,
}

/// Read-side handle over a nydus image, split into blob data access and
/// static filesystem metadata/data access.
pub struct NydusCore {
    /// Size in bytes of the standalone bootstrap image passed to [`new`].
    ///
    /// [`new`]: Self::new
    pub bootstrap_size: u64,
    /// Blob table and decoded-cache preparation/fetch APIs.
    pub blobs: Blobs,
    /// Static path-based filesystem APIs.
    pub fs: ImageFs,
    reader: Arc<ErofsReader>,
    backend: Arc<dyn Backend>,
    cache_dir: Option<PathBuf>,
    bootstrap: Arc<File>,
    zero_file: Arc<File>,
    address_layout: FlatLayout,
    ondemand_recorder: Arc<OndemandRecorder>,
    /// Interrupt flag of the detached background prefetch worker, raised on
    /// drop so the worker starts no new blob instead of holding the cache and
    /// backend alive after the core is gone.
    prefetch_interrupt: Option<Arc<AtomicBool>>,
}

impl NydusCore {
    /// Parse the bootstrap and config and build the blob table,
    /// deferring all per-blob data work: no blob meta is downloaded and no
    /// blob data cache is opened until [`blobs`], [`fetch`], or the prefetch
    /// worker first touches a blob. When `storage.dir` is set, shared GC locks
    /// (`<blob>.gc.lock`) are acquired here so cache GC protects the image.
    ///
    /// `config` uses the same structure as `nydus fuse --config` and must
    /// provide the backend serving the blobs. A persistent cache directory is
    /// required unless every blob is a directly mappable local raw device.
    ///
    /// Unless `config.prefetch.scope` is `none`, a background prefetch worker is
    /// spawned before returning: for an optimized image it streams the
    /// "ondemand" blob first (priority), which holds the recorded working set
    /// in access order, then prefetches the remaining blobs.
    /// Dropping the core raises the worker's interrupt flag so it winds down
    /// instead of retrying throttled prefetches forever.
    ///
    /// A registry backend runs its requests on `runtime`, or on a default one.
    /// It needs `runtime` to be multi-thread with I/O and timers enabled, and
    /// rejects a current-thread one.
    /// Every read, cache fill and prefetch of the core records into
    /// [`Metrics`] of its own, see [`metrics`], and every on-demand chunk
    /// group access into an [`OndemandRecorder`] of its own.
    ///
    /// [`blobs`]: Self::blobs
    /// [`fetch`]: Blobs::fetch
    /// [`metrics`]: Self::metrics
    pub fn new(bootstrap: &Path, config: Config, runtime: Option<Handle>) -> Result<Self> {
        let bootstrap_file = Arc::new(
            OpenOptions::new()
                .read(true)
                .open(bootstrap)
                .with_context(|| format!("failed to open bootstrap: {}", bootstrap.display()))?,
        );
        let zero_file = Arc::new(
            OpenOptions::new()
                .read(true)
                .open("/dev/zero")
                .context("failed to open /dev/zero")?,
        );
        let bootstrap_size = bootstrap_file
            .metadata()
            .with_context(|| format!("failed to stat bootstrap: {}", bootstrap.display()))?
            .len();
        let prefetch_concurrent_blob_count = config.prefetch.concurrent_blob_count;
        let prefetch_concurrent_request_count = config.prefetch.concurrent_request_count;
        let prefetch_scope = config.prefetch.scope;
        let prefetch_timeout = config.prefetch.request_timeout;
        let prefetch_delay = config.prefetch.delay;
        let cache_options = CacheOptions::from(&config.storage);
        let backend = <dyn Backend>::new(&config, Arc::new(Metrics::new()), runtime)
            .context("failed to build blob backend")?;
        let cache_dir = config.storage.dir.clone();
        if let Some(cache_dir) = &cache_dir {
            std::fs::create_dir_all(cache_dir).with_context(|| {
                format!("failed to create cache directory: {}", cache_dir.display())
            })?;
        }

        let ondemand_recorder = Arc::new(OndemandRecorder::default());
        let reader = ErofsReader::open_bootstrap(
            bootstrap,
            backend.clone(),
            cache_dir.as_deref(),
            Some(ondemand_recorder.clone()),
            cache_options,
        )
        .context("failed to open nydus bootstrap")?;
        let raw_blob_infos = reader
            .blob_infos()
            .context("failed to read blob table")?
            .to_vec();
        if cache_dir.is_none() {
            for info in &raw_blob_infos {
                let mapped = backend
                    .open_raw_device_file(&info.blob_id)
                    .with_context(|| format!("failed to resolve blob {}", info.blob_index))?
                    .is_some_and(|file| file.data_offset == 0);
                if !mapped {
                    return Err(Error::InvalidConfig(format!(
                        "storage.dir is required: blob {} has no directly mappable local device",
                        BlobId::from(info.blob_id)
                    )));
                }
            }
        }
        let address_layout = FlatLayout::new(bootstrap_size, &raw_blob_infos)?;
        let index_by_blob_id = raw_blob_infos
            .iter()
            .map(|info| (BlobId::from(info.blob_id), info.blob_index))
            .collect();
        let reader = Arc::new(reader);

        // Kick off background prefetch as soon as the core is built when the
        // config opts in. The worker holds its own `Arc` of the blob cache
        // set, so it keeps running (and keeps the caches alive) independently
        // of the returned core. The handle is detached: prefetch is
        // best-effort warmup and must never block core construction or
        // teardown. The core retains only the worker's interrupt flag, raised
        // on drop so the worker winds down after its current blob.
        let mut prefetch_interrupt = None;
        if prefetch_scope != PrefetchScope::None {
            let prefetcher = BlobPrefetcher::new(
                reader.blob_caches(),
                reader.prefetch_blob_indexes(),
                prefetch_concurrent_blob_count,
                prefetch_concurrent_request_count,
                prefetch_scope,
                prefetch_timeout,
            )
            .delay(prefetch_delay);
            let interrupt = prefetcher.interrupt();
            match prefetcher.spawn() {
                Ok(_handle) => {
                    prefetch_interrupt = Some(interrupt);
                    tracing::info!(
                        "nydus core: background prefetch started (scope={prefetch_scope:?}, delay={prefetch_delay:?})"
                    );
                }
                Err(err) => {
                    tracing::warn!("nydus core: failed to start prefetch worker: {err}");
                }
            }
        }

        Ok(Self {
            bootstrap_size,
            blobs: Blobs {
                reader: reader.clone(),
                raw_blob_infos,
                index_by_blob_id,
                flat_layout: OnceLock::new(),
                flat_layout_init: Mutex::new(()),
            },
            fs: ImageFs::new(reader.clone(), zero_file.clone()),
            reader,
            backend,
            cache_dir,
            bootstrap: bootstrap_file,
            zero_file,
            address_layout,
            ondemand_recorder,
            prefetch_interrupt,
        })
    }

    /// Create an incremental writer that reuses this core's parent reader, backend, and cache.
    ///
    /// Each call returns an independent writer with its own staged overlay and
    /// output blob/bootstrap paths. The returned writer is a single-writer
    /// builder; serialize access externally if it is shared across threads.
    /// Reads through this `NydusCore` continue to expose the parent image and do
    /// not include staged writer changes. Open the committed child bootstrap to
    /// read the merged result.
    pub fn writer(&self, options: IncrementalWriterOptions) -> Result<IncrementalWriter> {
        IncrementalWriter::from_parent_reader(self.reader.clone(), options)
    }

    /// Prune metadata and compact only when the live blob count exceeds the limit.
    /// A zero limit disables compact; `options.prune_blobs` controls prune-only use.
    /// The callback receives the live source digests before any data is read,
    /// and may populate the backend. The same loaded inode tree is then used
    /// to write at most one final bootstrap. A no-op writes nothing.
    pub fn repack(
        &self,
        options: IncrementalWriterOptions,
        compact_max_blobs: usize,
        prepare: impl FnOnce(&RepackResult) -> Result<()>,
    ) -> Result<RepackResult> {
        IncrementalWriter::repack_from_reader(
            self.reader.clone(),
            &self.repack_backend(),
            &self.address_layout,
            options,
            compact_max_blobs,
            prepare,
        )
    }

    fn repack_backend(&self) -> writer::RepackBackend<'_> {
        writer::RepackBackend::new(self.backend.as_ref(), self.cache_dir.as_deref())
    }

    /// Return the bootstrap file backing this core.
    pub fn bootstrap(&self) -> &File {
        &self.bootstrap
    }

    /// Return the metrics of this core alone: every backend read, cache fill
    /// and prefetch of it, counters an embedder reads directly or gathers
    /// from the registry for its own stats endpoint.
    pub fn metrics(&self) -> &Arc<Metrics> {
        self.reader.metrics()
    }

    /// Return the recorder of this core's on-demand chunk group record, the
    /// one [`ondemand_snapshot`] and [`ondemand_json`] read.
    ///
    /// [`ondemand_snapshot`]: Self::ondemand_snapshot
    /// [`ondemand_json`]: Self::ondemand_json
    pub fn ondemand_recorder(&self) -> &Arc<OndemandRecorder> {
        &self.ondemand_recorder
    }

    /// Return the blob backend serving this core, e.g. to replace its
    /// registry credentials.
    pub fn backend(&self) -> &Arc<dyn Backend> {
        &self.backend
    }

    /// Return the size of the flattened device view.
    pub fn flat_size(&self) -> u64 {
        self.address_layout.size()
    }

    /// Return the core-owned `/dev/zero` fd used for zero-filled ranges.
    pub fn zero_fd(&self) -> RawFd {
        self.zero_file.as_raw_fd()
    }

    /// Fetch `[offset, offset + len)` in the flattened device view and return
    /// mmap-ready ranges. The bootstrap is exposed at the beginning of the
    /// view, and gaps between blob files are returned as `/dev/zero` ranges.
    pub fn fetch_flat_ranges(&self, offset: u64, len: u64) -> Result<Vec<Extent>> {
        self.resolve_flat_ranges(offset, len, FlatResolveMode::Fetch)
    }

    /// Fetch `[offset, offset + len)` and return the complete logical chunk
    /// groups intersecting it, clipped to each blob's device-table bounds.
    /// Bootstrap, holes and native raw blobs keep exact-range behavior.
    ///
    /// Only intersecting blobs are opened. Requested chunk groups are recorded
    /// on hits and misses; unrequested chunk groups are excluded even if warm.
    /// Extents are ordered and non-overlapping, cover the request clipped to
    /// [`Self::flat_size`], and may extend beyond the request. Zero length
    /// returns no extents; overflow and fetch failures return errors.
    ///
    /// Chunk group boundaries need not be host-page aligned. For mmap, fetch the
    /// whole faulting host page, then clip to the mapping window and complete
    /// host pages with aligned backing offsets. Never round into cold bytes;
    /// copy pages spanning different backing files.
    pub fn fetch_flat_chunk_group_ranges(&self, offset: u64, len: u64) -> Result<Vec<Extent>> {
        self.resolve_flat_ranges(offset, len, FlatResolveMode::FetchChunkGroups)
    }

    /// Probe `[offset, offset + len)` in the flattened device view without
    /// downloading missing blob data. Bootstrap and gaps are returned when
    /// ready; cold blob cache ranges are omitted, so the result may be
    /// discontinuous.
    /// Only blobs intersecting the requested range are opened. Opening a
    /// blob may load its metadata, but does not fetch missing payload data.
    pub fn probe_flat_ranges(&self, offset: u64, len: u64) -> Result<Vec<Extent>> {
        self.resolve_flat_ranges(offset, len, FlatResolveMode::Probe)
    }

    /// Return a stable snapshot of this core's on-demand chunk group record.
    pub fn ondemand_snapshot(&self) -> OndemandDocument {
        self.ondemand_recorder.snapshot()
    }

    /// Serialize this core's on-demand chunk group record as optimize-compatible JSON.
    pub fn ondemand_json(&self) -> String {
        self.ondemand_recorder.encode_json()
    }

    fn resolve_flat_ranges(
        &self,
        offset: u64,
        len: u64,
        mode: FlatResolveMode,
    ) -> Result<Vec<Extent>> {
        // Device geometry comes from the bootstrap. Resolving one range must
        // not prepare caches for unrelated devices, even on the first request.
        let segments = self.address_layout.segments(offset, len)?;
        let mut resolver = ExtentResolver::new(&self.blobs.reader, self.zero_file.as_raw_fd());
        if mode != FlatResolveMode::Probe {
            let specs: Vec<BlobRangeSpec> = segments
                .clone()
                .filter_map(|segment| match segment {
                    Segment::Blob { range, .. } => Some(range),
                    _ => None,
                })
                .collect();
            resolver.fetch_blobs(&specs)?;
        }
        for segment in segments {
            match segment {
                Segment::Bootstrap { offset, len } => {
                    resolver.push(Extent::new(self.bootstrap.as_raw_fd(), offset, len, offset))
                }
                Segment::Zero { offset, len } => {
                    resolver.push(Extent::new(self.zero_file.as_raw_fd(), 0, len, offset))
                }
                Segment::Blob { range, end } => match mode {
                    FlatResolveMode::Fetch => resolver.push_blob(range, ResolveMode::Fetch)?,
                    FlatResolveMode::Probe => resolver.push_blob(range, ResolveMode::Probe)?,
                    FlatResolveMode::FetchChunkGroups => {
                        resolver.push_blob_chunk_group_range(range, end)?
                    }
                },
            }
        }
        Ok(resolver.finish())
    }
}

impl Drop for NydusCore {
    /// Raise the background prefetch worker's interrupt flag so it stops
    /// starting new work after the core is gone, and refresh GC lock
    /// modification times even while a detached prefetch thread still holds an
    /// `Arc<BlobCaches>`.
    fn drop(&mut self) {
        if let Some(interrupt) = &self.prefetch_interrupt {
            interrupt.store(true, Ordering::Release);
        }

        self.reader.blob_caches().refresh_gc_locks();
    }
}
