//! A decoded staging layout, packed only after mutable sources are released.

use memmap2::MmapMut;
use nydus_config::Config;
use nydus_error::{Context, Error, Result};
use nydus_format::blob::{BlobMetadata, BlobMetadataCompressor, BlobMetadataDigester};
use nydus_format::erofs::{
    ErofsDeviceSlot, EROFS_BLOB_ID_SIZE, EROFS_BLOCK_SIZE, EROFS_DEVICESLOT_SIZE,
    EROFS_SUPER_OFFSET,
};
use nydus_storage::chunk_group_map::ChunkGroupMap;
use serde::{Deserialize, Serialize};
use std::cell::OnceCell;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::build::blob_chunk::{
    validate_chunk_group_min_size, validate_chunk_size, BlobLayout, BlobWriter,
};
use crate::build::bootstrap::{patch_device_slots_and_uuid, BootstrapBuilder};
use crate::reader::ErofsReader;
use crate::{CacheOptions, Metrics};

use super::{
    create_temp_file, finish_upper_blob, save_output_file, save_output_file_with,
    IncrementalWriter, IncrementalWriterOptions, OutputSync, ParentMode,
};

/// File permissions applied to private staging and compacted data files.
const STAGING_FILE_MODE: u32 = 0o600;

/// Single chunk group entry serialized in `staging.meta.json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagingChunkGroup {
    /// Unpadded byte lengths of the chunks belonging to this group.
    chunk_lengths: Vec<u32>,
}

/// Versioned metadata document serialized to `staging.meta.json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagingMeta {
    /// Metadata schema version.
    version: u32,

    /// Maximum file chunk size in bytes.
    chunk_size: u32,

    /// Minimum chunk group span in bytes.
    chunk_group_min_size: u32,

    /// Recorded chunk group compressor name (`none`, `lz4`, or `zstd`).
    compressor: String,

    /// Recorded chunk group digester name (`blake3` or `none`).
    digester: String,

    /// Ordered chunk group descriptors matching `staging.data`.
    chunk_groups: Vec<StagingChunkGroup>,
}

/// Implements [`StagingMeta`].
impl StagingMeta {
    /// Current schema version of `staging.meta.json`.
    const VERSION: u32 = 1;

    /// Maximum accepted byte size of `staging.meta.json`.
    const MAX_SIZE: u64 = 64 * 1024 * 1024;
}

/// Options controlling [`StagingLayout::pack`].
#[derive(Debug, Clone, Default)]
pub struct PackOptions {
    /// Overrides the chunk group compressor recorded in `staging.meta.json`.
    pub compressor: Option<BlobMetadataCompressor>,

    /// Removes unreferenced blob references from bootstrap metadata.
    pub prune_blobs: bool,

    /// Compacts all live data blobs into one when their count exceeds this
    /// nonzero limit.
    pub compact_max_blobs: usize,

    /// Parent backend and decoded-cache configuration; required only when
    /// compaction is triggered.
    pub config: Option<Config>,
}

/// Mutable state collected while writing decoded chunks into `staging.data`.
pub(super) struct StagingLayoutState {
    /// Open temporary staging data file receiving 4 KiB-aligned chunks.
    file: File,

    /// Next logical block index expected in `staging.data`.
    blocks: u64,

    /// Chunk group lengths recorded in write order.
    chunk_groups: Vec<StagingChunkGroup>,

    /// Running byte budget guarding against oversized `staging.meta.json`.
    budget: StagingMetaBudget,
}

/// Running compact-JSON byte budget for [`StagingMeta`].
struct StagingMetaBudget {
    /// Estimated serialized byte count accumulated so far.
    bytes: u64,

    /// Maximum permitted byte count.
    limit: u64,
}

/// Implements [`StagingMetaBudget`].
impl StagingMetaBudget {
    /// Fixed byte reservation for top-level `staging.meta.json` fields outside
    /// the `chunk_groups` array.
    const FIXED_OVERHEAD: u64 = 512;

    /// Accounts for one chunk group's compact JSON encoding and rejects it if
    /// the metadata limit would be exceeded.
    fn add_group(&mut self, lengths: &[u32]) -> Result<()> {
        let digits: u64 = lengths
            .iter()
            .map(|len| u64::from(len.checked_ilog10().unwrap_or(0) + 1))
            .sum();
        let bytes = b"{\"chunk_lengths\":[]},".len() as u64
            + digits
            + lengths.len().saturating_sub(1) as u64;
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .filter(|bytes| *bytes <= self.limit)
            .ok_or_else(|| {
                Error::InvalidImage("staging layout metadata exceeds size limit".to_string())
            })?;
        Ok(())
    }
}

/// Implements [`StagingLayoutState`].
impl StagingLayoutState {
    /// Creates an empty staging state backed by `file`.
    fn new(file: File) -> Self {
        Self {
            file,
            blocks: 0,
            chunk_groups: Vec::new(),
            budget: StagingMetaBudget {
                bytes: StagingMetaBudget::FIXED_OVERHEAD,
                limit: StagingMeta::MAX_SIZE,
            },
        }
    }

    /// Writes one decoded chunk group at `first_block` and records its lengths.
    pub(super) fn write_chunk_group(
        &mut self,
        first_block: u64,
        lengths: &[u32],
        payload: &[u8],
    ) -> Result<()> {
        if first_block != self.blocks {
            return Err(Error::InvalidImage(
                "invalid staging layout group order".to_string(),
            ));
        }

        self.budget.add_group(lengths)?;
        self.blocks =
            nydus_storage::cache::write_decoded_group(&self.file, first_block, lengths, payload)
                .context("failed to write staging layout data")?;
        self.chunk_groups.push(StagingChunkGroup {
            chunk_lengths: lengths.to_vec(),
        });
        Ok(())
    }
}

/// Implements deferred staging commits on [`IncrementalWriter`].
impl IncrementalWriter {
    /// Writes decoded data from mutable sources into `staging.data` without
    /// compression or payload digests, retaining the staging layout files after
    /// releasing the source.
    ///
    /// The commit does not sync files or directories: successful writes release
    /// the mutable source without promising crash durability. Callers handle
    /// incomplete output, and [`StagingLayout::pack`] syncs decoded files
    /// before publishing ready cache state. `staging.boot` is provisional and
    /// not mountable.
    ///
    /// `staging.data` is published atomically in `output_dir`. Later,
    /// [`StagingLayout::pack`] packs these exact groups without rewriting the
    /// data or changing any inode chunk addresses.
    pub fn commit_staging(self) -> Result<()> {
        fs::create_dir_all(&self.output_dir)?;
        let output_dir = self.output_dir.clone();
        if fs::symlink_metadata(output_dir.join(StagingLayout::DATA)).is_ok() {
            return Err(Error::InvalidParameter(
                "staging layout data already exists".to_string(),
            ));
        }

        let (temporary, file) = create_temp_file(&output_dir, "staging-data")?;
        let staged = StagedFile(temporary);
        file.set_permissions(fs::Permissions::from_mode(STAGING_FILE_MODE))?;

        let result = self.write_staging_layout(file).and_then(|()| {
            fs::hard_link(&staged.0, output_dir.join(StagingLayout::DATA)).map_err(Into::into)
        });
        if result.is_err() {
            let _ = fs::remove_file(output_dir.join(StagingLayout::BOOTSTRAP));
            let _ = fs::remove_file(output_dir.join(StagingLayout::META));
        }
        result
    }

    /// Materializes staged writes into `file` and emits `staging.boot` and
    /// `staging.meta.json`.
    fn write_staging_layout(mut self, file: File) -> Result<()> {
        for slot in &self.device_slots {
            if slot.blob_id()? == StagingLayout::BLOB_ID {
                return Err(Error::InvalidImage(
                    "parent uses reserved staging layout blob ID".to_string(),
                ));
            }
        }

        self.staging_layout = Some(Arc::new(Mutex::new(StagingLayoutState::new(file))));
        let bootstrap = self.commit_inner()?;
        let state = self
            .staging_layout
            .take()
            .expect("staging layout state initialized");
        let StagingLayoutState {
            file,
            blocks,
            chunk_groups,
            ..
        } = Arc::try_unwrap(state)
            .map_err(|_| Error::Runtime("staging layout state still borrowed".to_string()))?
            .into_inner()
            .map_err(|_| Error::Runtime("staging layout lock poisoned".to_string()))?;

        let meta = StagingMeta {
            version: StagingMeta::VERSION,
            chunk_size: self.chunk_size,
            chunk_group_min_size: self.chunk_group_min_size,
            compressor: self.compressor.to_string(),
            digester: self
                .digester
                .map_or_else(|| "none".to_string(), |digester| digester.to_string()),
            chunk_groups,
        };
        self.save_bootstrap_file(StagingLayout::BOOTSTRAP, &bootstrap)?;

        let output_dir = self.output_dir.clone();
        drop(bootstrap);
        drop(self);

        save_output_file_with(&output_dir, StagingLayout::META, OutputSync::None, |file| {
            let mut writer = BufWriter::new(file);
            serde_json::to_writer(&mut writer, &meta)
                .map_err(|err| Error::Runtime(err.to_string()))?;
            writer.flush()?;
            Ok(())
        })?;
        file.set_len(blocks * u64::from(EROFS_BLOCK_SIZE))?;
        Ok(())
    }
}

/// Reads and deserializes `staging.meta.json` within [`StagingMeta::MAX_SIZE`].
fn read_staging_meta(path: &Path) -> Result<StagingMeta> {
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > StagingMeta::MAX_SIZE {
        return Err(Error::InvalidImage(
            "staging layout metadata exceeds size limit".to_string(),
        ));
    }
    serde_json::from_reader(BufReader::new(file.take(StagingMeta::MAX_SIZE + 1)))
        .map_err(|err| Error::InvalidImage(format!("invalid staging layout metadata: {err}")))
}

/// Parses all device slots from `bootstrap` and locates the optional
/// provisional staging slot carrying [`StagingLayout::BLOB_ID`].
fn read_device_slots(
    reader: &ErofsReader,
    bootstrap: &[u8],
) -> Result<(Vec<ErofsDeviceSlot>, Option<usize>)> {
    let sb = reader.superblock();
    let offset = sb.devt_slotoff() as usize * EROFS_DEVICESLOT_SIZE;
    let slot_count = sb.extra_devices() as usize;
    let mut slots = Vec::with_capacity(slot_count);
    let mut device_index = None;

    for index in 0..slot_count {
        let start = offset + index * EROFS_DEVICESLOT_SIZE;
        let bytes = bootstrap
            .get(start..start + EROFS_DEVICESLOT_SIZE)
            .ok_or_else(|| {
                Error::InvalidImage("truncated staging layout device table".to_string())
            })?;
        let slot = *ErofsDeviceSlot::from_bytes(bytes)?;
        if slot.blob_id()? == StagingLayout::BLOB_ID && device_index.replace(index).is_some() {
            return Err(Error::InvalidImage(
                "duplicate staging layout devices".to_string(),
            ));
        }
        slots.push(slot);
    }

    Ok((slots, device_index))
}

/// Validates every recorded chunk group against `meta`'s geometry and returns
/// the total logical block span of `staging.data`.
fn validate_chunk_groups(meta: &StagingMeta) -> Result<u64> {
    let mut blocks = 0u64;
    let block_size = u64::from(EROFS_BLOCK_SIZE);
    let min_span = u64::from(meta.chunk_group_min_size) / block_size;
    let max_span =
        u64::from(meta.chunk_size).max(u64::from(meta.chunk_group_min_size) * 4) / block_size;
    let group_count = meta.chunk_groups.len();

    for (index, chunk_group) in meta.chunk_groups.iter().enumerate() {
        let group = &chunk_group.chunk_lengths;
        if group.is_empty() || group.iter().any(|len| *len == 0 || *len > meta.chunk_size) {
            return Err(Error::InvalidImage(
                "invalid chunk group layout".to_string(),
            ));
        }

        let span = group
            .iter()
            .map(|len| u64::from(*len).div_ceil(block_size))
            .sum::<u64>();
        if span > max_span {
            return Err(Error::InvalidImage(
                "staging layout group exceeds geometry".to_string(),
            ));
        }
        if index + 1 < group_count && span < min_span {
            return Err(Error::InvalidImage(format!(
                "staging layout group {index} is shorter than the index stride"
            )));
        }

        blocks = blocks
            .checked_add(span)
            .filter(|end| *end <= u32::MAX as u64)
            .ok_or_else(|| {
                Error::InvalidImage("staging layout block count overflow".to_string())
            })?;
    }

    Ok(blocks)
}

/// Reads the unpadded concatenated payload of one staged chunk group starting
/// at `first_block`, coalescing contiguous block-aligned runs into single
/// `read_exact_at` calls, and returns the next logical block index.
fn read_staging_group(
    data: &File,
    first_block: u64,
    lengths: &[u32],
    payload: &mut Vec<u8>,
) -> Result<u64> {
    let block_size = u64::from(EROFS_BLOCK_SIZE);
    let size = lengths.iter().map(|len| *len as usize).sum();
    payload.resize(size, 0);

    let mut block = first_block;
    let mut cursor = 0usize;
    let mut run_cursor = 0usize;
    let mut run_block = block;

    for &len in lengths {
        cursor += len as usize;
        block += u64::from(len).div_ceil(block_size);
        if len % EROFS_BLOCK_SIZE != 0 {
            data.read_exact_at(&mut payload[run_cursor..cursor], run_block * block_size)?;
            run_cursor = cursor;
            run_block = block;
        }
    }
    if run_cursor < cursor {
        data.read_exact_at(&mut payload[run_cursor..cursor], run_block * block_size)?;
    }

    Ok(block)
}

/// Sealed decoded staging layout ready for deferred packing.
pub struct StagingLayout {
    /// Directory containing the staging inputs and receiving packed outputs.
    dir: PathBuf,

    /// Parsed metadata from `staging.meta.json`.
    meta: StagingMeta,

    /// Open handle to `staging.data`.
    data: File,

    /// Metadata-only EROFS reader over `staging.boot`.
    reader: Arc<ErofsReader>,

    /// Private copy-on-write mapping of `staging.boot` for in-place patching.
    bootstrap: MmapMut,

    /// Device slots parsed from `staging.boot`.
    slots: Vec<ErofsDeviceSlot>,

    /// Index of the provisional zero-ID staging device slot, if present.
    device_index: Option<usize>,

    /// Total logical blocks spanned by `staging.data`.
    blocks: u64,

    /// Recorded chunk group compressor.
    compressor: BlobMetadataCompressor,

    /// Recorded chunk group digester.
    digester: Option<BlobMetadataDigester>,
}

/// Implements [`StagingLayout`].
impl StagingLayout {
    /// Provisional bootstrap file written before deferred packing.
    pub const BOOTSTRAP: &'static str = "staging.boot";

    /// Decoded 4 KiB-aligned data file written before deferred packing.
    pub const DATA: &'static str = "staging.data";

    /// Versioned staging metadata JSON file written before deferred packing.
    pub const META: &'static str = "staging.meta.json";

    /// Finalized mountable bootstrap file written by [`Self::pack`].
    pub const IMAGE_BOOTSTRAP: &'static str = "image.boot";

    /// Published OCI image manifest written by `nydusify pack`.
    pub const IMAGE_MANIFEST: &'static str = "image.manifest.json";

    /// Reserved zero blob ID identifying the provisional upper device slot.
    pub const BLOB_ID: [u8; EROFS_BLOB_ID_SIZE] = [0; EROFS_BLOB_ID_SIZE];

    /// Opens and validates the staging layout in `dir` before producing any
    /// packed bytes.
    pub fn open(dir: &Path) -> Result<Self> {
        let meta = read_staging_meta(&dir.join(Self::META))?;
        let data = File::open(dir.join(Self::DATA))?;
        if meta.version != StagingMeta::VERSION {
            return Err(Error::InvalidImage(
                "unsupported staging layout version".to_string(),
            ));
        }

        validate_chunk_size(meta.chunk_size)?;
        validate_chunk_group_min_size(meta.chunk_group_min_size)?;
        let compressor = meta
            .compressor
            .parse::<BlobMetadataCompressor>()
            .map_err(|err| {
                Error::InvalidImage(format!("invalid staging layout compressor: {err}"))
            })?;
        let digester = match meta.digester.as_str() {
            "none" => None,
            other => Some(other.parse::<BlobMetadataDigester>().map_err(|err| {
                Error::InvalidImage(format!("invalid staging layout digester: {err}"))
            })?),
        };

        // Open and verify that `staging.boot` is a standalone bootstrap.
        let bootstrap_path = dir.join(Self::BOOTSTRAP);
        let bootstrap_file = File::open(&bootstrap_path)?;
        let reader = Arc::new(ErofsReader::open_metadata_only(&bootstrap_path)?);
        if reader.sb_offset != EROFS_SUPER_OFFSET as usize
            || bootstrap_file.metadata()?.len() != reader.mmap.len() as u64
        {
            return Err(Error::InvalidImage(
                "staging layout requires a standalone bootstrap".to_string(),
            ));
        }

        // SAFETY: the sealed staging layout remains immutable through
        // finalization; only patched device-table/checksum pages copy on write.
        let bootstrap = unsafe { memmap2::MmapOptions::new().map_copy(&bootstrap_file)? };
        let (slots, device_index) = read_device_slots(&reader, &bootstrap)?;
        let blocks = validate_chunk_groups(&meta)?;

        // Cross-check device-table span and backing file size against metadata.
        if let Some(index) = device_index {
            if slots[index].blocks() != blocks {
                return Err(Error::InvalidImage(
                    "staging layout device does not match layout".to_string(),
                ));
            }
        } else if !meta.chunk_groups.is_empty() {
            return Err(Error::InvalidImage(
                "parent-only staging layout has upper data".to_string(),
            ));
        }

        let metadata = data.metadata()?;
        if !metadata.is_file() || metadata.len() != blocks * u64::from(EROFS_BLOCK_SIZE) {
            return Err(Error::InvalidImage(
                "staging data length differs from layout".to_string(),
            ));
        }

        Ok(Self {
            dir: dir.to_path_buf(),
            meta,
            data,
            reader,
            bootstrap,
            slots,
            device_index,
            blocks,
            compressor,
            digester,
        })
    }

    /// Packs the staging layout into `sink` and writes `image.boot` plus ready
    /// decoded cache sidecars into the staging directory.
    ///
    /// This does not modify the `staging.*` inputs or write
    /// `image.manifest.json`.
    pub fn pack<W: Write>(self, sink: W, options: PackOptions) -> Result<()> {
        let Self {
            dir,
            meta,
            data,
            reader,
            mut bootstrap,
            mut slots,
            device_index,
            blocks,
            compressor,
            digester,
        } = self;
        let dir = dir.as_path();
        ensure_not_published(dir)?;

        let compressor = options.compressor.unwrap_or(compressor);
        let mut writer_options = IncrementalWriterOptions::new(dir.to_path_buf());
        writer_options.chunk_size = meta.chunk_size;
        writer_options.chunk_group_min_size = meta.chunk_group_min_size;
        writer_options.compressor = compressor;
        writer_options.digester = digester;

        // Import the provisional bootstrap when pruning or compaction is enabled.
        let mut imported = if options.prune_blobs || options.compact_max_blobs > 0 {
            Some(IncrementalWriter::from_reader(
                reader.clone(),
                writer_options,
                ParentMode::Compact,
            )?)
        } else {
            None
        };
        let device_ids = if let Some(writer) = imported.as_mut() {
            if device_index == Some(0) && blocks == 0 && writer.device_slots.len() == 1 {
                // Like an ordinary Full commit, retain the sole empty data device.
                None
            } else {
                writer.prune_parent_devices(writer.device_slots.len())?
            }
        } else {
            None
        };

        // Compact directly into the stream if live blobs exceed the limit.
        if options.compact_max_blobs > 0 {
            if let Some(writer) = imported.take() {
                if writer.repack_blob_ids()?.len() > options.compact_max_blobs {
                    // Compaction uses the imported writer, not the staged layout.
                    drop(meta);
                    drop(bootstrap);
                    drop(slots);
                    drop(device_ids);
                    return compact_staging_layout(dir, &data, sink, options, &reader, writer);
                }
                imported = Some(writer);
            }
        }

        // Pack the staged upper blob unless pruning dropped all references to it.
        let upper =
            device_index.filter(|&index| device_ids.as_ref().is_none_or(|ids| ids[index] != 0));
        let upper_digest = if let Some(index) = upper {
            let mut writer = BlobWriter::new(
                sink,
                meta.chunk_size,
                compressor,
                digester,
                true,
                BlobLayout::ChunkGroups {
                    chunk_group_min_size: meta.chunk_group_min_size,
                },
            )?;
            let mut first_block = 0;
            for chunk_group in &meta.chunk_groups {
                let lengths = &chunk_group.chunk_lengths;
                let mut payload = writer.take_source_buffer();
                let next_block = read_staging_group(&data, first_block, lengths, &mut payload)?;
                writer.write_placed_group(first_block, lengths, payload)?;
                first_block = next_block;
            }
            writer.finish()?;

            let finished = finish_upper_blob(writer)?;
            if finished.blob_blocks != blocks
                || finished.blob_metadata.chunk_group_count() != meta.chunk_groups.len()
            {
                return Err(Error::InvalidImage(
                    "packed staging layout does not match staging metadata".to_string(),
                ));
            }

            let upper_digest = finished.full_blob_digest;
            if device_ids.is_none() {
                slots[index].set_blob_id(&upper_digest);
                patch_device_slots_and_uuid(&mut bootstrap, &slots)?;
            }

            // Ensure staged decoded bytes are durable before publishing ready cache files.
            data.sync_all()?;

            let digest = hex::encode(upper_digest);
            publish_sidecar(dir, &digest, &finished.blob_metadata)?;
            publish_decoded(dir, &dir.join(Self::DATA), &digest, &finished.blob_metadata)?;
            Some(upper_digest)
        } else {
            None
        };

        // Emit the final mountable bootstrap (re-rendered if pruning remapped slots).
        if let (Some(device_ids), Some(mut imported)) = (device_ids, imported) {
            if let Some(upper_digest) = upper_digest {
                for slot in &mut imported.device_slots {
                    if slot.blob_id()? == Self::BLOB_ID {
                        slot.set_blob_id(&upper_digest);
                        break;
                    }
                }
            }
            let rendered = BootstrapBuilder::new(&mut imported.inodes)
                .epoch(imported.epoch)
                .device_slots(&imported.device_slots)
                .device_ids(Some(&device_ids))
                .build()?;
            return publish_bootstrap(dir, &rendered);
        }

        publish_bootstrap(dir, &bootstrap)
    }
}

/// Durably publishes `image.boot` and syncs the staging directory.
fn publish_bootstrap(dir: &Path, bootstrap: &[u8]) -> Result<()> {
    save_output_file(
        dir,
        StagingLayout::IMAGE_BOOTSTRAP,
        bootstrap,
        OutputSync::Data,
    )?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Rejects re-packing a staging layout that already carries `image.manifest.json`.
fn ensure_not_published(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir.join(StagingLayout::IMAGE_MANIFEST)) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
        Ok(_) => Err(Error::InvalidParameter(
            "staging layout already has image.manifest.json".to_string(),
        )),
    }
}

/// Durably publishes `<digest>.blob.meta` in `dir`.
fn publish_sidecar(dir: &Path, digest: &str, metadata: &BlobMetadata) -> Result<()> {
    save_output_file_with(
        dir,
        &format!("{digest}{}", BlobMetadata::SUFFIX),
        OutputSync::Data,
        |file| {
            metadata.write_to(file)?;
            Ok(())
        },
    )
}

/// Atomically publishes `<digest>.blob.data` (hard-linked from `source`) and a
/// fully ready `<digest>.group.map` using fresh directory entries so retries do
/// not mutate inodes already linked into a cache.
fn publish_decoded(dir: &Path, source: &Path, digest: &str, metadata: &BlobMetadata) -> Result<()> {
    let (temporary, file) = create_temp_file(dir, "decoded-link")?;
    let staged = StagedFile(temporary);
    drop(file);
    fs::remove_file(&staged.0)?;
    fs::hard_link(source, &staged.0)?;
    fs::rename(&staged.0, dir.join(format!("{digest}.blob.data")))?;

    ChunkGroupMap::create_ready(
        &dir.join(format!("{digest}.group.map")),
        metadata.chunk_group_count(),
    )?;
    Ok(())
}

/// Compacts all live parent and staged upper chunks into one streamed blob,
/// writing a fresh merged `<digest>.blob.data`, sidecar, ready map, and
/// `image.boot`.
fn compact_staging_layout<W: Write>(
    dir: &Path,
    data: &File,
    sink: W,
    options: PackOptions,
    reader: &ErofsReader,
    mut imported: IncrementalWriter,
) -> Result<()> {
    let config = options.config.ok_or_else(|| {
        Error::InvalidParameter("staging layout compact requires config".to_string())
    })?;
    if config.storage.dir.is_none() {
        return Err(Error::InvalidConfig(
            "staging layout compact requires storage.dir for lazy parent reads".to_string(),
        ));
    }

    let cache_options = CacheOptions::from(&config.storage);
    let fallback_reader = OnceCell::<ErofsReader>::new();
    let parent_reader = || -> Result<&ErofsReader> {
        if let Some(existing) = fallback_reader.get() {
            return Ok(existing);
        }
        let backend = <dyn nydus_backend::Backend>::new(&config, Arc::new(Metrics::new()), None)?;
        let opened = ErofsReader::open_bootstrap(
            &dir.join(StagingLayout::BOOTSTRAP),
            backend,
            config.storage.dir.as_deref(),
            None,
            cache_options,
        )?;
        Ok(fallback_reader.get_or_init(|| opened))
    };

    let infos = reader.blob_infos()?;
    let (decoded_path, decoded_file) = create_temp_file(dir, "compact-data")?;
    let staged_decoded = StagedFile(decoded_path);
    decoded_file.set_permissions(fs::Permissions::from_mode(STAGING_FILE_MODE))?;
    let decoded_file = Arc::new(decoded_file);
    let decoded_output = decoded_file.clone();

    imported.prepare_compact_chunk_size()?;
    let mut output = BlobWriter::new(
        sink,
        imported.chunk_size,
        imported.compressor,
        imported.digester,
        true,
        BlobLayout::ChunkGroups {
            chunk_group_min_size: imported.chunk_group_min_size,
        },
    )?;
    output.set_decoded_group_callback(move |first, lengths, payload| {
        nydus_storage::cache::write_decoded_group(&decoded_output, first, lengths, payload)?;
        Ok(())
    });

    let block_size = u64::from(EROFS_BLOCK_SIZE);
    imported.prepare_compact_output();
    imported.compact_decoded(reader, &mut output, |nid, inode, source, offset, dst| {
        // The new blob always has an explicit device; device zero may instead
        // refer to flattened parent data or bootstrap-local bytes.
        if source.device_id > 0
            && infos
                .get(usize::from(source.device_id) - 1)
                .is_some_and(|info| info.blob_id == StagingLayout::BLOB_ID)
        {
            let byte_offset = source.blkaddr.checked_mul(block_size).ok_or_else(|| {
                Error::Overflow("staging layout chunk address overflow".to_string())
            })?;
            data.read_exact_at(dst, byte_offset)?;
            return Ok(());
        }

        let len = dst.len();
        let written =
            parent_reader()?.write_file_data_to(nid, inode, offset, len as u32, &mut &mut *dst)?;
        if written != len {
            return Err(Error::InvalidImage("short compact parent read".to_string()));
        }
        Ok(())
    })?;

    let finished = finish_upper_blob(output)?;
    decoded_file.set_len(finished.blob_blocks * block_size)?;
    decoded_file.sync_all()?;

    imported.device_slots.push(ErofsDeviceSlot::with_blob_id(
        finished.blob_blocks,
        &finished.full_blob_digest,
    )?);
    let bootstrap = BootstrapBuilder::new(&mut imported.inodes)
        .epoch(imported.epoch)
        .device_slots(&imported.device_slots)
        .build()?;
    let digest = hex::encode(finished.full_blob_digest);

    publish_sidecar(dir, &digest, &finished.blob_metadata)?;
    publish_decoded(dir, &staged_decoded.0, &digest, &finished.blob_metadata)?;
    publish_bootstrap(dir, &bootstrap)
}

/// Removes a temporary file path on drop if it was not persisted or renamed.
struct StagedFile(PathBuf);

/// Implements [`Drop`] for [`StagedFile`].
impl Drop for StagedFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::bootstrap::patch_device_slots;
    use nydus_format::blob::BlobFooter;
    use tempfile::tempdir;

    #[test]
    fn staging_meta_limit_is_checked_before_writing_the_next_group() {
        let mut state = StagingLayoutState::new(tempfile::tempfile().unwrap());
        let lengths = [9, 10, EROFS_BLOCK_SIZE, 100_000];
        let chunk_group = StagingChunkGroup {
            chunk_lengths: lengths.to_vec(),
        };
        state.budget.limit =
            state.budget.bytes + serde_json::to_vec(&chunk_group).unwrap().len() as u64 + 1;
        let payload = vec![0; lengths.iter().sum::<u32>() as usize];
        state.write_chunk_group(0, &lengths, &payload).unwrap();
        assert_eq!(state.budget.bytes, state.budget.limit);
        let len = state.file.metadata().unwrap().len();
        assert!(state
            .write_chunk_group(
                state.blocks,
                &[EROFS_BLOCK_SIZE],
                &[42; EROFS_BLOCK_SIZE as usize]
            )
            .is_err());
        assert_eq!(state.chunk_groups.len(), 1);
        assert_eq!(state.file.metadata().unwrap().len(), len);
    }

    #[test]
    fn read_staging_group_coalesces_aligned_and_unaligned_runs() {
        let file = tempfile::tempfile().unwrap();
        let lengths = [EROFS_BLOCK_SIZE, EROFS_BLOCK_SIZE, 7, EROFS_BLOCK_SIZE, 3];
        let expected: Vec<u8> = (0..lengths.iter().sum::<u32>())
            .map(|i| (i % 251) as u8)
            .collect();
        let written_blocks =
            nydus_storage::cache::write_decoded_group(&file, 2, &lengths, &expected).unwrap();
        assert_eq!(written_blocks, 7);

        let mut actual = Vec::new();
        let next_block = read_staging_group(&file, 2, &lengths, &mut actual).unwrap();
        assert_eq!(next_block, 7);
        assert_eq!(actual, expected);
    }

    #[test]
    fn open_rejects_invalid_device_slots_and_non_standalone_bootstrap() {
        let dir = tempdir().unwrap();
        let mut writer =
            IncrementalWriter::create(IncrementalWriterOptions::new(dir.path().to_path_buf()))
                .unwrap();
        writer
            .replace_file(Path::new("file"), vec![1u8; EROFS_BLOCK_SIZE as usize])
            .unwrap();
        writer.commit_staging().unwrap();

        let boot_path = dir.path().join(StagingLayout::BOOTSTRAP);
        let valid_boot = fs::read(&boot_path).unwrap();

        let data_size = u64::from(EROFS_BLOCK_SIZE);
        let bootstrap_size = valid_boot.len() as u64;
        let footer = BlobFooter::new(
            0,
            data_size,
            data_size,
            bootstrap_size,
            crc32c::crc32c(&valid_boot),
            data_size + bootstrap_size,
            0,
            None,
        )
        .unwrap();
        let mut full_blob = vec![0u8; data_size as usize];
        full_blob.extend_from_slice(&valid_boot);
        footer.write_to(&mut full_blob).unwrap();
        fs::write(&boot_path, &full_blob).unwrap();
        assert!(StagingLayout::open(dir.path())
            .err()
            .unwrap()
            .to_string()
            .contains("standalone bootstrap"));

        let mut mismatched_slot_boot = valid_boot.clone();
        patch_device_slots(
            &mut mismatched_slot_boot,
            &[ErofsDeviceSlot::with_blob_id(99, &StagingLayout::BLOB_ID).unwrap()],
        )
        .unwrap();
        fs::write(&boot_path, &mismatched_slot_boot).unwrap();
        assert!(StagingLayout::open(dir.path())
            .err()
            .unwrap()
            .to_string()
            .contains("does not match layout"));

        let mut parent_only_boot = valid_boot;
        patch_device_slots(
            &mut parent_only_boot,
            &[ErofsDeviceSlot::with_blob_id(1, &[0x11u8; EROFS_BLOB_ID_SIZE]).unwrap()],
        )
        .unwrap();
        fs::write(&boot_path, &parent_only_boot).unwrap();
        assert!(StagingLayout::open(dir.path())
            .err()
            .unwrap()
            .to_string()
            .contains("parent-only staging layout has upper data"));
    }

    #[test]
    fn commit_staging_rejects_reserved_parent_blob_id_and_cleans_up_failures() {
        let parent_dir = tempdir().unwrap();
        let mut parent = IncrementalWriter::create(IncrementalWriterOptions::new(
            parent_dir.path().to_path_buf(),
        ))
        .unwrap();
        parent
            .replace_file(Path::new("seed"), b"seed".to_vec())
            .unwrap();
        parent.commit_staging().unwrap();

        let child_dir = tempdir().unwrap();
        let mut child = IncrementalWriter::open_metadata_only(
            &parent_dir.path().join(StagingLayout::BOOTSTRAP),
            IncrementalWriterOptions::new(child_dir.path().to_path_buf()),
        )
        .unwrap();
        child
            .replace_file(Path::new("next"), b"next".to_vec())
            .unwrap();
        assert!(child
            .commit_staging()
            .unwrap_err()
            .to_string()
            .contains("reserved staging layout blob ID"));
        assert!(!child_dir.path().join(StagingLayout::BOOTSTRAP).exists());
        assert!(!child_dir.path().join(StagingLayout::META).exists());
        assert!(!child_dir.path().join(StagingLayout::DATA).exists());

        let fail_dir = tempdir().unwrap();
        fs::create_dir(fail_dir.path().join(StagingLayout::META)).unwrap();
        let mut failing =
            IncrementalWriter::create(IncrementalWriterOptions::new(fail_dir.path().to_path_buf()))
                .unwrap();
        failing
            .replace_file(Path::new("data"), b"payload".to_vec())
            .unwrap();
        assert!(failing.commit_staging().is_err());
        assert!(!fail_dir.path().join(StagingLayout::BOOTSTRAP).exists());
        assert!(!fail_dir.path().join(StagingLayout::DATA).exists());
    }
}
