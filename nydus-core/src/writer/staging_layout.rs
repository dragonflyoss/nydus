//! A decoded staging layout, encoded only after mutable sources are released.
use super::*;
use crate::build::bootstrap::patch_device_slots_and_uuid;
use nydus_format::erofs::{EROFS_BLOCK_SIZE, EROFS_DEVICESLOT_SIZE, EROFS_SUPER_OFFSET};
use serde::{Deserialize, Serialize};
use std::io::{BufReader, BufWriter, Read};
use std::os::unix::fs::PermissionsExt;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagingChunkGroup {
    chunk_lengths: Vec<u32>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StagingMeta {
    version: u32,
    chunk_size: u32,
    chunk_group_min_size: u32,
    compressor: String,
    digester: String,
    chunk_groups: Vec<StagingChunkGroup>,
}

impl StagingMeta {
    const VERSION: u32 = 1;
    const MAX_SIZE: u64 = 64 * 1024 * 1024;
}

#[derive(Default)]
pub struct EncodeOptions {
    /// Override the recorded chunk group compressor.
    pub compressor: Option<BlobMetadataCompressor>,
    /// Remove unreferenced blob references from bootstrap metadata.
    pub prune_blobs: bool,
    /// Compact when the number of unique live blobs exceeds this nonzero limit.
    pub compact_max_blobs: usize,
    /// Parent backend and decoded-cache configuration; required only for compact.
    pub config: Option<nydus_config::Config>,
}

pub(super) struct StagingLayoutState {
    file: File,
    blocks: u64,
    chunk_groups: Vec<StagingChunkGroup>,
    budget: StagingMetaBudget,
}

struct StagingMetaBudget {
    bytes: u64,
    limit: u64,
}

impl StagingMetaBudget {
    fn add_group(&mut self, lengths: &[u32]) -> std::io::Result<()> {
        // Compact JSON for StagingChunkGroup, plus a separator in the outer array.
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
                std::io::Error::new(
                    ErrorKind::InvalidInput,
                    "staging layout metadata exceeds size limit",
                )
            })?;
        Ok(())
    }
}

impl StagingLayoutState {
    fn new(file: File) -> Self {
        Self {
            file,
            blocks: 0,
            chunk_groups: Vec::new(),
            // Reserve the fixed staging metadata fields outside the group arrays.
            budget: StagingMetaBudget {
                bytes: 512,
                limit: StagingMeta::MAX_SIZE,
            },
        }
    }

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

impl IncrementalWriter {
    /// Write decoded data from mutable sources into `staging.data` without compression or
    /// payload digests. Retain the staging layout files after releasing the source.
    /// The commit does not sync files or directories:
    /// successful writes release the mutable source, but do not promise crash
    /// durability. The caller handles incomplete output and syncs the
    /// decoded files before publishing ready cache state. `staging.boot` is
    /// provisional, not mountable.
    /// The writer publishes `staging.data` atomically in the output directory.
    /// Later, [`StagingLayout::encode`] encodes these exact groups without rewriting
    /// the data or changing any inode chunk addresses.
    pub fn commit_staging_to_dir(self) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        fs::create_dir_all(&self.output_dir)?;
        let output_dir = self.output_dir.clone();
        if fs::symlink_metadata(output_dir.join(StagingLayout::DATA)).is_ok() {
            return Err(Error::InvalidParameter(
                "staging layout data already exists".to_string(),
            ));
        }
        let temporary = output_dir.join(".staging.data.tmp");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let staged = StagedFile(temporary);
        let result = self.write_staging_layout(file).and_then(|()| {
            fs::hard_link(&staged.0, output_dir.join(StagingLayout::DATA)).map_err(Into::into)
        });
        if result.is_err() {
            let _ = fs::remove_file(output_dir.join(StagingLayout::META));
        }
        result
    }

    fn write_staging_layout(mut self, file: File) -> Result<()> {
        if self
            .device_slots
            .iter()
            .any(|slot| slot.blob_id().is_ok_and(|id| id == StagingLayout::BLOB_ID))
        {
            return Err(Error::InvalidImage(
                "parent uses reserved staging layout blob ID".to_string(),
            ));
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
        self.save_bootstrap_file(StagingLayout::BOOTSTRAP, &bootstrap, false)?;
        let output_dir = self.output_dir.clone();
        drop(bootstrap);
        drop(self);
        save_output_file_with(&output_dir, StagingLayout::META, false, |file| {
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

/// A sealed decoded staging layout ready for deferred encoding.
pub struct StagingLayout {
    dir: PathBuf,
    meta: StagingMeta,
    data: File,
    reader: Arc<ErofsReader>,
    bootstrap: memmap2::MmapMut,
    slots: Vec<ErofsDeviceSlot>,
    device_index: Option<usize>,
    blocks: u64,
    compressor: BlobMetadataCompressor,
    digester: Option<BlobMetadataDigester>,
}

impl StagingLayout {
    pub const BOOTSTRAP: &'static str = "staging.boot";
    pub const DATA: &'static str = "staging.data";
    pub const META: &'static str = "staging.meta.json";
    pub const IMAGE_BOOTSTRAP: &'static str = "image.boot";
    pub const IMAGE_MANIFEST: &'static str = "image.manifest.json";
    pub const BLOB_ID: [u8; 32] = [0; 32];

    /// Open and validate the layout before writing any encoded bytes.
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
            "blake3" => Some(BlobMetadataDigester::Blake3),
            _ => {
                return Err(Error::InvalidImage(
                    "invalid staging layout digester".to_string(),
                ))
            }
        };
        let bootstrap_file = File::open(dir.join(StagingLayout::BOOTSTRAP))?;
        let reader = Arc::new(ErofsReader::open_metadata_only(
            &dir.join(StagingLayout::BOOTSTRAP),
        )?);
        if reader.sb_offset != EROFS_SUPER_OFFSET as usize
            || bootstrap_file.metadata()?.len() != reader.mmap.len() as u64
        {
            return Err(Error::InvalidImage(
                "staging layout requires a standalone bootstrap".to_string(),
            ));
        }
        // SAFETY: the sealed staging layout remains immutable through finalization.
        // Only patched device-table/checksum pages need private copies.
        let bootstrap = unsafe { memmap2::MmapOptions::new().map_copy(&bootstrap_file)? };
        let sb = reader.superblock();
        let offset = sb.devt_slotoff() as usize * EROFS_DEVICESLOT_SIZE;
        let mut slots = Vec::with_capacity(sb.extra_devices() as usize);
        let mut device_index = None;
        for index in 0..sb.extra_devices() as usize {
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
        if !metadata.is_file() || metadata.len() != blocks * 4096 {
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

    /// Encode to the supplied sink and publish image.boot and decoded sidecars.
    /// This does not publish the image or modify the input files.
    pub fn encode<W: Write>(self, sink: W, options: EncodeOptions) -> Result<()> {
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
        if options.compact_max_blobs > 0
            && imported
                .as_ref()
                .expect("compact enabled")
                .repack_blob_ids()?
                .len()
                > options.compact_max_blobs
        {
            // Compaction uses the imported writer, not the original encoded layout.
            drop(meta);
            drop(bootstrap);
            drop(slots);
            drop(device_ids);
            return compact_staging_layout(
                dir,
                &data,
                sink,
                options,
                &reader,
                imported.expect("compact enabled"),
            );
        }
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
                let size = lengths.iter().map(|len| *len as usize).sum();
                let mut payload = writer.take_source_buffer();
                payload.resize(size, 0);
                let mut block = first_block;
                let mut cursor = 0;
                let mut run_cursor = 0;
                let mut run_block = block;
                for &len in lengths {
                    cursor += len as usize;
                    block += u64::from(len).div_ceil(4096);
                    if len % 4096 != 0 {
                        data.read_exact_at(&mut payload[run_cursor..cursor], run_block * 4096)?;
                        run_cursor = cursor;
                        run_block = block;
                    }
                }
                if run_cursor < cursor {
                    data.read_exact_at(&mut payload[run_cursor..cursor], run_block * 4096)?;
                }
                writer.write_placed_group(first_block, lengths, payload)?;
                first_block = block;
            }
            writer.finish()?;
            let finished = finish_upper_blob(writer)?;
            if finished.blob_blocks != blocks
                || finished.blob_metadata.chunk_group_count() != meta.chunk_groups.len()
            {
                return Err(Error::InvalidImage(
                    "encoded staging layout changed".to_string(),
                ));
            }
            let upper_digest = finished.full_blob_digest;
            if device_ids.is_none() {
                slots[index].set_blob_id(&upper_digest);
                patch_device_slots_and_uuid(&mut bootstrap, &slots)?;
            }
            let digest = hex::encode(upper_digest);
            publish_sidecar(dir, &digest, &finished.blob_metadata)?;
            publish_decoded(
                dir,
                &dir.join(StagingLayout::DATA),
                &digest,
                &finished.blob_metadata,
            )?;
            Some(upper_digest)
        } else {
            None
        };
        if let Some(device_ids) = device_ids {
            let mut imported = imported.expect("prune enabled");
            if let Some(upper_digest) = upper_digest {
                for slot in &mut imported.device_slots {
                    if slot.blob_id()? == StagingLayout::BLOB_ID {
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

fn publish_bootstrap(dir: &Path, bootstrap: &[u8]) -> Result<()> {
    save_output_file(dir, StagingLayout::IMAGE_BOOTSTRAP, bootstrap, true)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

// A published layout is immutable. Only nydusify writes image.manifest.json.
fn ensure_not_published(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir.join(StagingLayout::IMAGE_MANIFEST)) {
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
        Ok(_) => Err(Error::InvalidParameter(
            "staging layout already has image.manifest.json".to_string(),
        )),
    }
}

fn publish_sidecar(dir: &Path, digest: &str, metadata: &BlobMetadata) -> Result<()> {
    save_output_file_with(
        dir,
        &format!("{digest}{}", BlobMetadata::SUFFIX),
        true,
        |file| {
            metadata.write_to(file)?;
            Ok(())
        },
    )
}

fn publish_decoded(dir: &Path, source: &Path, digest: &str, metadata: &BlobMetadata) -> Result<()> {
    // Publish a new inode through rename; retries must not truncate an inode
    // already hardlinked into the snapshotter's cache.
    let (temporary, file) = create_temp_file(dir, "decoded-link")?;
    let staged = StagedFile(temporary);
    drop(file);
    fs::remove_file(&staged.0)?;
    fs::hard_link(source, &staged.0)?;
    fs::rename(&staged.0, dir.join(format!("{digest}.blob.data")))?;
    let (temporary, file) = create_temp_file(dir, "ready-map")?;
    let staged = StagedFile(temporary);
    drop(file);
    nydus_storage::chunk_group_map::ChunkGroupMap::create_ready(
        &staged.0,
        metadata.chunk_group_count(),
    )?;
    fs::rename(&staged.0, dir.join(format!("{digest}.group.map")))?;
    Ok(())
}

fn compact_staging_layout<W: Write>(
    dir: &Path,
    data: &File,
    sink: W,
    options: EncodeOptions,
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
    let cache_options = crate::CacheOptions::from(&config.storage);
    let fallback_reader = std::cell::OnceCell::<ErofsReader>::new();
    let parent_reader = || -> std::io::Result<&ErofsReader> {
        if fallback_reader.get().is_none() {
            let backend =
                <dyn nydus_backend::Backend>::new(&config, Arc::new(crate::Metrics::new()), None)?;
            let reader = ErofsReader::open_bootstrap(
                &dir.join(StagingLayout::BOOTSTRAP),
                backend,
                config.storage.dir.as_deref(),
                None,
                cache_options,
            )?;
            // Single-threaded repack; no background prefetch or filesystem view.
            assert!(fallback_reader.set(reader).is_ok());
        }
        Ok(fallback_reader.get().expect("fallback reader initialized"))
    };
    let infos = reader.blob_infos()?;
    let (cache_path, cache) = create_temp_file(dir, "compact-cache")?;
    let staged_cache = StagedFile(cache_path);
    cache.set_permissions(fs::Permissions::from_mode(0o600))?;
    let cache = Arc::new(cache);
    let cache_output = cache.clone();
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
        nydus_storage::cache::write_decoded_group(&cache_output, first, lengths, payload)?;
        Ok(())
    });
    imported.prepare_compact_output();
    imported.compact_decoded(reader, &mut output, |nid, inode, source, offset, dst| {
        // The new blob always has an explicit device. Device zero
        // may instead refer to flattened parent data or bootstrap-local bytes.
        if source.device_id > 0
            && infos
                .get(usize::from(source.device_id) - 1)
                .is_some_and(|info| info.blob_id == StagingLayout::BLOB_ID)
        {
            data.read_exact_at(
                dst,
                source.blkaddr.checked_mul(4096).ok_or_else(|| {
                    Error::Overflow("staging layout chunk address overflow".to_string())
                })?,
            )?;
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
    cache.set_len(finished.blob_blocks * 4096)?;
    cache.sync_all()?;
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
    publish_decoded(dir, &staged_cache.0, &digest, &finished.blob_metadata)?;
    publish_bootstrap(dir, &bootstrap)
}

struct StagedFile(PathBuf);

impl Drop for StagedFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn staging_meta_limit_is_checked_before_writing_the_next_group() {
        let mut state = StagingLayoutState::new(tempfile::tempfile().unwrap());
        let lengths = [9, 10, 4096, 100_000];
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
            .write_chunk_group(state.blocks, &[4096], &[42; 4096])
            .is_err());
        assert_eq!(state.chunk_groups.len(), 1);
        assert_eq!(state.file.metadata().unwrap().len(), len);
    }
}
