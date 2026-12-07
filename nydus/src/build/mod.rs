//! Building nydus images: chunking and compressing file data into blobs
//! ([`blob_chunk`]), constructing the inode tree ([`inode`], [`dir`]), and
//! rendering EROFS bootstraps ([`bootstrap`], [`image`]).
//!
//! [`build_image`] is the high-level entry point that converts a
//! directory tree into a nydus full blob.

pub mod merge;
pub mod tar;
mod tar_normalize;

pub use nydus_core::build::{blob_metadata_sidecar_path, save_blob_metadata_sidecar};

use std::collections::HashSet;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use nydus_core::build::blob_chunk::{BlobLayout, BlobWriter};
pub use nydus_core::build::blob_chunk::{
    ChunkDedup, DEFAULT_CHUNK_GROUP_MIN_SIZE, MAX_CHUNK_GROUP_MIN_SIZE,
};
use nydus_core::build::bootstrap::BootstrapBuilder;
use nydus_core::build::inode::{build_tree, choose_epoch, set_root_prefetch_blobs_xattr};
use nydus_core::build::{bootstrap, inode, HashingWriter};
use nydus_error::{Context, Error, Result};
use nydus_format::blob::{BlobFooter, BlobMetadata, BlobMetadataCompressor, BlobMetadataDigester};
use nydus_format::erofs::{
    ErofsDeviceSlot, ZErofsCompressor, EROFS_BLOB_ID_SIZE, EROFS_BLOCK_SIZE,
};
#[cfg(test)]
pub(crate) fn plain_blob_writer<W: Write>(writer: W, chunk_size: u32) -> BlobWriter<W> {
    BlobWriter::new(
        writer,
        chunk_size,
        BlobMetadataCompressor::None,
        Some(BlobMetadataDigester::Blake3),
        true,
        BlobLayout::ChunkGroups {
            chunk_group_min_size: (chunk_size / 2).max(EROFS_BLOCK_SIZE),
        },
    )
    .expect("valid test blob writer")
}

/// Native EROFS output: the full blob's data region is the raw layer device
/// the kernel reads at offset 0 (`device=` of a block-device mount), carries
/// no blob meta, and is never served on demand by the nydus daemons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeLayout {
    /// Uncompressed chunk-based files; every chunk starts on its own block of
    /// the device, tail padding included, so the device is the padded
    /// address space the chunk indexes address.
    Plain,
    /// z_erofs pclusters of this algorithm that the kernel decompresses, with
    /// small files packed into the shared fragment inode.
    Compressed(ZErofsCompressor),
}

/// Options for [`build_image`].
#[derive(Debug)]
pub struct BuildImageOptions {
    /// Source directory to convert. Should be canonicalized so entries match
    /// against `exclude`.
    source: PathBuf,
    /// File chunk size in bytes (a power of two, >= the block size, and
    /// block-aligned).
    chunk_size: u32,
    /// Chunk group minimum size in bytes (a power of two between one block
    /// and [`MAX_CHUNK_GROUP_MIN_SIZE`]): the least address space any chunk
    /// group but a blob's last spans. A chunk of at least this size is a group of its
    /// own, so its encoded bytes are one frame addressable by its digest;
    /// smaller chunks are packed into shared groups spanning one to four
    /// times it, closed at content-defined boundaries.
    chunk_group_min_size: u32,
    /// Algorithm to compress data chunks.
    compressor: BlobMetadataCompressor,
    /// Chunk digest algorithm recorded in the blob meta, `None` for none.
    digester: Option<BlobMetadataDigester>,
    /// Caller-assigned blob id (device slot tag and store file name). When
    /// set, no sha256 pass is made over the data region or the full blob.
    blob_id: Option<[u8; EROFS_BLOB_ID_SIZE]>,
    /// Canonicalized paths inside `source` to omit from the image.
    excludes: HashSet<PathBuf>,
    /// Also render the standalone bootstrap — its device slot references the
    /// full blob digest — for the caller to persist.
    render_standalone_bootstrap: bool,
    /// Native EROFS output instead of chunk groups (see
    /// [`NativeLayout`]). `compressor` and `digester` do not apply;
    /// `chunk_size` only applies to [`NativeLayout::Plain`].
    native: Option<NativeLayout>,
    /// Native output only: files of at least this many bytes start on this
    /// boundary of the layer data (0 disables alignment) so fixed-offset
    /// block dedup sees stable blocks.
    z_data_alignment: u32,
    /// Alias identical chunks within the blob instead of storing each
    /// occurrence (see [`ChunkDedup`]); on by default, skipped when the
    /// layout or the digester cannot support it.
    chunk_dedup: ChunkDedup,
    /// Optional worker thread count for compression pipelines (`None` uses
    /// the layout's default).
    threads: Option<usize>,
}

/// The built image as the caller sees it: the digests, blob meta and footer
/// of the full blob whose bytes went into the writer.
pub struct Image {
    /// SHA256 of the compressed data region (the data blob digest), or the
    /// caller-assigned blob id.
    pub data_blob_digest: [u8; EROFS_BLOB_ID_SIZE],
    /// SHA256 of the whole full blob file, or the caller-assigned blob id.
    pub full_blob_digest: [u8; EROFS_BLOB_ID_SIZE],
    /// The embedded blob meta; `None` for native layers, which carry none.
    pub blob_metadata: Option<BlobMetadata>,
    pub blob_footer: BlobFooter,
    /// Rendered when requested, for the caller to persist.
    pub standalone_bootstrap: Option<Vec<u8>>,
    /// The chunk dedup level the build applied.
    pub chunk_dedup: ChunkDedup,
    /// How many chunks were aliased to an earlier copy.
    pub chunk_dedup_hits: u64,
    /// The un-compressed bytes those chunks would have occupied.
    pub chunk_dedup_bytes_saved: u64,
}

/// Implement BuildImageOptions.
impl BuildImageOptions {
    /// Creates validated build options: the chunk geometry is checked here,
    /// so a constructed `BuildImageOptions` is valid by definition and
    /// callers fail fast before creating output files.
    pub fn new(
        source: PathBuf,
        chunk_size: u32,
        compressor: BlobMetadataCompressor,
        excludes: HashSet<PathBuf>,
        render_standalone_bootstrap: bool,
    ) -> Result<Self> {
        // Validate the file chunk size: a power of two of whole blocks.
        if chunk_size < EROFS_BLOCK_SIZE {
            return Err(Error::InvalidParameter(format!(
                "chunk size {chunk_size} must be >= block size {EROFS_BLOCK_SIZE}"
            )));
        }

        if !chunk_size.is_power_of_two() {
            return Err(Error::InvalidParameter(format!(
                "chunk size {chunk_size} must be a power of two"
            )));
        }

        if chunk_size % EROFS_BLOCK_SIZE != 0 {
            return Err(Error::InvalidParameter(format!(
                "chunk size {chunk_size} must be block aligned"
            )));
        }

        Ok(Self {
            source,
            chunk_size,
            chunk_group_min_size: DEFAULT_CHUNK_GROUP_MIN_SIZE,
            compressor,
            digester: Some(BlobMetadataDigester::Blake3),
            blob_id: None,
            excludes,
            render_standalone_bootstrap,
            native: None,
            z_data_alignment: 0,
            chunk_dedup: ChunkDedup::LoneChunk,
            threads: None,
        })
    }

    /// Sets the chunk group minimum size: a power of two between one block
    /// and [`MAX_CHUNK_GROUP_MIN_SIZE`] (the default is
    /// [`DEFAULT_CHUNK_GROUP_MIN_SIZE`], 2 MiB, independent of the chunk size).
    /// Every chunk group but a blob's last spans at least this much:
    /// a chunk of at least this size stands
    /// alone, smaller chunks are packed until the pack does.
    pub fn with_chunk_group_min_size(mut self, chunk_group_min_size: u32) -> Result<Self> {
        if !chunk_group_min_size.is_power_of_two()
            || !(EROFS_BLOCK_SIZE..=MAX_CHUNK_GROUP_MIN_SIZE).contains(&chunk_group_min_size)
        {
            return Err(Error::InvalidParameter(format!(
                "chunk group minimum size {chunk_group_min_size} must be a power of two between {EROFS_BLOCK_SIZE} and {MAX_CHUNK_GROUP_MIN_SIZE} bytes"
            )));
        }
        self.chunk_group_min_size = chunk_group_min_size;
        Ok(self)
    }

    /// The chunk group minimum size in bytes (see
    /// [`Self::with_chunk_group_min_size`]).
    pub fn chunk_group_min_size(&self) -> u32 {
        self.chunk_group_min_size
    }

    /// Selects the chunk digest algorithm; `None` skips chunk hashing.
    pub fn with_digester(mut self, digester: Option<BlobMetadataDigester>) -> Self {
        self.digester = digester;
        self
    }

    /// Aliases identical chunks at `level` within the blob instead of storing
    /// each occurrence (see [`ChunkDedup`]). Lone-chunk dedup is the default;
    /// a layout or digester that cannot support it falls back to
    /// [`ChunkDedup::Off`] when the writer is created.
    pub fn with_chunk_dedup(mut self, level: ChunkDedup) -> Self {
        self.chunk_dedup = level;
        self
    }

    /// The chunk dedup level the build applies.
    pub fn chunk_dedup(&self) -> ChunkDedup {
        self.chunk_dedup
    }

    /// Names the blob up front instead of by its sha256, skipping both
    /// data-region and full-blob hashing. The caller vouches for the id being
    /// unique for this content and build configuration. Only local stores
    /// resolve such a blob: the device slot tag is the file name under
    /// `--blob-dir`, whereas a registry serves blobs by their real digest.
    pub fn with_blob_id(mut self, blob_id: Option<[u8; EROFS_BLOB_ID_SIZE]>) -> Self {
        self.blob_id = blob_id;
        self
    }

    /// The caller-assigned blob id, if any.
    pub fn blob_id(&self) -> Option<[u8; EROFS_BLOB_ID_SIZE]> {
        self.blob_id
    }

    /// Sets the compression worker thread count (`None` uses the default).
    pub fn with_threads(mut self, threads: Option<usize>) -> Self {
        self.threads = threads.filter(|&n| n > 0);
        self
    }

    /// Selects native EROFS output (see [`NativeLayout`]) with the given
    /// data alignment (a power of two multiple of the block size, or 0).
    pub fn with_native(mut self, layout: NativeLayout, data_alignment: u32) -> Result<Self> {
        if data_alignment != 0
            && (!data_alignment.is_power_of_two() || data_alignment % EROFS_BLOCK_SIZE != 0)
        {
            return Err(Error::InvalidParameter(format!(
                "erofs data alignment {data_alignment} must be a power of two multiple of the block size"
            )));
        }
        self.native = Some(layout);
        self.z_data_alignment = data_alignment;
        Ok(self)
    }

    /// The native layout when the options select native output.
    pub fn native(&self) -> Option<NativeLayout> {
        self.native
    }

    /// The z_erofs pcluster algorithm when the options select compressed
    /// native output.
    pub fn z_erofs(&self) -> Option<ZErofsCompressor> {
        match self.native {
            Some(NativeLayout::Compressed(algorithm)) => Some(algorithm),
            Some(NativeLayout::Plain) | None => None,
        }
    }
}

/// Builds the nydus image described by `options`, streaming the full blob
/// (`[data][bootstrap][blob meta][footer]`) into `writer` strictly in order,
/// and returns the built [`Image`]. The data region is chunk-based block
/// groups, or the raw layer device with [`BuildImageOptions::with_native`]
/// (then without a blob meta region).
pub fn build_image(options: &BuildImageOptions, writer: impl Write) -> Result<Image> {
    match options.native {
        Some(NativeLayout::Compressed(_)) => {
            let mut blob_writer = options.z_blob_writer(writer)?;
            let inodes = build_tree(
                &options.source,
                &mut blob_writer,
                options.chunk_size,
                &options.excludes,
            )?;
            finish_z_image(inodes, blob_writer, options)
        }
        Some(NativeLayout::Plain) | None => {
            let mut blob_writer = options.chunk_blob_writer(writer)?;
            let inodes = build_tree(
                &options.source,
                &mut blob_writer,
                options.chunk_size,
                &options.excludes,
            )?;
            finish_image(inodes, blob_writer, options)
        }
    }
}

/// Builds the nydus image by streaming one OCI layer tarball (gzip or plain)
/// straight into `writer`: file data is chunked (or compressed into
/// pclusters) as each tar entry is read, so no rootfs is staged on disk.
pub fn build_image_from_tar_layer(
    options: &BuildImageOptions,
    layer: &Path,
    writer: impl Write,
) -> Result<Image> {
    match options.native {
        Some(NativeLayout::Compressed(_)) => {
            let mut blob_writer = options.z_blob_writer(writer)?;
            let inodes = tar::build_tar_layer_tree(layer, &mut blob_writer, options.chunk_size)?;
            finish_z_image(inodes, blob_writer, options)
        }
        Some(NativeLayout::Plain) | None => {
            let mut blob_writer = options.chunk_blob_writer(writer)?;
            let inodes = tar::build_tar_layer_tree(layer, &mut blob_writer, options.chunk_size)?;
            finish_image(inodes, blob_writer, options)
        }
    }
}

/// z_erofs pcluster size: 64KiB, the erofs-utils default and the sweet spot
/// between read amplification and request count for file-backed mounts.
pub const EROFS_PCLUSTER_SIZE: u32 = 64 * 1024;
/// Regular files up to this size are packed into the fragment inode so
/// neighbouring small files share pclusters (one read serves many of them).
pub const EROFS_FRAGMENT_THRESHOLD: u64 = EROFS_PCLUSTER_SIZE as u64;

/// Block address the layer data is mapped at in a single-layer image (moved
/// up by [`bootstrap::fit_z_devices_past_bootstrap`] when the bootstrap is
/// larger).
const Z_LAYER_BASE_BLKADDR: u64 = bootstrap::FLATTENED_BLOB_ALIGNMENT / EROFS_BLOCK_SIZE as u64;

impl BuildImageOptions {
    /// A blob writer in z_erofs mode over `writer`: pclusters of the selected
    /// algorithm, fragments, the configured data alignment, and a sha256
    /// pass over the output unless the blob is named up front.
    fn z_blob_writer<W: Write>(&self, writer: W) -> Result<BlobWriter<ZDataWriter<W>>> {
        let algorithm = self
            .z_erofs()
            .ok_or_else(|| Error::InvalidParameter("z_erofs output not selected".to_string()))?;
        BlobWriter::new(
            ZDataWriter::new(writer, self.blob_id.is_none()),
            self.chunk_size,
            BlobMetadataCompressor::None,
            None,
            false,
            BlobLayout::ZErofs {
                algorithm,
                pcluster: EROFS_PCLUSTER_SIZE,
                base_blkaddr: Z_LAYER_BASE_BLKADDR,
                fragment_threshold: EROFS_FRAGMENT_THRESHOLD,
                data_alignment: self.z_data_alignment,
                data_alignment_threshold: u64::from(self.z_data_alignment),
            },
        )
        .map(|w| w.with_threads(self.threads))
    }

    /// A chunk-based blob writer over `writer`: compressed chunk groups with
    /// blob meta, or with [`NativeLayout::Plain`] the padded chunks written
    /// straight to the device (no chunk groups, no blob meta, no digests).
    fn chunk_blob_writer<W: Write>(&self, writer: W) -> Result<BlobWriter<W>> {
        let layout = if self.native == Some(NativeLayout::Plain) {
            BlobLayout::RawDevice {
                data_alignment: self.z_data_alignment,
                data_alignment_threshold: u64::from(self.z_data_alignment),
            }
        } else {
            // One knob: a chunk of at least the minimum size stands alone,
            // smaller ones are packed until the pack spans it.
            BlobLayout::ChunkGroups {
                chunk_group_min_size: self.chunk_group_min_size,
            }
        };
        Ok(BlobWriter::new(
            writer,
            self.chunk_size,
            self.compressor,
            self.digester,
            self.blob_id.is_none(),
            layout,
        )?
        .with_chunk_dedup(self.chunk_dedup)
        .with_threads(self.threads))
    }
}

/// Back half of a z_erofs build: flushes the packed inode and the data,
/// renders the single-layer bootstrap around it, and completes the writer's
/// output into a full blob `[layer data][bootstrap][footer]` with no blob
/// meta. The layer data stays at offset 0, so the file doubles as the raw
/// `device=` of a kernel mount; the tail lets `check`, `merge` and local
/// stores locate the bootstrap like in any other blob.
fn finish_z_image<W: Write>(
    mut inodes: Vec<inode::InodeInfo>,
    mut blob_writer: BlobWriter<ZDataWriter<W>>,
    options: &BuildImageOptions,
) -> Result<Image> {
    // Same epoch rule as finish_image; the packed inode takes it too.
    let epoch = choose_epoch(&inodes);
    // The packed inode is a regular compressed file outside the directory
    // tree, reachable only through the superblock's packed_nid.
    let packed_index = match blob_writer.finish_z_packed()? {
        Some((meta, size)) => {
            let packed =
                inode::packed_inode(&inodes, meta.tail, meta.compressed_blocks, size, epoch);
            inodes.push(packed);
            Some(inodes.len() - 1)
        }
        None => None,
    };
    blob_writer.finish()?;
    let z_cfgs = blob_writer.z_compr_cfgs();
    // Every segment is committed now, so the per-file metadata is final.
    inode::resolve_z_files(&mut inodes)?;

    let blob_blocks = blob_writer.z_end_blkaddr() - Z_LAYER_BASE_BLKADDR;
    let (mut writer, _) = blob_writer.into_parts();
    let sealed = writer.seal_data().context("failed to flush layer data")?;
    if sealed.len != blob_blocks * EROFS_BLOCK_SIZE as u64 {
        return Err(Error::InvalidImage(format!(
            "z_erofs layer data is {} bytes, expected {} blocks",
            sealed.len, blob_blocks
        )));
    }
    // The embedded bootstrap names the data region (the full blob cannot
    // contain its own digest); the standalone one is retagged below.
    let data_tag = match (options.blob_id, sealed.digest) {
        (Some(id), _) => id,
        (None, Some(digest)) => digest,
        (None, None) => unreachable!("hashing is enabled whenever no blob id is given"),
    };
    let mut device_slots = [ErofsDeviceSlot::with_blob_id_and_mapped_blkaddr(
        blob_blocks,
        &data_tag,
        Z_LAYER_BASE_BLKADDR,
    )?];
    bootstrap::fit_z_devices_past_bootstrap(&mut inodes, epoch, &mut device_slots)?;
    let (footer, full_blob_digest, standalone_bootstrap) = if options.render_standalone_bootstrap {
        let mut bootstrap = BootstrapBuilder::new(&mut inodes)
            .epoch(epoch)
            .device_slots(&device_slots)
            .z_erofs(z_cfgs, packed_index)
            .build()?;
        drop(inodes);

        let footer =
            nydus_format::blob::finish_full_blob(&mut writer, sealed.len, Some(&bootstrap), None)?;
        let full_blob_digest = writer
            .finish()
            .context("failed to flush full blob")?
            .unwrap_or(data_tag);

        // Same metadata, same mapped address (the pcluster addresses in the inode
        // tails depend on it); only the slot tag changes to the full blob digest
        // that stores and registries serve the file under.
        let mapped_blkaddr = device_slots[0].mapped_blkaddr();
        device_slots[0] = ErofsDeviceSlot::with_blob_id_and_mapped_blkaddr(
            blob_blocks,
            &full_blob_digest,
            mapped_blkaddr,
        )?;
        bootstrap::patch_device_slots(&mut bootstrap, &device_slots)?;
        (footer, full_blob_digest, Some(bootstrap))
    } else {
        let footer = nydus_format::blob::finish_full_blob_streaming(
            &mut writer,
            sealed.len,
            Some(|mut out: &mut dyn Write| {
                BootstrapBuilder::new(&mut inodes)
                    .epoch(epoch)
                    .device_slots(&device_slots)
                    .z_erofs(z_cfgs, packed_index)
                    .write_to(&mut out)
                    .map_err(|e| nydus_format::Error::Io(io::Error::other(e.to_string())))?;
                Ok(())
            }),
            None,
        )?;
        drop(inodes);
        let full_blob_digest = writer
            .finish()
            .context("failed to flush full blob")?
            .unwrap_or(data_tag);
        (footer, full_blob_digest, None)
    };
    Ok(Image {
        data_blob_digest: data_tag,
        full_blob_digest,
        blob_metadata: None,
        blob_footer: footer,
        standalone_bootstrap,
        chunk_dedup: ChunkDedup::Off,
        chunk_dedup_hits: 0,
        chunk_dedup_bytes_saved: 0,
    })
}

/// The data region of a sealed [`ZDataWriter`].
struct SealedZData {
    /// Bytes written before sealing.
    len: u64,
    /// SHA256 of those bytes, unless hashing was disabled.
    digest: Option<[u8; EROFS_BLOB_ID_SIZE]>,
}

/// The writer under a z_erofs layer build: forwards everything to `inner`
/// while digesting the data region until [`ZDataWriter::seal_data`], and the
/// whole stream (the full blob) until [`ZDataWriter::finish`]. Both digests
/// are skipped when the blob is named up front.
struct ZDataWriter<W> {
    inner: W,
    data_hasher: Option<Sha256>,
    full_hasher: Option<Sha256>,
    data_len: u64,
    /// `false` once the data region is sealed.
    in_data: bool,
}

impl<W: Write> ZDataWriter<W> {
    fn new(inner: W, hash: bool) -> Self {
        Self {
            inner,
            data_hasher: hash.then(Sha256::new),
            full_hasher: hash.then(Sha256::new),
            data_len: 0,
            in_data: true,
        }
    }

    /// Ends the data region: everything written so far is the layer data,
    /// everything after is the full blob tail.
    fn seal_data(&mut self) -> io::Result<SealedZData> {
        self.inner.flush()?;
        assert!(self.in_data, "data region sealed once");
        self.in_data = false;
        Ok(SealedZData {
            len: self.data_len,
            digest: self.data_hasher.take().map(finalize_sha256),
        })
    }

    fn finish(mut self) -> io::Result<Option<[u8; EROFS_BLOB_ID_SIZE]>> {
        self.inner.flush()?;
        Ok(self.full_hasher.take().map(finalize_sha256))
    }
}

fn finalize_sha256(hasher: Sha256) -> [u8; EROFS_BLOB_ID_SIZE] {
    let mut digest = [0u8; EROFS_BLOB_ID_SIZE];
    digest.copy_from_slice(&hasher.finalize());
    digest
}

impl<W: Write> Write for ZDataWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        let buf = &buf[..written];
        if let Some(hasher) = self.full_hasher.as_mut() {
            hasher.update(buf);
        }
        if self.in_data {
            self.data_len += written as u64;
            if let Some(hasher) = self.data_hasher.as_mut() {
                hasher.update(buf);
            }
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Common back half of a build: finishes the blob, renders the bootstrap and
/// assembles the full blob around the already-flattened inode table.
fn finish_image<W: Write>(
    mut inodes: Vec<inode::InodeInfo>,
    mut blob_writer: BlobWriter<W>,
    options: &BuildImageOptions,
) -> Result<Image> {
    blob_writer.finish()?;
    inode::resolve_chunk_addrs(&mut inodes, &blob_writer)?;
    let epoch = choose_epoch(&inodes);

    let blob_blocks = blob_writer.total_block_count();
    let blob_id = match options.blob_id {
        Some(id) => id,
        None => blob_writer.data_digest().ok_or_else(|| {
            Error::InvalidParameter("data digest disabled without blob id".into())
        })?,
    };
    let device_slots = [ErofsDeviceSlot::with_blob_id(blob_blocks, &blob_id)?];
    set_root_prefetch_blobs_xattr(&mut inodes[0], &[1])?;

    let compressed_data_size = blob_writer.data_size();
    let chunk_dedup = blob_writer.chunk_dedup();
    let (chunk_dedup_hits, chunk_dedup_bytes_saved) = blob_writer.chunk_dedup_stats();
    let (writer, full_blob_hasher, blob_metadata) = blob_writer.into_parts_with_metadata()?;
    let mut blob_writer_stream = HashingWriter::new(BufWriter::new(writer), full_blob_hasher);

    let (footer, full_blob_digest, standalone_bootstrap) = if options.render_standalone_bootstrap {
        let mut bootstrap_bytes = BootstrapBuilder::new(&mut inodes)
            .epoch(epoch)
            .device_slots(&device_slots)
            .build()?;
        // Nothing after rendering reads the inode tree (the standalone bootstrap
        // is patched from the rendered bytes), so free its tens of MiB before
        // final assembly.
        drop(inodes);

        let footer = nydus_format::blob::finish_full_blob(
            &mut blob_writer_stream,
            compressed_data_size,
            Some(&bootstrap_bytes),
            blob_metadata.as_ref(),
        )?;
        let full_blob_digest = blob_writer_stream
            .finish()
            .context("failed to flush blob")?
            .unwrap_or(blob_id);

        // The standalone bootstrap differs from the embedded one only in its
        // device table (full-blob id, flattened mapped addresses), so the
        // rendered buffer is retargeted in place instead of rendering a second
        // 30+ MiB copy from the inode tree.
        let standalone_device_slots = [ErofsDeviceSlot::with_blob_id(
            blob_blocks,
            &full_blob_digest,
        )?];
        bootstrap::flatten_bootstrap_in_place(&mut bootstrap_bytes, &standalone_device_slots)?;
        (footer, full_blob_digest, Some(bootstrap_bytes))
    } else {
        let footer = nydus_format::blob::finish_full_blob_streaming(
            &mut blob_writer_stream,
            compressed_data_size,
            Some(|mut out: &mut dyn Write| {
                BootstrapBuilder::new(&mut inodes)
                    .epoch(epoch)
                    .device_slots(&device_slots)
                    .write_to(&mut out)
                    .map_err(|e| nydus_format::Error::Io(io::Error::other(e.to_string())))?;
                Ok(())
            }),
            blob_metadata.as_ref(),
        )?;
        drop(inodes);
        let full_blob_digest = blob_writer_stream
            .finish()
            .context("failed to flush blob")?
            .unwrap_or(blob_id);
        (footer, full_blob_digest, None)
    };

    Ok(Image {
        data_blob_digest: blob_id,
        full_blob_digest,
        blob_metadata,
        blob_footer: footer,
        standalone_bootstrap,
        chunk_dedup,
        chunk_dedup_hits,
        chunk_dedup_bytes_saved,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_image_options_rejects_invalid_geometry() {
        let new = |chunk_size: u32| {
            BuildImageOptions::new(
                PathBuf::from("/tmp/source"),
                chunk_size,
                BlobMetadataCompressor::None,
                HashSet::new(),
                false,
            )
        };

        assert!(new(EROFS_BLOCK_SIZE / 2).is_err());
        assert!(new(EROFS_BLOCK_SIZE * 3).is_err());
        assert!(new(EROFS_BLOCK_SIZE).is_ok());
        assert!(new(1 << 20).is_ok());

        assert_eq!(new(256 << 10).unwrap().chunk_group_min_size(), 2 << 20);
        assert_eq!(new(1 << 20).unwrap().chunk_group_min_size(), 2 << 20);
        assert_eq!(new(8 << 20).unwrap().chunk_group_min_size(), 2 << 20);
        assert!(new(1 << 20)
            .unwrap()
            .with_chunk_group_min_size(2 << 20)
            .is_ok());
        assert!(new(EROFS_BLOCK_SIZE)
            .unwrap()
            .with_chunk_group_min_size(MAX_CHUNK_GROUP_MIN_SIZE)
            .is_ok());
        for minimum in [
            0,
            EROFS_BLOCK_SIZE / 2,
            3 << 20,
            MAX_CHUNK_GROUP_MIN_SIZE * 2,
        ] {
            assert!(new(1 << 20)
                .unwrap()
                .with_chunk_group_min_size(minimum)
                .is_err());
        }
        assert_eq!(
            new(1 << 20)
                .unwrap()
                .with_chunk_group_min_size(64 * 1024)
                .unwrap()
                .chunk_group_min_size(),
            64 * 1024
        );
    }

    /// A z_erofs layer built from a directory: every regular file is a
    /// COMPRESSED_FULL inode, small ones live in the packed inode, the layer
    /// data is one device mapped past the bootstrap, and `--blob-id` names it.
    #[test]
    fn build_erofs_layer_from_dir_renders_a_single_device_z_image() {
        for algorithm in [ZErofsCompressor::Lz4, ZErofsCompressor::Zstd] {
            build_erofs_layer_from_dir_with(algorithm);
        }
    }

    /// An erofs-none layer: the data region is the padded address space the
    /// chunk indexes address (a kernel-mountable device), there is no blob
    /// meta, aligned files start on the alignment boundary, and the layer
    /// reads back through the local store without any cache.
    #[test]
    fn build_plain_native_layer_writes_the_padded_device_without_blob_meta() {
        use nydus_core::ErofsReader;
        use nydus_format::erofs::EROFS_INODE_CHUNK_BASED;

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("src");
        std::fs::create_dir_all(&source).unwrap();
        let big: Vec<u8> = (0..(1 << 20) + 5000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        // Sorted build order: a-small, big, holes.
        std::fs::write(source.join("a-small"), b"tiny").unwrap();
        std::fs::write(source.join("big"), &big).unwrap();
        std::fs::write(source.join("holes"), vec![0u8; 8192]).unwrap();

        let options = BuildImageOptions::new(
            source,
            1 << 20,
            BlobMetadataCompressor::Zstd,
            HashSet::new(),
            true,
        )
        .unwrap()
        .with_native(NativeLayout::Plain, 8 * EROFS_BLOCK_SIZE)
        .unwrap();
        let mut data = Vec::new();
        let layer = build_image(&options, &mut data).unwrap();

        let footer = layer.blob_footer;
        assert!(footer.is_raw_device());
        assert!(layer.blob_metadata.is_none());
        assert_eq!(footer.compressed_data_offset(), 0);
        // a-small (1 block) + alignment gap to block 8 + big (256 + 2
        // blocks) + no blocks for the all-zero file.
        assert_eq!(
            footer.compressed_data_size(),
            (8 + 258) * EROFS_BLOCK_SIZE as u64
        );
        assert_eq!(&data[..4], b"tiny");
        assert!(data[4..8 * EROFS_BLOCK_SIZE as usize]
            .iter()
            .all(|b| *b == 0));
        let big_start = 8 * EROFS_BLOCK_SIZE as usize;
        assert_eq!(&data[big_start..big_start + big.len()], &big[..]);
        assert!(
            data[big_start + big.len()..footer.compressed_data_size() as usize]
                .iter()
                .all(|b| *b == 0)
        );

        // The store layout: bootstrap plus the full blob named by its digest.
        let store = dir.path().join("store");
        std::fs::create_dir(&store).unwrap();
        let blob_path = store.join(hex::encode(layer.full_blob_digest));
        std::fs::write(&blob_path, &data).unwrap();
        let bootstrap = dir.path().join("bootstrap");
        std::fs::write(&bootstrap, layer.standalone_bootstrap.unwrap()).unwrap();
        let backend: std::sync::Arc<dyn nydus_backend::Backend> = std::sync::Arc::new(
            nydus_backend::Local::new(store, std::sync::Arc::new(nydus_core::Metrics::new())),
        );
        assert!(backend.is_raw_device(&layer.full_blob_digest).unwrap());
        let cache_dir = dir.path().join("cache");
        let reader = ErofsReader::open_bootstrap(
            &bootstrap,
            backend,
            Some(&cache_dir),
            None,
            nydus_core::CacheOptions::default(),
        )
        .unwrap();
        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        for (name, expected) in [
            ("a-small", b"tiny".to_vec()),
            ("big", big.clone()),
            ("holes", vec![0u8; 8192]),
        ] {
            let nid = reader
                .lookup_dir_entry(root_nid, &root, name.as_bytes())
                .unwrap()
                .unwrap();
            let inode = reader.inode(nid).unwrap();
            assert_eq!(inode.data_layout(), EROFS_INODE_CHUNK_BASED, "{name}");
            let mut out = Vec::new();
            reader
                .write_file_data_to(nid, &inode, 0, expected.len() as u32, &mut out)
                .unwrap();
            assert_eq!(out, expected, "{name}");
        }
        // No cache file was created: the device is read as-is.
        assert!(std::fs::read_dir(&cache_dir)
            .map(|entries| entries.count() == 0)
            .unwrap_or(true));

        // The self-contained blob reads the same way.
        let reader = ErofsReader::open_blob(
            &blob_path,
            None,
            None,
            std::sync::Arc::new(nydus_core::Metrics::new()),
            nydus_core::CacheOptions::default(),
        )
        .unwrap();
        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        let nid = reader
            .lookup_dir_entry(root_nid, &root, b"big")
            .unwrap()
            .unwrap();
        let inode = reader.inode(nid).unwrap();
        let mut out = Vec::new();
        reader
            .write_file_data_to(nid, &inode, 4096, 10_000, &mut out)
            .unwrap();
        assert_eq!(out, &big[4096..14_096]);
    }

    fn build_erofs_layer_from_dir_with(algorithm: ZErofsCompressor) {
        use nydus_core::ErofsReader;
        use nydus_format::erofs::{EROFS_INODE_COMPRESSED_FULL, Z_EROFS_MAP_HEADER_SIZE};

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("src");
        std::fs::create_dir_all(source.join("sub")).unwrap();
        let noise: Vec<u8> = (0..200_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        std::fs::write(source.join("big"), &noise).unwrap();
        std::fs::write(source.join("sub").join("small"), b"tiny").unwrap();
        std::fs::write(source.join("empty"), b"").unwrap();
        std::os::unix::fs::symlink("big", source.join("link")).unwrap();

        let blob_id = [0x42u8; EROFS_BLOB_ID_SIZE];
        let options = BuildImageOptions::new(
            source.clone(),
            EROFS_BLOCK_SIZE,
            BlobMetadataCompressor::Zstd,
            HashSet::new(),
            true,
        )
        .unwrap()
        .with_blob_id(Some(blob_id))
        .with_native(NativeLayout::Compressed(algorithm), 8 * EROFS_BLOCK_SIZE)
        .unwrap();
        let mut data = Vec::new();
        let layer = build_image(&options, &mut data).unwrap();

        assert_eq!(layer.full_blob_digest, blob_id, "named, not hashed");
        assert_eq!(layer.data_blob_digest, blob_id);
        let footer = BlobFooter::from_blob_bytes(&data).expect("z layer blob carries a footer");
        assert_eq!(footer, layer.blob_footer);
        // A native layer carries no blob meta: the device is read as-is.
        assert!(footer.is_raw_device());
        assert_eq!(footer.blob_metadata_block_count(), 0);
        assert!(layer.blob_metadata.is_none());
        assert_eq!(
            footer.compressed_data_size() % EROFS_BLOCK_SIZE as u64,
            0,
            "the device is whole blocks"
        );
        let bootstrap = layer.standalone_bootstrap.expect("requested");
        let meta_path = dir.path().join("layer.meta");
        std::fs::write(&meta_path, &bootstrap).unwrap();
        let reader = ErofsReader::open_metadata_only(&meta_path).unwrap();
        let cfgs = reader.z_compr_cfgs().unwrap().expect("z image");
        assert!(cfgs.contains(algorithm));
        assert_eq!(
            reader.superblock().available_compr_algs(),
            Some(1 << algorithm.code())
        );
        let [device] = reader.blob_infos().unwrap() else {
            panic!("one device");
        };
        assert_eq!(device.blob_id, blob_id);
        assert_eq!(
            device.blocks * EROFS_BLOCK_SIZE as u64,
            footer.compressed_data_size()
        );
        assert!(device.mapped_blkaddr * EROFS_BLOCK_SIZE as u64 >= bootstrap.len() as u64);

        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        let lookup = |parent: u64, name: &str| {
            let inode = reader.inode(parent).unwrap();
            reader
                .lookup_dir_entry(parent, &inode, name.as_bytes())
                .unwrap()
                .unwrap_or_else(|| panic!("{name} missing"))
        };
        let big = reader.inode(lookup(root_nid, "big")).unwrap();
        assert_eq!(big.data_layout(), EROFS_INODE_COMPRESSED_FULL);
        assert_eq!(big.size(), noise.len() as u64);
        let big_tail = reader
            .read_z_inode_tail(lookup(root_nid, "big"), &big)
            .unwrap();
        assert_eq!(big_tail[6], algorithm.code());
        // Aligned to 8 blocks of the device data.
        let first = u32::from_le_bytes(
            big_tail[Z_EROFS_MAP_HEADER_SIZE + 12..][..4]
                .try_into()
                .unwrap(),
        );
        assert_eq!((first as u64 - device.mapped_blkaddr) % 8, 0);

        let small_nid = lookup(lookup(root_nid, "sub"), "small");
        let small = reader.inode(small_nid).unwrap();
        assert_eq!(small.data_layout(), EROFS_INODE_COMPRESSED_FULL);
        assert_eq!(
            reader.read_z_inode_tail(small_nid, &small).unwrap().len(),
            Z_EROFS_MAP_HEADER_SIZE,
            "fragment"
        );
        let empty = reader.inode(lookup(root_nid, "empty")).unwrap();
        assert_eq!(empty.data_layout(), EROFS_INODE_COMPRESSED_FULL);
        assert_eq!(empty.size(), 0);
        assert!(reader.superblock().packed_nid().is_some());
        assert_eq!(
            root.size() % EROFS_BLOCK_SIZE as u64,
            root.size(),
            "root dirents inline"
        );
    }

    /// Two identical files: with the default 2 MiB geometry each file is one
    /// lone chunk plus a packed tail. The default lone dedup aliases only
    /// the lone one, and the blob shrinks by the aliased bytes.
    #[test]
    fn build_image_dedups_chunks_within_the_blob() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("src");
        std::fs::create_dir_all(&source).unwrap();
        let data: Vec<u8> = (0..(2 << 20) + 12345u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
            .collect();
        std::fs::write(source.join("a"), &data).unwrap();
        std::fs::write(source.join("b"), &data).unwrap();

        let build = |level: ChunkDedup| {
            let options = BuildImageOptions::new(
                source.clone(),
                BlobMetadata::DEFAULT_CHUNK_SIZE,
                BlobMetadataCompressor::None,
                HashSet::new(),
                false,
            )
            .unwrap()
            .with_chunk_dedup(level);
            let mut blob = Vec::new();
            let image = build_image(&options, &mut blob).unwrap();
            (image, blob.len())
        };

        let (off_image, off_len) = build(ChunkDedup::Off);
        assert_eq!(off_image.chunk_dedup, ChunkDedup::Off);
        assert_eq!(
            (
                off_image.chunk_dedup_hits,
                off_image.chunk_dedup_bytes_saved
            ),
            (0, 0)
        );

        let (lone_image, lone_len) = build(ChunkDedup::LoneChunk);
        assert_eq!(lone_image.chunk_dedup, ChunkDedup::LoneChunk);
        assert_eq!(
            (
                lone_image.chunk_dedup_hits,
                lone_image.chunk_dedup_bytes_saved
            ),
            (1, u64::from(BlobMetadata::DEFAULT_CHUNK_SIZE))
        );
        // The data region shrinks by exactly the aliased chunk bytes; the
        // chunk indexes may encode differently, so the whole blob does not
        // have to shrink by that amount.
        let data_region = |image: &Image| image.blob_footer.compressed_data_size();
        assert_eq!(
            data_region(&off_image) - data_region(&lone_image),
            u64::from(BlobMetadata::DEFAULT_CHUNK_SIZE)
        );
        assert!(lone_len < off_len, "off={off_len} lone={lone_len}");
    }

    /// The aliased chunks stay readable end to end: both copies round-trip
    /// through the real EROFS reader, and their chunk indexes point at the
    /// same blocks exactly where dedup applied — while the undeduped build
    /// gives each copy its own blocks.
    #[test]
    fn build_image_deduped_chunks_read_back_through_the_erofs_reader() {
        use nydus_core::ErofsReader;

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("src");
        std::fs::create_dir_all(&source).unwrap();
        let data: Vec<u8> = (0..(2 << 20) + 12345u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8)
            .collect();
        std::fs::write(source.join("a"), &data).unwrap();
        std::fs::write(source.join("b"), &data).unwrap();

        let read_back = |level: ChunkDedup| {
            let options = BuildImageOptions::new(
                source.clone(),
                BlobMetadata::DEFAULT_CHUNK_SIZE,
                BlobMetadataCompressor::None,
                HashSet::new(),
                false,
            )
            .unwrap()
            .with_chunk_dedup(level);
            let mut blob = Vec::new();
            build_image(&options, &mut blob).unwrap();
            let blob_path = dir.path().join(format!("{level:?}.blob"));
            std::fs::write(&blob_path, &blob).unwrap();
            let reader = ErofsReader::open_blob(
                &blob_path,
                None,
                None,
                std::sync::Arc::new(nydus_core::Metrics::new()),
                nydus_core::CacheOptions::default(),
            )
            .unwrap();
            let root_nid = reader.superblock().root_nid();
            let root = reader.inode(root_nid).unwrap();
            ["a", "b"].map(|name| {
                let nid = reader
                    .lookup_dir_entry(root_nid, &root, name.as_bytes())
                    .unwrap()
                    .unwrap();
                let inode = reader.inode(nid).unwrap();
                let mut out = Vec::new();
                reader
                    .write_file_data_to(nid, &inode, 0, data.len() as u32, &mut out)
                    .unwrap();
                assert_eq!(out, data, "{level:?} {name}");
                reader.read_chunk_index_entries(nid, &inode).unwrap()
            })
        };

        let [off_a, off_b] = read_back(ChunkDedup::Off);
        assert_eq!(off_a.len(), off_b.len());
        assert!(
            off_a.iter().zip(&off_b).all(|(a, b)| a != b),
            "an undeduped blob stores each copy in its own blocks"
        );

        let [a, b] = read_back(ChunkDedup::LoneChunk);
        assert_eq!(a.len(), b.len());
        // The lone chunk aliases; the packed tail keeps its own copy.
        assert_eq!(a[0], b[0], "shares the lone chunk");
        assert_ne!(a, b, "keeps the packed tail separate");
    }

    /// A duplicate's chunk index enters an earlier *compressed* chunk group:
    /// the group is decoded once and both files see the same bytes.
    #[test]
    fn build_image_dedups_chunks_in_compressed_groups() {
        use nydus_core::ErofsReader;

        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("src");
        std::fs::create_dir_all(&source).unwrap();
        // Long runs so the zstd groups are stored compressed.
        let data: Vec<u8> = (0..(2 << 20) + 12345u32)
            .map(|i| ((i >> 12) % 5) as u8)
            .collect();
        std::fs::write(source.join("a"), &data).unwrap();
        std::fs::write(source.join("b"), &data).unwrap();

        let options = BuildImageOptions::new(
            source.clone(),
            BlobMetadata::DEFAULT_CHUNK_SIZE,
            BlobMetadataCompressor::Zstd,
            HashSet::new(),
            false,
        )
        .unwrap()
        .with_chunk_dedup(ChunkDedup::LoneChunk);
        let mut blob = Vec::new();
        let image = build_image(&options, &mut blob).unwrap();
        assert_eq!(
            (image.chunk_dedup_hits, image.chunk_dedup_bytes_saved),
            (1, u64::from(BlobMetadata::DEFAULT_CHUNK_SIZE))
        );
        let meta = image.blob_metadata.as_ref().expect("chunk groups");
        assert!(
            meta.compressed_size() < meta.uncompressed_size(),
            "groups are stored compressed"
        );

        let blob_path = dir.path().join("dedup-zstd.blob");
        std::fs::write(&blob_path, &blob).unwrap();
        let reader = ErofsReader::open_blob(
            &blob_path,
            None,
            None,
            std::sync::Arc::new(nydus_core::Metrics::new()),
            nydus_core::CacheOptions::default(),
        )
        .unwrap();
        let root_nid = reader.superblock().root_nid();
        let root = reader.inode(root_nid).unwrap();
        for name in ["a", "b"] {
            let nid = reader
                .lookup_dir_entry(root_nid, &root, name.as_bytes())
                .unwrap()
                .unwrap();
            let inode = reader.inode(nid).unwrap();
            let mut out = Vec::new();
            reader
                .write_file_data_to(nid, &inode, 0, data.len() as u32, &mut out)
                .unwrap();
            assert_eq!(out, data, "{name}");
        }
    }

    /// A layout or digester that cannot deduplicate does not fail the build:
    /// the writer falls back to storing every chunk and the summary says so.
    #[test]
    fn build_image_skips_chunk_dedup_where_it_cannot_apply() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("src");
        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("a"), vec![7u8; 9000]).unwrap();
        let new = || {
            BuildImageOptions::new(
                source.clone(),
                EROFS_BLOCK_SIZE,
                BlobMetadataCompressor::None,
                HashSet::new(),
                false,
            )
            .unwrap()
        };

        // The default is lone dedup, enabled by the default BLAKE3 digester.
        assert_eq!(new().chunk_dedup(), ChunkDedup::LoneChunk);

        let mut blob = Vec::new();
        let image = build_image(&new().with_digester(None), &mut blob).unwrap();
        assert_eq!(image.chunk_dedup, ChunkDedup::Off);
        assert_eq!(image.chunk_dedup_hits, 0);

        let mut blob = Vec::new();
        let native = new().with_native(NativeLayout::Plain, 0).unwrap();
        let image = build_image(&native, &mut blob).unwrap();
        assert_eq!(image.chunk_dedup, ChunkDedup::Off);
    }
}
