//! Nydus-private blob sidecar formats.
//!
//! These are nydus's own on-disk formats layered next to the EROFS data —
//! the `.blob.meta` sidecar ([`metadata`]) and the trailing blob footer
//! ([`footer`]) — not part of the EROFS metadata format itself.
//!
//! Both start with the same frozen prefix, `magic[0..8] +
//! feature_compat[8..12] + feature_incompat[12..16] + crc32[16..20]`, and
//! decide compatibility by the feature words alone, see
//! [`FeatureFlags`](crate::utils::FeatureFlags).

use crate::erofs::EROFS_BLOCK_SIZE;
use crate::error::{Error, Result};
use crate::utils::align_up_u64;
use std::io::{self, Read, Write};

pub mod compressor;
pub mod digester;
pub mod footer;
pub mod metadata;
pub use compressor::BlobMetadataCompressor;
pub use digester::BlobMetadataDigester;
pub use footer::BlobFooter;
pub use metadata::{
    BlobMetadata, BlobMetadataBytes, BlobMetadataChunkGroup, BlobMetadataChunkGroupDigest,
    BlobMetadataChunkGroupExtent, BlobMetadataChunkGroupIndex, BlobMetadataChunkGroupRedirect,
    BlobMetadataChunkLength, BlobMetadataHeader, BlobMetadataTable, BlobMetadataTableType,
};

/// Finishes a full blob by appending everything behind the data region to
/// `writer`, which already holds the `compressed_data_size` bytes of blob
/// data, and return the sealed footer describing the finished blob.
///
/// ```text
/// ┌─────────────────┬─────┬────────────────────┬────────────────────────┬────────┐
/// │ compressed data │ pad │     bootstrap      │       blob meta        │ footer │
/// └─────────────────┴─────┴────────────────────┴────────────────────────┴────────┘
/// 0                       bootstrap_offset     blob_metadata_offset     footer offset
///
/// compressed data  the chunk group payloads back to back, compressed_data_size
///                  bytes, mapped by the blob meta ChunkGroupTable
/// pad              zeros up to the 4 KiB aligned bootstrap_offset
/// bootstrap        one zstd frame of the metadata-only EROFS image,
///                  bootstrap_compressed_size bytes, zero padded to
///                  bootstrap_size, absent for an ondemand blob
/// blob meta        the NDBLMETA file, a whole number of blocks ending at
///                  the footer offset, absent for a raw device blob
/// footer           the sealed NDFOOTER block, 4 KiB at the tail
/// ```
///
/// `bootstrap` of `None` yields the ondemand layout without a bootstrap
/// region. `blob_metadata` of `None` yields the raw device layout of native
/// `erofs-*` layers, with no blob meta region, the footer's RAW_DEVICE
/// flag set, and a bootstrap required.
pub fn finish_full_blob(
    writer: &mut dyn Write,
    compressed_data_size: u64,
    bootstrap: Option<&[u8]>,
    blob_metadata: Option<&BlobMetadata>,
) -> Result<BlobFooter> {
    finish_full_blob_streaming(
        writer,
        compressed_data_size,
        bootstrap.map(|bootstrap| move |out: &mut dyn Write| out.write_all(bootstrap)),
        blob_metadata,
    )
}

/// Like [`finish_full_blob`], but `write_bootstrap` writes the uncompressed
/// bootstrap straight into the zstd encoder, so neither the uncompressed nor
/// the compressed bootstrap is buffered in memory.
pub fn finish_full_blob_streaming<F>(
    writer: &mut dyn Write,
    compressed_data_size: u64,
    write_bootstrap: Option<F>,
    blob_metadata: Option<&BlobMetadata>,
) -> Result<BlobFooter>
where
    F: FnOnce(&mut dyn Write) -> io::Result<()>,
{
    let bootstrap_offset = align_up_u64(compressed_data_size, EROFS_BLOCK_SIZE as u64)
        .ok_or_else(|| Error::Overflow("bootstrap offset overflow".to_string()))?;
    io::copy(
        &mut io::repeat(0).take(bootstrap_offset - compressed_data_size),
        writer,
    )?;

    let (bootstrap_size, bootstrap_crc32, bootstrap_compressed_size) = match write_bootstrap {
        None => (0, 0, None),
        Some(write_bootstrap) => {
            let mut encoder = zstd::stream::Encoder::new(
                Crc32cWriter::new(writer),
                zstd::DEFAULT_COMPRESSION_LEVEL,
            )?;
            write_bootstrap(&mut encoder)?;
            let mut out = encoder.finish()?;
            let compressed_size = out.written;
            let bootstrap_size = align_up_u64(compressed_size, EROFS_BLOCK_SIZE as u64)
                .ok_or_else(|| Error::Overflow("bootstrap region overflow".to_string()))?;
            io::copy(
                &mut io::repeat(0).take(bootstrap_size - compressed_size),
                &mut out,
            )?;
            (bootstrap_size, out.crc, Some(compressed_size))
        }
    };

    if let Some(blob_metadata) = blob_metadata {
        blob_metadata.write_to(writer)?;
    }

    let blob_metadata_offset = bootstrap_offset
        .checked_add(bootstrap_size)
        .ok_or_else(|| Error::Overflow("blob meta offset overflow".to_string()))?;

    let footer = BlobFooter::new(
        0,
        compressed_data_size,
        bootstrap_offset,
        bootstrap_size,
        bootstrap_crc32,
        blob_metadata_offset,
        blob_metadata.map_or(0, BlobMetadata::size),
        bootstrap_compressed_size,
    )?;

    footer.write_to(writer)?;
    Ok(footer)
}

/// A writer that passes bytes through to `inner` while tracking their count
/// and crc32c, so the bootstrap region is checksummed as it streams out.
struct Crc32cWriter<'a> {
    /// The writer the bytes go to.
    inner: &'a mut dyn Write,

    /// The number of bytes written so far.
    written: u64,

    /// The crc32c of the bytes written so far.
    crc: u32,
}

/// Implements the crc32c writer.
impl<'a> Crc32cWriter<'a> {
    /// Creates a writer over `inner` with nothing written yet.
    fn new(inner: &'a mut dyn Write) -> Self {
        Self {
            inner,
            written: 0,
            crc: 0,
        }
    }
}

/// Implements [Write] for the crc32c writer.
impl Write for Crc32cWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.crc = crc32c::crc32c_append(self.crc, &buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
