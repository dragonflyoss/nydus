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
use std::io::Write;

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
/// `bootstrap` is the region as stored, the zstd frame of the bootstrap;
/// `None` yields the ondemand layout without a bootstrap region.
/// `blob_metadata` of `None` yields the raw device layout of native
/// `erofs-*` layers, with no blob meta region, the footer's RAW_DEVICE flag
/// set, and a bootstrap required.
pub fn finish_full_blob(
    writer: &mut dyn Write,
    compressed_data_size: u64,
    bootstrap: Option<&[u8]>,
    blob_metadata: Option<&BlobMetadata>,
) -> Result<BlobFooter> {
    let mut bootstrap_writer = BootstrapWriter::new(writer, compressed_data_size)?;
    bootstrap_writer.write_all(bootstrap.unwrap_or_default())?;
    bootstrap_writer.finish(blob_metadata)
}

/// Streams the bootstrap region of [`finish_full_blob`] into `writer`,
/// tracking its size and CRC32C for the footer, so the zstd frame never
/// needs to be buffered in memory. Writing nothing yields the ondemand
/// layout without a bootstrap region.
pub struct BootstrapWriter<W> {
    /// The blob being finished.
    writer: W,

    /// The size of the data region at the start of the blob.
    compressed_data_size: u64,

    /// The 4 KiB aligned offset of the bootstrap region.
    bootstrap_offset: u64,

    /// The bytes of the zstd frame written so far.
    bootstrap_compressed_size: u64,

    /// The crc32c of the bytes written so far.
    bootstrap_crc32: u32,
}

/// Implements the bootstrap writer.
impl<W: Write> BootstrapWriter<W> {
    /// Pads the `compressed_data_size` bytes already in `writer` up to the
    /// bootstrap offset.
    pub fn new(mut writer: W, compressed_data_size: u64) -> Result<Self> {
        let bootstrap_offset = align_up_u64(compressed_data_size, EROFS_BLOCK_SIZE as u64)
            .ok_or_else(|| Error::Overflow("bootstrap offset overflow".to_string()))?;
        let zeros = [0u8; EROFS_BLOCK_SIZE as usize];
        writer.write_all(&zeros[..(bootstrap_offset - compressed_data_size) as usize])?;
        Ok(Self {
            writer,
            compressed_data_size,
            bootstrap_offset,
            bootstrap_compressed_size: 0,
            bootstrap_crc32: 0,
        })
    }

    /// Pads the bootstrap, appends the blob meta and the footer.
    pub fn finish(mut self, blob_metadata: Option<&BlobMetadata>) -> Result<BlobFooter> {
        let compressed_size = self.bootstrap_compressed_size;
        let bootstrap_size = align_up_u64(compressed_size, EROFS_BLOCK_SIZE as u64)
            .ok_or_else(|| Error::Overflow("bootstrap region overflow".to_string()))?;
        let zeros = [0u8; EROFS_BLOCK_SIZE as usize];
        let padding = &zeros[..(bootstrap_size - compressed_size) as usize];
        self.writer.write_all(padding)?;
        let bootstrap_crc32 = crc32c::crc32c_append(self.bootstrap_crc32, padding);

        if let Some(blob_metadata) = blob_metadata {
            blob_metadata.write_to(&mut self.writer)?;
        }

        let blob_metadata_offset = self
            .bootstrap_offset
            .checked_add(bootstrap_size)
            .ok_or_else(|| Error::Overflow("blob meta offset overflow".to_string()))?;

        let footer = BlobFooter::new(
            0,
            self.compressed_data_size,
            self.bootstrap_offset,
            bootstrap_size,
            bootstrap_crc32,
            blob_metadata_offset,
            blob_metadata.map_or(0, BlobMetadata::size),
            (compressed_size > 0).then_some(compressed_size),
        )?;

        footer.write_to(&mut self.writer)?;
        Ok(footer)
    }
}

/// Implements [Write] by passing the bytes through to the blob.
impl<W: Write> Write for BootstrapWriter<W> {
    /// Writes the next bytes of the zstd frame, checksumming what was written.
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.writer.write(buf)?;
        self.bootstrap_crc32 = crc32c::crc32c_append(self.bootstrap_crc32, &buf[..n]);
        self.bootstrap_compressed_size += n as u64;
        Ok(n)
    }

    /// Flushes the blob.
    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_writer_streams_bootstrap() {
        let bootstrap: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut blob = vec![0xa5; 5000];
        let mut bootstrap_writer = BootstrapWriter::new(&mut blob, 5000).unwrap();
        for chunk in bootstrap.chunks(1000) {
            bootstrap_writer.write_all(chunk).unwrap();
        }
        let footer = bootstrap_writer.finish(None).unwrap();

        assert_eq!(footer.bootstrap_offset(), 8192);
        assert_eq!(footer.bootstrap_size(), 12288);
        assert_eq!(footer.bootstrap_compressed_size(), Some(10_000));
        assert_eq!(&blob[8192..18192], &bootstrap[..]);
        assert_eq!(
            footer.bootstrap_crc32(),
            crc32c::crc32c(&blob[8192..8192 + 12288])
        );
    }
}
