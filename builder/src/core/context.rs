// Copyright 2020 Ant Group. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0

//! Struct to maintain context information for the image builder.

use std::any::Any;
use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::convert::TryFrom;
use std::fs::{remove_file, rename, File, OpenOptions};
use std::io::{BufWriter, Cursor, Seek, Write};
use std::mem::size_of;
use std::os::unix::fs::FileTypeExt;
use std::path::{Display, Path, PathBuf};
use std::result::Result::Ok;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::{fmt, fs};

use anyhow::{anyhow, Context, Error, Result};
use nydus_utils::crc32;
use nydus_utils::crypt::{self, Cipher, CipherContext};
use sha2::{Digest, Sha256};
use tar::{EntryType, Header};
use vmm_sys_util::tempfile::TempFile;

use nydus_api::ConfigV2;
use nydus_rafs::metadata::chunk::ChunkWrapper;
use nydus_rafs::metadata::layout::v5::RafsV5BlobTable;
use nydus_rafs::metadata::layout::v6::{
    RafsV6BlobTable, EROFS_BLOCK_SIZE_4096, EROFS_INODE_SLOT_SIZE,
};
use nydus_rafs::metadata::layout::RafsBlobTable;
use nydus_rafs::metadata::{Inode, RAFS_DEFAULT_CHUNK_SIZE};
use nydus_rafs::metadata::{RafsSuperFlags, RafsVersion};
use nydus_rafs::RafsIoWrite;
use nydus_storage::device::{BlobFeatures, BlobInfo};
use nydus_storage::factory::BlobFactory;
use nydus_storage::meta::toc::{TocEntryList, TocLocation};
use nydus_storage::meta::{
    toc, BatchContextGenerator, BlobChunkInfoV2Ondisk, BlobCompressionContextHeader,
    BlobMetaChunkArray, BlobMetaChunkInfo, ZranContextGenerator,
};
use nydus_utils::digest::DigestData;
use nydus_utils::{compress, digest, div_round_up, round_down, try_round_up_4k, BufReaderInfo};

use super::node::ChunkSource;
use crate::attributes::Attributes;
use crate::core::tree::TreeNode;
use crate::{ChunkDict, Feature, Features, HashChunkDict, Prefetch, PrefetchPolicy, WhiteoutSpec};

// TODO: select BufWriter capacity by performance testing.
pub const BUF_WRITER_CAPACITY: usize = 2 << 17;

/// Filesystem conversion type supported by RAFS builder.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ConversionType {
    #[default]
    DirectoryToRafs,
    DirectoryToStargz,
    DirectoryToTargz,
    EStargzToRafs,
    EStargzToRef,
    EStargzIndexToRef,
    TargzToRafs,
    TargzToStargz,
    TargzToRef,
    TarToStargz,
    TarToRafs,
    TarToRef,
    TarToTarfs,
}

impl FromStr for ConversionType {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "dir-rafs" => Ok(Self::DirectoryToRafs),
            "dir-stargz" => Ok(Self::DirectoryToStargz),
            "dir-targz" => Ok(Self::DirectoryToTargz),
            "estargz-rafs" => Ok(Self::EStargzToRafs),
            "estargz-ref" => Ok(Self::EStargzToRef),
            "estargztoc-ref" => Ok(Self::EStargzIndexToRef),
            "targz-rafs" => Ok(Self::TargzToRafs),
            "targz-stargz" => Ok(Self::TargzToStargz),
            "targz-ref" => Ok(Self::TargzToRef),
            "tar-rafs" => Ok(Self::TarToRafs),
            "tar-stargz" => Ok(Self::TarToStargz),
            "tar-tarfs" => Ok(Self::TarToTarfs),
            // kept for backward compatibility
            "directory" => Ok(Self::DirectoryToRafs),
            "stargz_index" => Ok(Self::EStargzIndexToRef),
            _ => Err(anyhow!("invalid conversion type")),
        }
    }
}

impl fmt::Display for ConversionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConversionType::DirectoryToRafs => write!(f, "dir-rafs"),
            ConversionType::DirectoryToStargz => write!(f, "dir-stargz"),
            ConversionType::DirectoryToTargz => write!(f, "dir-targz"),
            ConversionType::EStargzToRafs => write!(f, "estargz-rafs"),
            ConversionType::EStargzToRef => write!(f, "estargz-ref"),
            ConversionType::EStargzIndexToRef => write!(f, "estargztoc-ref"),
            ConversionType::TargzToRafs => write!(f, "targz-rafs"),
            ConversionType::TargzToStargz => write!(f, "targz-ref"),
            ConversionType::TargzToRef => write!(f, "targz-ref"),
            ConversionType::TarToRafs => write!(f, "tar-rafs"),
            ConversionType::TarToRef => write!(f, "tar-ref"),
            ConversionType::TarToStargz => write!(f, "tar-stargz"),
            ConversionType::TarToTarfs => write!(f, "tar-tarfs"),
        }
    }
}

impl ConversionType {
    /// Check whether the generated image references the original OCI image data.
    pub fn is_to_ref(&self) -> bool {
        matches!(
            self,
            ConversionType::EStargzToRef
                | ConversionType::EStargzIndexToRef
                | ConversionType::TargzToRef
                | ConversionType::TarToRef
                | ConversionType::TarToTarfs
        )
    }
}

/// Filesystem based storage configuration for artifacts.
#[derive(Debug, Clone)]
pub enum ArtifactStorage {
    // Won't rename user's specification
    SingleFile(PathBuf),
    // Will rename it from tmp file as user didn't specify a name.
    FileDir((PathBuf, String)),
}

impl ArtifactStorage {
    /// Show file path to store the generated artifacts.
    pub fn display(&self) -> Display<'_> {
        match self {
            ArtifactStorage::SingleFile(p) => p.display(),
            ArtifactStorage::FileDir(p) => p.0.display(),
        }
    }

    pub fn add_suffix(&mut self, suffix: &str) {
        match self {
            ArtifactStorage::SingleFile(p) => {
                p.set_extension(suffix);
            }
            ArtifactStorage::FileDir(p) => p.1 = String::from(suffix),
        }
    }
}

impl Default for ArtifactStorage {
    fn default() -> Self {
        Self::SingleFile(PathBuf::new())
    }
}

/// ArtifactMemoryWriter provides a writer to allow writing bootstrap
/// data to a byte slice in memory.
struct ArtifactMemoryWriter(Cursor<Vec<u8>>);

impl Default for ArtifactMemoryWriter {
    fn default() -> Self {
        Self(Cursor::new(Vec::new()))
    }
}

impl RafsIoWrite for ArtifactMemoryWriter {
    fn as_any(&self) -> &dyn Any {
        &self.0
    }

    fn as_bytes(&mut self) -> std::io::Result<Cow<'_, [u8]>> {
        self.0.set_position(0);
        Ok(Cow::Borrowed(self.0.get_ref().as_slice()))
    }
}

impl Seek for ArtifactMemoryWriter {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.0.seek(pos)
    }
}

impl Write for ArtifactMemoryWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// BootstrapFileWriter provides a writer to allow writing bootstrap
/// data in memory, then to a file once on finalize, because seeking a
/// BufWriter flushes it.
struct BootstrapFileWriter {
    data: ArtifactMemoryWriter,
    file: ArtifactWriter,
    written: bool,
}

impl RafsIoWrite for BootstrapFileWriter {
    fn as_any(&self) -> &dyn Any {
        &self.file
    }

    fn finalize(&mut self, name: Option<String>) -> Result<()> {
        if name.is_some() && !self.written {
            self.file.write_all(self.data.0.get_ref())?;
            self.written = true;
        }
        self.file.finalize(name)
    }

    fn as_bytes(&mut self) -> std::io::Result<Cow<'_, [u8]>> {
        self.data.as_bytes()
    }
}

impl Seek for BootstrapFileWriter {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.data.seek(pos)
    }
}

impl Write for BootstrapFileWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.data.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.data.flush()
    }
}

struct ArtifactFileWriter(pub ArtifactWriter);

impl ArtifactFileWriter {
    pub fn finalize(&mut self, name: Option<String>) -> Result<()> {
        self.0.finalize(name)
    }
}

impl ArtifactFileWriter {
    pub fn set_len(&mut self, s: u64) -> std::io::Result<()> {
        self.0.file.get_mut().set_len(s)
    }
}

impl Seek for ArtifactFileWriter {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.0.file.seek(pos)
    }
}

impl Write for ArtifactFileWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

pub trait Artifact: Write {
    fn pos(&self) -> Result<u64>;
    fn finalize(&mut self, name: Option<String>) -> Result<()>;
}

#[derive(Default)]
pub struct NoopArtifactWriter {
    pos: usize,
}

impl Write for NoopArtifactWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.pos += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Artifact for NoopArtifactWriter {
    fn pos(&self) -> Result<u64> {
        Ok(self.pos as u64)
    }

    fn finalize(&mut self, _name: Option<String>) -> Result<()> {
        Ok(())
    }
}

/// ArtifactWriter provides a writer to allow writing bootstrap
/// or blob data to a single file or in a directory.
pub struct ArtifactWriter {
    pos: usize,
    file: BufWriter<File>,
    storage: ArtifactStorage,
    // Keep this because tmp file will be removed automatically when it is dropped.
    // But we will rename/link the tmp file before it is removed.
    tmp_file: Option<TempFile>,
}

impl Write for ArtifactWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let n = self.file.write(bytes)?;
        self.pos += n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

impl ArtifactWriter {
    /// Create a new instance of [ArtifactWriter] from a [ArtifactStorage] configuration object.
    pub fn new(storage: ArtifactStorage) -> Result<Self> {
        match storage {
            ArtifactStorage::SingleFile(ref p) => {
                let mut opener = &mut OpenOptions::new();
                opener = opener.write(true).create(true);
                if let Ok(md) = fs::metadata(p) {
                    let ty = md.file_type();
                    // Make it as the writer side of FIFO file, no truncate flag because it has
                    // been created by the reader side.
                    if !ty.is_fifo() {
                        opener = opener.truncate(true);
                    }
                }
                let b = BufWriter::with_capacity(
                    BUF_WRITER_CAPACITY,
                    opener
                        .open(p)
                        .with_context(|| format!("failed to open file {}", p.display()))?,
                );
                Ok(Self {
                    pos: 0,
                    file: b,
                    storage,
                    tmp_file: None,
                })
            }
            ArtifactStorage::FileDir(ref p) => {
                // Better we can use open(2) O_TMPFILE, but for compatibility sake, we delay this job.
                // TODO: Blob dir existence?
                let tmp = TempFile::new_in(&p.0)
                    .with_context(|| format!("failed to create temp file in {}", p.0.display()))?;
                let tmp2 = tmp.as_file().try_clone()?;
                Ok(Self {
                    pos: 0,
                    file: BufWriter::with_capacity(BUF_WRITER_CAPACITY, tmp2),
                    storage,
                    tmp_file: Some(tmp),
                })
            }
        }
    }
}

impl Artifact for ArtifactWriter {
    /// Get the current write position.
    fn pos(&self) -> Result<u64> {
        Ok(self.pos as u64)
    }

    /// Finalize the metadata/data blob.
    ///
    /// When `name` is None, it means that the blob is empty and should be removed.
    fn finalize(&mut self, name: Option<String>) -> Result<()> {
        self.file.flush()?;

        if let Some(n) = name {
            if let ArtifactStorage::FileDir(s) = &self.storage {
                let mut path = Path::new(&s.0).join(n);
                if !s.1.is_empty() {
                    path.set_extension(&s.1);
                }
                if !path.exists() {
                    if let Some(tmp_file) = &self.tmp_file {
                        rename(tmp_file.as_path(), &path).with_context(|| {
                            format!(
                                "failed to rename blob {:?} to {:?}",
                                tmp_file.as_path(),
                                path
                            )
                        })?;
                    }
                }
            }
        } else if let ArtifactStorage::SingleFile(s) = &self.storage {
            if let Ok(md) = s.metadata() {
                if md.is_file() {
                    remove_file(s).with_context(|| format!("failed to remove blob {:?}", s))?;
                }
            }
        }

        Ok(())
    }
}

pub struct BlobCacheGenerator {
    blob_data: Mutex<ArtifactFileWriter>,
    blob_meta: Mutex<ArtifactFileWriter>,
}

impl BlobCacheGenerator {
    pub fn new(storage: ArtifactStorage) -> Result<Self> {
        Ok(BlobCacheGenerator {
            blob_data: Mutex::new(ArtifactFileWriter(ArtifactWriter::new(storage.clone())?)),
            blob_meta: Mutex::new(ArtifactFileWriter(ArtifactWriter::new(storage)?)),
        })
    }

    pub fn write_blob_meta(
        &self,
        data: &[u8],
        header: &BlobCompressionContextHeader,
    ) -> Result<()> {
        let mut guard = self.blob_meta.lock().unwrap();
        let aligned_uncompressed_size = try_round_up_4k(data.len() as u64).ok_or(anyhow!(
            format!("invalid input {} for try_round_up_4k", data.len())
        ))?;
        guard.set_len(
            aligned_uncompressed_size + size_of::<BlobCompressionContextHeader>() as u64,
        )?;
        guard
            .write_all(data)
            .context("failed to write blob meta data")?;
        guard.seek(std::io::SeekFrom::Start(aligned_uncompressed_size))?;
        guard
            .write_all(header.as_bytes())
            .context("failed to write blob meta header")?;
        Ok(())
    }

    pub fn write_blob_data(
        &self,
        chunk_data: &[u8],
        chunk_info: &ChunkWrapper,
        aligned_d_size: u32,
    ) -> Result<()> {
        let mut guard = self.blob_data.lock().unwrap();
        let curr_pos = guard.seek(std::io::SeekFrom::End(0))?;
        if curr_pos < chunk_info.uncompressed_offset() + aligned_d_size as u64 {
            guard.set_len(chunk_info.uncompressed_offset() + aligned_d_size as u64)?;
        }

        guard.seek(std::io::SeekFrom::Start(chunk_info.uncompressed_offset()))?;
        guard
            .write_all(chunk_data)
            .context("failed to write blob cache")?;
        Ok(())
    }

    pub fn finalize(&self, name: &str) -> Result<()> {
        let blob_data_name = format!("{}.blob.data", name);
        let mut guard = self.blob_data.lock().unwrap();
        guard.finalize(Some(blob_data_name))?;
        drop(guard);

        let blob_meta_name = format!("{}.blob.meta", name);
        let mut guard = self.blob_meta.lock().unwrap();
        guard.finalize(Some(blob_meta_name))
    }
}

#[derive(Clone)]
/// BlobContext is used to hold the blob information of a layer during build.
pub struct BlobContext {
    /// Blob id (user specified or sha256(blob)).
    pub blob_id: String,
    pub blob_hash: Sha256,
    pub blob_compressor: compress::Algorithm,
    pub blob_digester: digest::Algorithm,
    pub blob_cipher: crypt::Algorithm,
    pub blob_prefetch_size: u64,
    /// Whether to generate blob metadata information.
    pub blob_meta_info_enabled: bool,
    /// Data chunks stored in the data blob, for v6.
    pub blob_meta_info: BlobMetaChunkArray,
    /// Blob metadata header stored in the data blob, for v6
    pub blob_meta_header: BlobCompressionContextHeader,
    /// Blob chunk digest array.
    pub blob_chunk_digest: Vec<DigestData>,

    /// Final compressed blob file size.
    pub compressed_blob_size: u64,
    /// Final expected blob cache file size.
    pub uncompressed_blob_size: u64,

    /// Current blob offset cursor for writing to disk file.
    pub current_compressed_offset: u64,
    pub current_uncompressed_offset: u64,

    /// The number of counts in a blob by the index of blob table.
    pub chunk_count: u32,
    /// Chunk slice size.
    pub chunk_size: u32,
    /// Whether the blob is from chunk dict.
    pub chunk_source: ChunkSource,

    // SHA256 digest of blob ToC content, including the toc tar header.
    // It's all zero for blobs with inlined-meta.
    pub blob_toc_digest: [u8; 32],
    // SHA256 digest of RAFS blob for ZRAN, containing `blob.meta`, `blob.digest` `blob.toc` and
    // optionally 'image.boot`. It's all zero for ZRAN blobs with inlined-meta, so need special
    // handling.
    pub blob_meta_digest: [u8; 32],
    // Size of RAFS blob for ZRAN. It's zero ZRAN blobs with inlined-meta.
    pub blob_meta_size: u64,
    // Size of blob ToC content, it's zero for blobs with inlined-meta.
    pub blob_toc_size: u32,

    pub entry_list: toc::TocEntryList,
    /// Cipher to encrypt the RAFS blobs.
    pub cipher_object: Arc<Cipher>,
    pub cipher_ctx: Option<CipherContext>,

    /// Whether the blob is from external storage backend.
    pub external: bool,
}

impl BlobContext {
    /// Create a new instance of [BlobContext].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        blob_id: String,
        blob_offset: u64,
        features: BlobFeatures,
        compressor: compress::Algorithm,
        digester: digest::Algorithm,
        cipher: crypt::Algorithm,
        cipher_object: Arc<Cipher>,
        cipher_ctx: Option<CipherContext>,
        external: bool,
    ) -> Self {
        let blob_meta_info = if features.contains(BlobFeatures::CHUNK_INFO_V2) {
            BlobMetaChunkArray::new_v2()
        } else {
            BlobMetaChunkArray::new_v1()
        };
        let mut blob_ctx = Self {
            blob_id,
            blob_hash: Sha256::new(),
            blob_compressor: compressor,
            blob_digester: digester,
            blob_cipher: cipher,
            blob_prefetch_size: 0,
            blob_meta_info_enabled: false,
            blob_meta_info,
            blob_meta_header: BlobCompressionContextHeader::default(),
            blob_chunk_digest: Vec::new(),

            compressed_blob_size: 0,
            uncompressed_blob_size: 0,

            current_compressed_offset: blob_offset,
            current_uncompressed_offset: 0,

            chunk_count: 0,
            chunk_size: RAFS_DEFAULT_CHUNK_SIZE as u32,
            chunk_source: ChunkSource::Build,

            blob_toc_digest: [0u8; 32],
            blob_meta_digest: [0u8; 32],
            blob_meta_size: 0,
            blob_toc_size: 0,

            entry_list: toc::TocEntryList::new(),
            cipher_object,
            cipher_ctx,

            external,
        };

        blob_ctx
            .blob_meta_header
            .set_aligned(features.contains(BlobFeatures::ALIGNED));
        blob_ctx
            .blob_meta_header
            .set_inlined_fs_meta(features.contains(BlobFeatures::INLINED_FS_META));
        blob_ctx
            .blob_meta_header
            .set_chunk_info_v2(features.contains(BlobFeatures::CHUNK_INFO_V2));
        blob_ctx
            .blob_meta_header
            .set_ci_batch(features.contains(BlobFeatures::BATCH));
        blob_ctx
            .blob_meta_header
            .set_ci_zran(features.contains(BlobFeatures::ZRAN));
        blob_ctx
            .blob_meta_header
            .set_separate_blob(features.contains(BlobFeatures::SEPARATE));
        blob_ctx
            .blob_meta_header
            .set_inlined_chunk_digest(features.contains(BlobFeatures::INLINED_CHUNK_DIGEST));
        blob_ctx
            .blob_meta_header
            .set_has_tar_header(features.contains(BlobFeatures::HAS_TAR_HEADER));
        blob_ctx
            .blob_meta_header
            .set_has_toc(features.contains(BlobFeatures::HAS_TOC));
        blob_ctx
            .blob_meta_header
            .set_cap_tar_toc(features.contains(BlobFeatures::CAP_TAR_TOC));
        blob_ctx
            .blob_meta_header
            .set_tarfs(features.contains(BlobFeatures::TARFS));
        blob_ctx
            .blob_meta_header
            .set_encrypted(features.contains(BlobFeatures::ENCRYPTED));
        blob_ctx
            .blob_meta_header
            .set_is_chunkdict_generated(features.contains(BlobFeatures::IS_CHUNKDICT_GENERATED));
        blob_ctx
            .blob_meta_header
            .set_external(features.contains(BlobFeatures::EXTERNAL));

        blob_ctx
    }

    /// Create a new instance of [BlobContext] from `BlobInfo` object.
    pub fn from(ctx: &BuildContext, blob: &BlobInfo, chunk_source: ChunkSource) -> Result<Self> {
        let mut compressed_blob_size = blob.compressed_size();
        let mut blob_meta_size = blob.blob_meta_size();
        let mut toc_size = blob.blob_toc_size();
        let mut blob_meta_digest = blob.blob_meta_digest().to_owned();
        let mut toc_digest = blob.blob_toc_digest().to_owned();
        let mut blob_id = blob.raw_blob_id().to_string();
        let mut features = blob.features();

        // Fixes up blob info objects from inlined-meta blobs.
        if chunk_source == ChunkSource::Dict || chunk_source == ChunkSource::Parent {
            if features.contains(BlobFeatures::INLINED_FS_META) {
                features &= !BlobFeatures::INLINED_FS_META;

                if !features.contains(BlobFeatures::SEPARATE) {
                    blob_id = blob.blob_id();
                }

                if ctx.configuration.internal.blob_accessible() {
                    let backend_config = ctx.configuration.get_backend_config().map_err(|e| {
                        anyhow!("failed to get backend storage configuration, {}", e)
                    })?;
                    let blob_mgr = BlobFactory::new_backend(backend_config, "fix-inlined-meta")?;

                    if features.contains(BlobFeatures::SEPARATE) {
                        if let Ok(digest) = blob.get_blob_meta_id() {
                            let reader = blob_mgr.get_reader(&digest).map_err(|e| {
                                anyhow!("failed to get reader for blob {}, {}", digest, e)
                            })?;
                            let size = reader
                                .blob_size()
                                .map_err(|e| anyhow!("failed to get blob size, {:?}", e))?;
                            if let Ok(v) = hex::decode(digest) {
                                if v.len() == 32 {
                                    blob_meta_digest.copy_from_slice(&v[..32]);
                                    blob_meta_size = size;
                                }
                            }
                            if blob.has_feature(BlobFeatures::HAS_TOC) {
                                if let Ok(toc) = TocEntryList::read_from_blob::<File>(
                                    reader.as_ref(),
                                    None,
                                    &TocLocation::default(),
                                ) {
                                    toc_digest = toc.toc_digest().data;
                                    toc_size = toc.toc_size();
                                }
                            }
                        }
                    } else {
                        let reader = blob_mgr.get_reader(&blob_id).map_err(|e| {
                            anyhow!("failed to get reader for blob {}, {}", blob_id, e)
                        })?;
                        compressed_blob_size = reader
                            .blob_size()
                            .map_err(|e| anyhow!("failed to get blob size, {:?}", e))?;
                        if blob.has_feature(BlobFeatures::HAS_TOC) {
                            if let Ok(toc) = TocEntryList::read_from_blob::<File>(
                                reader.as_ref(),
                                None,
                                &TocLocation::default(),
                            ) {
                                toc_digest = toc.toc_digest().data;
                                toc_size = toc.toc_size();
                            }
                        }
                    }
                } else if features.contains(BlobFeatures::SEPARATE) {
                    if let Ok(digest) = blob.get_blob_meta_id() {
                        if let Ok(v) = hex::decode(digest) {
                            if v.len() == 32 {
                                blob_meta_digest.copy_from_slice(&v[..32]);
                            }
                        }
                    }
                }
            } else if !blob.has_feature(BlobFeatures::CAP_TAR_TOC)
                && !ctx.configuration.internal.blob_accessible()
            {
                blob_id = blob.blob_id();
            }
        }

        let (cipher, cipher_object, cipher_ctx) = blob.get_cipher_info();

        let mut blob_ctx = Self::new(
            blob_id,
            0,
            features,
            blob.compressor(),
            blob.digester(),
            cipher,
            cipher_object,
            cipher_ctx,
            false,
        );
        blob_ctx.blob_prefetch_size = blob.prefetch_size();
        blob_ctx.chunk_count = blob.chunk_count();
        blob_ctx.uncompressed_blob_size = blob.uncompressed_size();
        blob_ctx.compressed_blob_size = compressed_blob_size;
        blob_ctx.chunk_size = blob.chunk_size();
        blob_ctx.chunk_source = chunk_source;
        blob_ctx.blob_meta_digest = blob_meta_digest;
        blob_ctx.blob_meta_size = blob_meta_size;
        blob_ctx.blob_toc_digest = toc_digest;
        blob_ctx.blob_toc_size = toc_size;

        if blob.meta_ci_is_valid() {
            blob_ctx
                .blob_meta_header
                .set_ci_compressor(blob.meta_ci_compressor());
            blob_ctx.blob_meta_header.set_ci_entries(blob.chunk_count());
            blob_ctx
                .blob_meta_header
                .set_ci_compressed_offset(blob.meta_ci_offset());
            blob_ctx
                .blob_meta_header
                .set_ci_compressed_size(blob.meta_ci_compressed_size());
            blob_ctx
                .blob_meta_header
                .set_ci_uncompressed_size(blob.meta_ci_uncompressed_size());
            blob_ctx.blob_meta_info_enabled = true;
        }

        Ok(blob_ctx)
    }

    /// Set chunk size for the blob.
    pub fn set_chunk_size(&mut self, chunk_size: u32) {
        self.chunk_size = chunk_size;
    }

    // TODO: check the logic to reset prefetch size
    pub fn set_blob_prefetch_size(&mut self, ctx: &BuildContext) {
        if (self.uncompressed_blob_size > 0
            || (ctx.conversion_type == ConversionType::EStargzIndexToRef
                && !self.blob_id.is_empty()))
            && ctx.prefetch.policy != PrefetchPolicy::Blob
        {
            self.blob_prefetch_size = 0;
        }
    }

    pub fn set_meta_info_enabled(&mut self, enable: bool) {
        self.blob_meta_info_enabled = enable;
    }

    pub fn set_cipher_info(
        &mut self,
        cipher_object: Arc<Cipher>,
        cipher_ctx: Option<CipherContext>,
    ) {
        self.cipher_object = cipher_object;
        self.cipher_ctx = cipher_ctx;
    }

    pub fn add_chunk_meta_info(
        &mut self,
        chunk: &ChunkWrapper,
        chunk_info: Option<BlobChunkInfoV2Ondisk>,
    ) -> Result<()> {
        if self.blob_meta_info_enabled {
            assert_eq!(chunk.index() as usize, self.blob_meta_info.len());
            match &self.blob_meta_info {
                BlobMetaChunkArray::V1(_) => {
                    self.blob_meta_info.add_v1(
                        chunk.compressed_offset(),
                        chunk.compressed_size(),
                        chunk.uncompressed_offset(),
                        chunk.uncompressed_size(),
                    );
                    self.blob_chunk_digest.push(chunk.id().data);
                }
                BlobMetaChunkArray::V2(_) => {
                    if let Some(mut info) = chunk_info {
                        info.set_uncompressed_offset(chunk.uncompressed_offset());
                        self.blob_meta_info.add_v2_info(info);
                    } else {
                        let mut data: u64 = 0;
                        if chunk.has_crc32() {
                            data = chunk.crc32() as u64;
                        }
                        self.blob_meta_info.add_v2(
                            chunk.compressed_offset(),
                            chunk.compressed_size(),
                            chunk.uncompressed_offset(),
                            chunk.uncompressed_size(),
                            chunk.is_compressed(),
                            chunk.is_encrypted(),
                            chunk.has_crc32(),
                            chunk.is_batch(),
                            data,
                        );
                    }
                    self.blob_chunk_digest.push(chunk.id().data);
                }
            }
        }

        Ok(())
    }

    /// Allocate a count index sequentially in a blob.
    pub fn alloc_chunk_index(&mut self) -> Result<u32> {
        let index = self.chunk_count;

        // Rafs v6 only supports 24 bit chunk id.
        if index >= 0xff_ffff {
            Err(Error::msg(
                "the number of chunks in blob exceeds the u32 limit",
            ))
        } else {
            self.chunk_count += 1;
            Ok(index)
        }
    }

    /// Get blob id if the blob has some chunks.
    pub fn blob_id(&self) -> Option<String> {
        if self.uncompressed_blob_size > 0 {
            Some(self.blob_id.to_string())
        } else {
            None
        }
    }

    /// Helper to write data to blob and update blob hash.
    pub fn write_data(&mut self, blob_writer: &mut dyn Artifact, data: &[u8]) -> Result<()> {
        blob_writer.write_all(data)?;
        self.blob_hash.update(data);
        Ok(())
    }

    /// Helper to write a tar header to blob and update blob hash.
    pub fn write_tar_header(
        &mut self,
        blob_writer: &mut dyn Artifact,
        name: &str,
        size: u64,
    ) -> Result<Header> {
        // The `inline-bootstrap` option merges the blob and bootstrap into one
        // file. We need some header to index the location of the blob and bootstrap,
        // write_tar_header uses tar header that arranges the data as follows:
        // data | tar_header | data | tar_header
        // This is a tar-like structure, except that we put the tar header after the
        // data. The advantage is that we do not need to determine the size of the data
        // first, so that we can write the blob data by stream without seek to improve
        // the performance of the blob dump by using fifo.

        let mut header = Header::new_gnu();
        header.set_path(Path::new(name))?;
        header.set_entry_type(EntryType::Regular);
        header.set_size(size);
        // The checksum must be set to ensure that the tar reader implementation
        // in golang can correctly parse the header.
        header.set_cksum();

        blob_writer.write_all(header.as_bytes())?;
        self.blob_hash.update(header.as_bytes());
        Ok(header)
    }

    /// Get offset of compressed blob, since current_compressed_offset
    /// is always >= compressed_blob_size, we can safely subtract here.
    pub fn compressed_offset(&self) -> u64 {
        assert!(self.current_compressed_offset >= self.compressed_blob_size);
        self.current_compressed_offset - self.compressed_blob_size
    }
}

/// BlobManager stores all blob related information during build.
pub struct BlobManager {
    /// Some layers may not have a blob (only have metadata), so Option
    /// is used here, the vector index will be as the layer index.
    ///
    /// We can get blob index for a layer by using:
    /// `self.blobs.iter().flatten().collect()[layer_index];`
    blobs: Vec<BlobContext>,
    current_blob_index: Option<u32>,
    /// Chunk dictionary to hold chunks from an extra chunk dict file.
    /// Used for chunk data de-duplication within the whole image.
    pub(crate) global_chunk_dict: Arc<dyn ChunkDict>,
    /// Chunk dictionary to hold chunks from all layers.
    /// Used for chunk data de-duplication between layers (with `--parent-bootstrap`)
    /// or within layer (with `--inline-bootstrap`).
    pub(crate) layered_chunk_dict: HashChunkDict,
    // Whether the managed blobs is from external storage backend.
    pub external: bool,
}

impl BlobManager {
    /// Create a new instance of [BlobManager].
    pub fn new(digester: digest::Algorithm, external: bool) -> Self {
        Self {
            blobs: Vec::new(),
            current_blob_index: None,
            global_chunk_dict: Arc::new(()),
            layered_chunk_dict: HashChunkDict::new(digester),
            external,
        }
    }

    /// Set current blob index
    pub fn set_current_blob_index(&mut self, index: usize) {
        self.current_blob_index = Some(index as u32)
    }

    pub fn new_blob_ctx(&self, ctx: &BuildContext) -> Result<BlobContext> {
        let (cipher_object, cipher_ctx) = match ctx.cipher {
            crypt::Algorithm::None => (Default::default(), None),
            crypt::Algorithm::Aes128Xts => {
                let key = crypt::Cipher::generate_random_key(ctx.cipher)?;
                let iv = crypt::Cipher::generate_random_iv()?;
                let cipher_ctx = CipherContext::new(key, iv, false, ctx.cipher)?;
                (
                    ctx.cipher.new_cipher().ok().unwrap_or_default(),
                    Some(cipher_ctx),
                )
            }
            _ => {
                return Err(anyhow!(format!(
                    "cipher algorithm {:?} does not support",
                    ctx.cipher
                )))
            }
        };
        let mut blob_features = ctx.blob_features;
        let mut compressor = ctx.compressor;
        if self.external {
            blob_features.insert(BlobFeatures::EXTERNAL);
            compressor = compress::Algorithm::None;
        }
        let mut blob_ctx = BlobContext::new(
            ctx.blob_id.clone(),
            ctx.blob_offset,
            blob_features,
            compressor,
            ctx.digester,
            ctx.cipher,
            Arc::new(cipher_object),
            cipher_ctx,
            self.external,
        );
        blob_ctx.set_chunk_size(ctx.chunk_size);
        blob_ctx.set_meta_info_enabled(
            ctx.fs_version == RafsVersion::V6 && ctx.conversion_type != ConversionType::TarToTarfs,
        );

        Ok(blob_ctx)
    }

    /// Get the current blob object or create one if no current blob available.
    pub fn get_or_create_current_blob(
        &mut self,
        ctx: &BuildContext,
    ) -> Result<(u32, &mut BlobContext)> {
        if self.current_blob_index.is_none() {
            let blob_ctx = self.new_blob_ctx(ctx)?;
            self.current_blob_index = Some(self.alloc_index()?);
            self.add_blob(blob_ctx);
        }
        // Safe to unwrap because the blob context has been added.
        Ok(self.get_current_blob().unwrap())
    }

    pub fn get_or_create_blob_by_idx(
        &mut self,
        ctx: &BuildContext,
        blob_idx: u32,
    ) -> Result<(u32, &mut BlobContext)> {
        let blob_idx = blob_idx as usize;
        if blob_idx >= self.blobs.len() {
            for _ in self.blobs.len()..=blob_idx {
                let blob_ctx = self.new_blob_ctx(ctx)?;
                self.add_blob(blob_ctx);
            }
        }
        Ok((blob_idx as u32, &mut self.blobs[blob_idx]))
    }

    /// Get the current blob object.
    pub fn get_current_blob(&mut self) -> Option<(u32, &mut BlobContext)> {
        if let Some(idx) = self.current_blob_index {
            Some((idx, &mut self.blobs[idx as usize]))
        } else {
            None
        }
    }

    /// Get or cerate blob for chunkdict, this is used for chunk deduplication.
    pub fn get_or_cerate_blob_for_chunkdict(
        &mut self,
        ctx: &BuildContext,
        id: &str,
    ) -> Result<(u32, &mut BlobContext)> {
        let blob_mgr = Self::new(ctx.digester, false);
        if self.get_blob_idx_by_id(id).is_none() {
            let blob_ctx = blob_mgr.new_blob_ctx(ctx)?;
            self.current_blob_index = Some(self.alloc_index()?);
            self.add_blob(blob_ctx);
        } else {
            self.current_blob_index = self.get_blob_idx_by_id(id);
        }
        let (_, blob_ctx) = self.get_current_blob().unwrap();
        if blob_ctx.blob_id.is_empty() {
            blob_ctx.blob_id = id.to_string();
        }
        // Safe to unwrap because the blob context has been added.
        Ok(self.get_current_blob().unwrap())
    }

    /// Determine if the given blob has been created.
    pub fn has_blob(&self, blob_id: &str) -> bool {
        self.get_blob_idx_by_id(blob_id).is_some()
    }

    /// Set the global chunk dictionary for chunk deduplication.
    pub fn set_chunk_dict(&mut self, dict: Arc<dyn ChunkDict>) {
        self.global_chunk_dict = dict
    }

    /// Get the global chunk dictionary for chunk deduplication.
    pub fn get_chunk_dict(&self) -> Arc<dyn ChunkDict> {
        self.global_chunk_dict.clone()
    }

    /// Allocate a blob index sequentially.
    ///
    /// This should be paired with Self::add() and keep in consistence.
    pub fn alloc_index(&self) -> Result<u32> {
        // Rafs v6 only supports 256 blobs.
        u8::try_from(self.blobs.len())
            .map(|v| v as u32)
            .with_context(|| Error::msg("too many blobs"))
    }

    /// Get number of blobs managed by the manager.
    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    /// Check whether there's managed blobs.
    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    /// Add a blob context to manager
    ///
    /// This should be paired with Self::alloc_index() and keep in consistence.
    pub fn add_blob(&mut self, blob_ctx: BlobContext) {
        self.blobs.push(blob_ctx);
    }

    /// Get all blob contexts (include the blob context that does not have a blob).
    pub fn get_blobs(&self) -> Vec<&BlobContext> {
        self.blobs.iter().collect()
    }

    pub fn get_blob(&self, idx: usize) -> Option<&BlobContext> {
        self.blobs.get(idx)
    }

    pub fn take_blob(&mut self, idx: usize) -> BlobContext {
        self.blobs.remove(idx)
    }

    pub fn get_last_blob(&self) -> Option<&BlobContext> {
        self.blobs.last()
    }

    pub fn get_blob_idx_by_id(&self, id: &str) -> Option<u32> {
        for (idx, blob) in self.blobs.iter().enumerate() {
            if blob.blob_id.eq(id) {
                return Some(idx as u32);
            }
        }
        None
    }

    pub fn get_blob_ids(&self) -> Vec<String> {
        self.blobs.iter().map(|b| b.blob_id.to_owned()).collect()
    }

    /// Prepend all blobs from `blob_table` to the blob manager.
    pub fn extend_from_blob_table(
        &mut self,
        ctx: &BuildContext,
        blob_table: Vec<Arc<BlobInfo>>,
    ) -> Result<()> {
        let mut blobs: Vec<BlobContext> = Vec::new();
        for blob in blob_table.iter() {
            let ctx = BlobContext::from(ctx, blob.as_ref(), ChunkSource::Parent)?;
            blobs.push(ctx);
        }
        if let Some(curr) = self.current_blob_index {
            self.current_blob_index = Some(curr + blobs.len() as u32);
            blobs.append(&mut self.blobs);
        } else {
            assert!(self.blobs.is_empty());
        }
        self.blobs = blobs;
        Ok(())
    }

    /// Import all blobs from the global chunk dictionary for later chunk deduplication.
    ///
    /// The order to import blobs from parent bootstrap and chunk dictionary is important.
    /// All blobs from parent bootstrap must be imported first, otherwise we need to fix blob index
    /// of chunks from parent bootstrap.
    pub fn extend_from_chunk_dict(&mut self, ctx: &BuildContext) -> Result<()> {
        let blobs = self.global_chunk_dict.get_blobs();

        for blob in blobs.iter() {
            if let Some(real_idx) = self.get_blob_idx_by_id(&blob.blob_id()) {
                self.global_chunk_dict
                    .set_real_blob_idx(blob.blob_index(), real_idx);
            } else {
                let idx = self.alloc_index()?;
                let ctx = BlobContext::from(ctx, blob.as_ref(), ChunkSource::Dict)?;
                self.add_blob(ctx);
                self.global_chunk_dict
                    .set_real_blob_idx(blob.blob_index(), idx);
            }
        }

        Ok(())
    }

    /// Generate a [RafsBlobTable] from all blobs managed by the manager.
    pub fn to_blob_table(&self, build_ctx: &BuildContext) -> Result<RafsBlobTable> {
        let mut blob_table = match build_ctx.fs_version {
            RafsVersion::V5 => RafsBlobTable::V5(RafsV5BlobTable::new()),
            RafsVersion::V6 => RafsBlobTable::V6(RafsV6BlobTable::new()),
        };

        for ctx in &self.blobs {
            let blob_id = ctx.blob_id.clone();
            let blob_prefetch_size = u32::try_from(ctx.blob_prefetch_size)?;
            let chunk_count = ctx.chunk_count;
            let decompressed_blob_size = ctx.uncompressed_blob_size;
            let compressed_blob_size = ctx.compressed_blob_size;
            let mut flags = RafsSuperFlags::empty();
            match &mut blob_table {
                RafsBlobTable::V5(table) => {
                    let blob_features = BlobFeatures::from_bits(ctx.blob_meta_header.features())
                        .ok_or_else(|| anyhow!("invalid blob features"))?;
                    flags |= RafsSuperFlags::from(ctx.blob_compressor);
                    flags |= RafsSuperFlags::from(ctx.blob_digester);
                    table.add(
                        blob_id,
                        0,
                        blob_prefetch_size,
                        ctx.chunk_size,
                        chunk_count,
                        decompressed_blob_size,
                        compressed_blob_size,
                        blob_features,
                        flags,
                        build_ctx.is_chunkdict_generated,
                    );
                }
                RafsBlobTable::V6(table) => {
                    flags |= RafsSuperFlags::from(ctx.blob_compressor);
                    flags |= RafsSuperFlags::from(ctx.blob_digester);
                    flags |= RafsSuperFlags::from(ctx.blob_cipher);
                    table.add(
                        blob_id,
                        0,
                        blob_prefetch_size,
                        ctx.chunk_size,
                        chunk_count,
                        decompressed_blob_size,
                        compressed_blob_size,
                        flags,
                        ctx.blob_meta_digest,
                        ctx.blob_toc_digest,
                        ctx.blob_meta_size,
                        ctx.blob_toc_size,
                        build_ctx.is_chunkdict_generated,
                        ctx.blob_meta_header,
                        ctx.cipher_object.clone(),
                        ctx.cipher_ctx.clone(),
                    );
                }
            }
        }

        Ok(blob_table)
    }
}

/// BootstrapContext is used to hold in memory data of bootstrap during build.
pub struct BootstrapContext {
    /// This build has a parent bootstrap.
    pub layered: bool,
    /// Cache node indexes for regular-file hardlinks,
    /// HashMap<(layer_index, real_inode, dev), Vec<TreeNode>>.
    pub(crate) inode_map: HashMap<(u16, Inode, u64), Vec<TreeNode>>,
    /// Number of unique inodes in the generated filesystem.
    pub(crate) inode_count: u64,
    /// Current position to write in f_bootstrap
    pub(crate) offset: u64,
    pub(crate) writer: Box<dyn RafsIoWrite>,
    /// Not fully used blocks
    pub(crate) v6_available_blocks: Vec<VecDeque<u64>>,

    next_ino: Inode,
}

impl BootstrapContext {
    /// Create a new instance of [BootstrapContext].
    pub fn new(storage: Option<ArtifactStorage>, layered: bool) -> Result<Self> {
        let writer = if let Some(storage) = storage {
            Box::new(BootstrapFileWriter {
                data: ArtifactMemoryWriter::default(),
                file: ArtifactWriter::new(storage)?,
                written: false,
            }) as Box<dyn RafsIoWrite>
        } else {
            Box::<ArtifactMemoryWriter>::default() as Box<dyn RafsIoWrite>
        };

        Ok(Self {
            layered,
            inode_map: HashMap::new(),
            inode_count: 0,
            next_ino: 1,
            offset: EROFS_BLOCK_SIZE_4096,
            writer,
            v6_available_blocks: vec![
                VecDeque::new();
                EROFS_BLOCK_SIZE_4096 as usize / EROFS_INODE_SLOT_SIZE
            ],
        })
    }

    /// Align the write position.
    pub fn align_offset(&mut self, align_size: u64) {
        if !self.offset.is_multiple_of(align_size) {
            self.offset = div_round_up(self.offset, align_size) * align_size;
        }
    }

    /// Get the next available inode number.
    pub(crate) fn get_next_ino(&self) -> Inode {
        self.next_ino
    }

    /// Generate next inode number.
    pub(crate) fn generate_next_ino(&mut self) -> Inode {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    // Only used to allocate space for metadata(inode / inode + inline data).
    // Try to find an used block with no less than `size` space left.
    // If found it, return the offset where we can store data.
    // If not, return 0.
    pub(crate) fn allocate_available_block(&mut self, size: u64, block_size: u64) -> u64 {
        if size >= block_size {
            return 0;
        }

        let min_idx = div_round_up(size, EROFS_INODE_SLOT_SIZE as u64) as usize;
        let max_idx = div_round_up(block_size, EROFS_INODE_SLOT_SIZE as u64) as usize;

        for idx in min_idx..max_idx {
            let blocks = &mut self.v6_available_blocks[idx];
            if let Some(mut offset) = blocks.pop_front() {
                offset += block_size - (idx * EROFS_INODE_SLOT_SIZE) as u64;
                self.append_available_block(
                    offset + (min_idx * EROFS_INODE_SLOT_SIZE) as u64,
                    block_size,
                );
                return offset;
            }
        }

        0
    }

    // Append the block that `offset` belongs to corresponding deque.
    pub(crate) fn append_available_block(&mut self, offset: u64, block_size: u64) {
        if !offset.is_multiple_of(block_size) {
            let avail = block_size - offset % block_size;
            let idx = avail as usize / EROFS_INODE_SLOT_SIZE;
            self.v6_available_blocks[idx].push_back(round_down(offset, block_size));
        }
    }
}

/// BootstrapManager is used to hold the parent bootstrap reader and create new bootstrap context.
#[derive(Clone)]
pub struct BootstrapManager {
    pub(crate) f_parent_path: Option<PathBuf>,
    pub(crate) bootstrap_storage: Option<ArtifactStorage>,
}

impl BootstrapManager {
    /// Create a new instance of [BootstrapManager]
    pub fn new(bootstrap_storage: Option<ArtifactStorage>, f_parent_path: Option<String>) -> Self {
        Self {
            f_parent_path: f_parent_path.map(PathBuf::from),
            bootstrap_storage,
        }
    }

    /// Create a new instance of [BootstrapContext]
    pub fn create_ctx(&self) -> Result<BootstrapContext> {
        BootstrapContext::new(self.bootstrap_storage.clone(), self.f_parent_path.is_some())
    }
}

pub struct BuildContext {
    /// Blob id (user specified or sha256(blob)).
    pub blob_id: String,

    /// When filling local blobcache file, chunks are arranged as per the
    /// `decompress_offset` within chunk info. Therefore, provide a new flag
    /// to image tool thus to align chunks in blob with 4k size.
    pub aligned_chunk: bool,
    /// Add a offset for compressed blob.
    pub blob_offset: u64,
    /// Blob chunk compress flag.
    pub compressor: compress::Algorithm,
    /// Inode and chunk digest algorithm flag.
    pub digester: digest::Algorithm,
    /// Blob encryption algorithm flag.
    pub cipher: crypt::Algorithm,
    pub crc32_algorithm: crc32::Algorithm,
    /// Save host uid gid in each inode.
    pub explicit_uidgid: bool,
    /// whiteout spec: overlayfs or oci
    pub whiteout_spec: WhiteoutSpec,
    /// Chunk slice size.
    pub chunk_size: u32,
    /// Batch chunk data size.
    pub batch_size: u32,
    /// Version number of output metadata and data blob.
    pub fs_version: RafsVersion,
    /// Whether any directory/file has extended attributes.
    pub has_xattr: bool,

    /// Format conversion type.
    pub conversion_type: ConversionType,
    /// Path of source to build the image from:
    /// - Directory: `source_path` should be a directory path
    /// - StargzIndex: `source_path` should be a stargz index json file path
    pub source_path: PathBuf,

    /// Track file/chunk prefetch state.
    pub prefetch: Prefetch,

    /// Storage writing blob to single file or a directory.
    pub blob_storage: Option<ArtifactStorage>,
    pub external_blob_storage: Option<ArtifactStorage>,
    pub blob_zran_generator: Option<Mutex<ZranContextGenerator<File>>>,
    pub blob_batch_generator: Option<Mutex<BatchContextGenerator>>,
    pub blob_tar_reader: Option<BufReaderInfo<File>>,
    pub blob_features: BlobFeatures,
    pub blob_inline_meta: bool,

    pub features: Features,
    pub configuration: Arc<ConfigV2>,
    /// Generate the blob cache and blob meta
    pub blob_cache_generator: Option<BlobCacheGenerator>,

    /// Whether is chunkdict.
    pub is_chunkdict_generated: bool,
    /// Nydus attributes for different build behavior.
    pub attributes: Attributes,
}

impl BuildContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        blob_id: String,
        aligned_chunk: bool,
        blob_offset: u64,
        compressor: compress::Algorithm,
        digester: digest::Algorithm,
        explicit_uidgid: bool,
        whiteout_spec: WhiteoutSpec,
        conversion_type: ConversionType,
        source_path: PathBuf,
        prefetch: Prefetch,
        blob_storage: Option<ArtifactStorage>,
        external_blob_storage: Option<ArtifactStorage>,
        blob_inline_meta: bool,
        features: Features,
        encrypt: bool,
        attributes: Attributes,
    ) -> Self {
        // It's a flag for images built with new nydus-image 2.2 and newer.
        let mut blob_features = BlobFeatures::CAP_TAR_TOC;
        if blob_inline_meta {
            blob_features |= BlobFeatures::INLINED_FS_META;
            blob_features |= BlobFeatures::HAS_TAR_HEADER;
        };
        if features.is_enabled(Feature::BlobToc) {
            blob_features |= BlobFeatures::HAS_TOC;
            blob_features |= BlobFeatures::HAS_TAR_HEADER;
        }
        if conversion_type == ConversionType::TarToTarfs {
            blob_features |= BlobFeatures::TARFS;
        }

        let cipher = if encrypt {
            crypt::Algorithm::Aes128Xts
        } else {
            crypt::Algorithm::None
        };

        let crc32_algorithm = crc32::Algorithm::Crc32Iscsi;
        BuildContext {
            blob_id,
            aligned_chunk,
            blob_offset,
            compressor,
            digester,
            cipher,
            crc32_algorithm,
            explicit_uidgid,
            whiteout_spec,

            chunk_size: RAFS_DEFAULT_CHUNK_SIZE as u32,
            batch_size: 0,
            fs_version: RafsVersion::default(),

            conversion_type,
            source_path,

            prefetch,
            blob_storage,
            external_blob_storage,
            blob_zran_generator: None,
            blob_batch_generator: None,
            blob_tar_reader: None,
            blob_features,
            blob_inline_meta,
            has_xattr: false,

            features,
            configuration: Arc::new(ConfigV2::default()),
            blob_cache_generator: None,
            is_chunkdict_generated: false,

            attributes,
        }
    }

    pub fn set_fs_version(&mut self, fs_version: RafsVersion) {
        self.fs_version = fs_version;
    }

    pub fn set_chunk_size(&mut self, chunk_size: u32) {
        self.chunk_size = chunk_size;
    }

    pub fn set_batch_size(&mut self, batch_size: u32) {
        self.batch_size = batch_size;
    }

    pub fn set_configuration(&mut self, config: Arc<ConfigV2>) {
        self.configuration = config;
    }

    pub fn set_is_chunkdict(&mut self, is_chunkdict: bool) {
        self.is_chunkdict_generated = is_chunkdict;
    }
}

impl Default for BuildContext {
    fn default() -> Self {
        Self {
            blob_id: String::new(),
            aligned_chunk: false,
            blob_offset: 0,
            compressor: compress::Algorithm::default(),
            digester: digest::Algorithm::default(),
            cipher: crypt::Algorithm::None,
            crc32_algorithm: crc32::Algorithm::default(),
            explicit_uidgid: true,
            whiteout_spec: WhiteoutSpec::default(),

            chunk_size: RAFS_DEFAULT_CHUNK_SIZE as u32,
            batch_size: 0,
            fs_version: RafsVersion::default(),

            conversion_type: ConversionType::default(),
            source_path: PathBuf::new(),

            prefetch: Prefetch::default(),
            blob_storage: None,
            external_blob_storage: None,
            blob_zran_generator: None,
            blob_batch_generator: None,
            blob_tar_reader: None,
            blob_features: BlobFeatures::empty(),
            has_xattr: true,
            blob_inline_meta: false,
            features: Features::new(),
            configuration: Arc::new(ConfigV2::default()),
            blob_cache_generator: None,
            is_chunkdict_generated: false,

            attributes: Attributes::default(),
        }
    }
}

/// BuildOutput represents the output in this build.
#[derive(Default, Debug, Clone)]
pub struct BuildOutput {
    /// Blob ids in the blob table of bootstrap.
    pub blobs: Vec<String>,
    /// The size of output blob in this build.
    pub blob_size: Option<u64>,
    /// External blob ids in the blob table of external bootstrap.
    pub external_blobs: Vec<String>,
    /// File path for the metadata blob.
    pub bootstrap_path: Option<String>,
    /// File path for the external metadata blob.
    pub external_bootstrap_path: Option<String>,
}

impl fmt::Display for BuildOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "meta blob path: {}",
            self.bootstrap_path.as_deref().unwrap_or("<none>")
        )?;
        writeln!(
            f,
            "data blob size: 0x{:x}",
            self.blob_size.unwrap_or_default()
        )?;
        if self.external_blobs.is_empty() {
            write!(f, "data blobs: {:?}", self.blobs)?;
        } else {
            writeln!(f, "data blobs: {:?}", self.blobs)?;
            writeln!(
                f,
                "external meta blob path: {}",
                self.external_bootstrap_path.as_deref().unwrap_or("<none>")
            )?;
            write!(f, "external data blobs: {:?}", self.external_blobs)?;
        }
        Ok(())
    }
}

impl BuildOutput {
    /// Create a new instance of [BuildOutput].
    pub fn new(
        blob_mgr: &BlobManager,
        external_blob_mgr: Option<&BlobManager>,
        bootstrap_storage: &Option<ArtifactStorage>,
        external_bootstrap_storage: &Option<ArtifactStorage>,
    ) -> Result<BuildOutput> {
        let blobs = blob_mgr.get_blob_ids();
        let blob_size = blob_mgr.get_last_blob().map(|b| b.compressed_blob_size);
        let bootstrap_path = bootstrap_storage
            .as_ref()
            .map(|stor| stor.display().to_string());
        let external_bootstrap_path = external_bootstrap_storage
            .as_ref()
            .map(|stor| stor.display().to_string());
        let external_blobs = external_blob_mgr
            .map(|mgr| mgr.get_blob_ids())
            .unwrap_or_default();

        Ok(Self {
            blobs,
            external_blobs,
            blob_size,
            bootstrap_path,
            external_bootstrap_path,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use nydus_api::{BackendConfigV2, ConfigV2Internal, LocalFsConfig};

    use super::*;

    #[test]
    fn test_blob_context_from() {
        let mut blob = BlobInfo::new(
            1,
            "blob_id".to_string(),
            16,
            8,
            4,
            2,
            BlobFeatures::INLINED_FS_META | BlobFeatures::SEPARATE | BlobFeatures::HAS_TOC,
        );
        let root_dir = &std::env::var("CARGO_MANIFEST_DIR").expect("$CARGO_MANIFEST_DIR");
        let mut source_path = PathBuf::from(root_dir);
        source_path.push("../tests/texture/blobs/be7d77eeb719f70884758d1aa800ed0fb09d701aaec469964e9d54325f0d5fef");
        assert!(blob
            .set_blob_id_from_meta_path(source_path.as_path())
            .is_ok());
        blob.set_blob_meta_size(2);
        blob.set_blob_toc_size(2);
        blob.set_blob_meta_digest([32u8; 32]);
        blob.set_blob_toc_digest([64u8; 32]);
        blob.set_blob_meta_info(1, 2, 4, 8);

        let mut ctx = BuildContext::default();
        ctx.configuration.internal.set_blob_accessible(true);
        let config = ConfigV2 {
            version: 2,
            backend: Some(BackendConfigV2 {
                backend_type: "localfs".to_owned(),
                localdisk: None,
                localfs: Some(LocalFsConfig {
                    blob_file: source_path.to_str().unwrap().to_owned(),
                    dir: "/tmp".to_owned(),
                    alt_dirs: vec!["/var/nydus/cache".to_owned()],
                }),
                oss: None,
                s3: None,
                registry: None,
                http_proxy: None,
            }),
            external_backends: Vec::new(),
            id: "id".to_owned(),
            cache: None,
            rafs: None,
            overlay: None,
            internal: ConfigV2Internal {
                blob_accessible: Arc::new(AtomicBool::new(true)),
            },
        };
        ctx.set_configuration(config.into());

        let chunk_source = ChunkSource::Dict;

        let blob_ctx = BlobContext::from(&ctx, &blob, chunk_source);

        assert!(blob_ctx.is_ok());
        let blob_ctx = blob_ctx.unwrap();
        assert_eq!(blob_ctx.uncompressed_blob_size, 16);
        assert!(blob_ctx.blob_meta_info_enabled);
    }

    #[test]
    fn test_conversion_type_from_str() {
        assert_eq!(
            ConversionType::from_str("dir-rafs").unwrap(),
            ConversionType::DirectoryToRafs
        );
        assert_eq!(
            ConversionType::from_str("dir-stargz").unwrap(),
            ConversionType::DirectoryToStargz
        );
        assert_eq!(
            ConversionType::from_str("targz-rafs").unwrap(),
            ConversionType::TargzToRafs
        );
        assert_eq!(
            ConversionType::from_str("tar-rafs").unwrap(),
            ConversionType::TarToRafs
        );
        assert_eq!(
            ConversionType::from_str("estargz-ref").unwrap(),
            ConversionType::EStargzToRef
        );
        // backward compat aliases
        assert_eq!(
            ConversionType::from_str("directory").unwrap(),
            ConversionType::DirectoryToRafs
        );
        assert_eq!(
            ConversionType::from_str("stargz_index").unwrap(),
            ConversionType::EStargzIndexToRef
        );
        // invalid
        assert!(ConversionType::from_str("invalid-type").is_err());
    }

    #[test]
    fn test_conversion_type_is_to_ref() {
        assert!(ConversionType::EStargzToRef.is_to_ref());
        assert!(ConversionType::EStargzIndexToRef.is_to_ref());
        assert!(ConversionType::TargzToRef.is_to_ref());
        assert!(ConversionType::TarToRef.is_to_ref());
        assert!(ConversionType::TarToTarfs.is_to_ref());
        assert!(!ConversionType::DirectoryToRafs.is_to_ref());
        assert!(!ConversionType::TargzToRafs.is_to_ref());
        assert!(!ConversionType::TarToRafs.is_to_ref());
    }

    #[test]
    fn test_conversion_type_display() {
        assert_eq!(ConversionType::DirectoryToRafs.to_string(), "dir-rafs");
        assert_eq!(ConversionType::DirectoryToStargz.to_string(), "dir-stargz");
        assert_eq!(ConversionType::TargzToRafs.to_string(), "targz-rafs");
        assert_eq!(ConversionType::TarToRafs.to_string(), "tar-rafs");
        assert_eq!(ConversionType::EStargzToRef.to_string(), "estargz-ref");
        assert_eq!(ConversionType::TarToTarfs.to_string(), "tar-tarfs");
    }

    #[test]
    fn test_artifact_storage_default() {
        let storage = ArtifactStorage::default();
        // Default is SingleFile with empty path
        assert_eq!(storage.display().to_string(), "");
    }

    #[test]
    fn test_artifact_storage_add_suffix_single_file() {
        let mut storage = ArtifactStorage::SingleFile(PathBuf::from("/tmp/blob"));
        storage.add_suffix("data");
        assert_eq!(storage.display().to_string(), "/tmp/blob.data");
    }

    #[test]
    fn test_noop_artifact_writer() {
        let mut writer = NoopArtifactWriter::default();
        assert_eq!(writer.pos().unwrap(), 0);
        let n = writer.write(b"hello").unwrap();
        assert_eq!(n, 5);
        assert_eq!(writer.pos().unwrap(), 5);
        writer.write_all(b"world!").unwrap();
        assert_eq!(writer.pos().unwrap(), 11);
        assert!(writer.flush().is_ok());
        assert!(writer.finalize(None).is_ok());
        assert_eq!(writer.pos().unwrap(), 11);
    }

    #[test]
    fn test_bootstrap_context_writes_file_on_finalize() {
        let file = TempFile::new().unwrap();
        let path = file.as_path().to_path_buf();
        let storage = ArtifactStorage::SingleFile(path.clone());
        let mut ctx = BootstrapContext::new(Some(storage), false).unwrap();
        ctx.writer.seek_offset(4096).unwrap();
        ctx.writer.write_all(b"inode").unwrap();
        ctx.writer.seek_offset(0).unwrap();
        ctx.writer.write_all(b"super").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);

        ctx.writer.finalize(Some(String::default())).unwrap();
        ctx.writer.finalize(Some(String::default())).unwrap();
        let data = fs::read(&path).unwrap();
        assert_eq!(data.len(), 4096 + 5);
        assert_eq!(&data[..5], b"super");
        assert!(data[5..4096].iter().all(|&b| b == 0));
        assert_eq!(&data[4096..], b"inode");

        let dir = vmm_sys_util::tempdir::TempDir::new().unwrap();
        let mut dir_ctx = BootstrapContext::new(
            Some(ArtifactStorage::FileDir((
                dir.as_path().to_path_buf(),
                String::new(),
            ))),
            false,
        )
        .unwrap();
        dir_ctx.writer.write_all(b"merged").unwrap();
        assert_eq!(dir_ctx.writer.as_bytes().unwrap().as_ref(), b"merged");
        dir_ctx.writer.finalize(Some("boot".to_string())).unwrap();
        assert_eq!(fs::read(dir.as_path().join("boot")).unwrap(), b"merged");

        let dropped = TempFile::new().unwrap();
        let dropped_path = dropped.as_path().to_path_buf();
        let mut drop_ctx = BootstrapContext::new(
            Some(ArtifactStorage::SingleFile(dropped_path.clone())),
            false,
        )
        .unwrap();
        drop_ctx.writer.write_all(b"unused").unwrap();
        drop_ctx.writer.finalize(None).unwrap();
        assert!(!dropped_path.exists());
    }
}
