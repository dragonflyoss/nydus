use bytesize::ByteSize;
use clap::{Parser, ValueEnum};
use nydus::build::{
    blob_metadata_sidecar_path, build_image, build_image_from_tar_layer,
    save_blob_metadata_sidecar, BuildImageOptions, ChunkDedup, Image, NativeLayout,
};
use nydus::error::{Context, Error, Result};
use nydus_format::blob::{BlobFooter, BlobMetadata, BlobMetadataCompressor, BlobMetadataDigester};
use nydus_format::erofs::{ZErofsCompressor, EROFS_BLOB_ID_SIZE};
use nydus_telemetry::logging::init_command_tracing;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use tabled::{settings::Style, Table, Tabled};
use tracing::{warn, Level};

#[derive(Debug, Clone, Parser)]
#[command(group(
    clap::ArgGroup::new("blob_output")
        .required(true)
        .args(["blob", "blob_dir"]),
))]
pub struct BuildCommand {
    #[arg(
        help = "Specify the source to build the nydus image from: a directory (--source-type dir) or one OCI layer tarball, gzip or plain (--source-type tar)"
    )]
    source: PathBuf,

    #[arg(
        long,
        value_enum,
        default_value_t = SourceType::Dir,
        env = "NYDUS_BUILD_SOURCE_TYPE",
        help = "Specify the source type. tar stream-converts one OCI layer tarball: file data is written to the blob as the tar is read, no rootfs is staged on disk, and whiteout entries are kept for the merge subcommand"
    )]
    source_type: SourceType,

    #[arg(
        long,
        env = "NYDUS_BUILD_BLOB",
        help = "Specify the file path to save the image as a single self-contained full blob; if the path is an existing FIFO the blob is streamed into it"
    )]
    blob: Option<PathBuf>,

    #[arg(
        long,
        env = "NYDUS_BUILD_BLOB_DIR",
        help = "Specify the content-addressed store directory to save the full blob into, named by its SHA256, so mounts resolve it through the bootstrap and images share the store"
    )]
    blob_dir: Option<PathBuf>,

    #[arg(
        long,
        default_value = "0",
        env = "NYDUS_BUILD_EROFS_DATA_ALIGNMENT",
        help = "With an erofs-* compressor, start files of at least this size on this boundary of the layer data (a power of two multiple of 4KiB), so block-level dedup and snapshots of the volume see identical files at stable offsets, e.g. 2mib for cloud disks deduplicating at 2MiB; 0 (the default) packs files back to back"
    )]
    erofs_data_alignment: ByteSize,

    #[arg(
        long,
        env = "NYDUS_BUILD_BOOTSTRAP",
        help = "Specify the file path to save the standalone bootstrap: the store layout's entry point, whose device table records each blob's SHA256"
    )]
    bootstrap: Option<PathBuf>,

    #[arg(
        long,
        env = "NYDUS_BUILD_CHUNK_SIZE",
        help = "Specify the file chunk size (a power of two, >= 4KiB, and 4KiB-aligned; default 2MiB) for the chunk-based layouts (none, zstd, lz4, erofs-none). Chunk groups are sized independently by --chunk-group-minimum-size: when the chunk size is smaller, full chunks are packed together. It does not apply to erofs-lz4 and erofs-zstd, whose files are pclusters. The value needs to be set with human readable format, for example: 256kib, 1mib, 2mib"
    )]
    chunk_size: Option<ByteSize>,

    #[arg(
        long = "chunk-group-minimum-size",
        env = "NYDUS_BUILD_CHUNK_GROUP_MINIMUM_SIZE",
        help = "Specify the chunk group minimum size (a power of two between 4KiB and 512MiB; default 2MiB, independent of the chunk size): every chunk group but the last of a blob spans at least this much, the granularity a content-addressed cache deduplicates at. A chunk of at least this size is a group of its own, so its compressed bytes are one frame the cache can serve by the chunk's digest alone; smaller chunks, including full chunks when the chunk size is below this minimum, are packed in order into shared groups spanning one to four times it, closed at content-defined boundaries so that near-identical images share their packs. Larger values mean fewer, larger objects and slightly better compression, smaller ones less retransmission when a few files change between image versions. It does not apply to the erofs-* compressors. The value needs to be set with human readable format, for example: 256kib, 1mib, 2mib"
    )]
    chunk_group_min_size: Option<ByteSize>,
    #[arg(
        long,
        value_enum,
        default_value_t = Compressor::Zstd,
        env = "NYDUS_BUILD_COMPRESSOR",
        help = "Specify the data layout and compression. zstd, lz4 and none build chunk groups the nydus daemon fetches on demand and decodes, described by the blob meta. The erofs-* values instead build a native EROFS layer without blob meta: the full blob's data region is the raw layer device, so the store file serves as a device= of a kernel block-device mount and the nydus daemons never fetch it on demand. erofs-none stores the chunks uncompressed at their block addresses; erofs-lz4 and erofs-zstd compress file data into native LZ4 or zstd pclusters the kernel decompresses (64KiB pclusters, files up to 64KiB packed into the shared fragment inode; kernel mounts need 6.1+ for erofs-lz4 and 6.10+ for erofs-zstd). --digester does not apply to the erofs-* values"
    )]
    compressor: Compressor,

    #[arg(
        long,
        value_enum,
        default_value_t = Digester::Blake3,
        env = "NYDUS_BUILD_DIGESTER",
        help = "Specify the digest algorithm recorded in the blob meta, one BLAKE3 digest per chunk group over its chunks back to back, for a lone chunk its content digest; \"none\" records no digests and skips hashing, for content already verified upstream"
    )]
    digester: Digester,

    #[arg(
        long,
        env = "NYDUS_BUILD_BLOB_ID",
        value_parser = parse_blob_id,
        help = "Name the blob with this 64-hex id (e.g. the OCI layer digest) instead of its SHA256, skipping the data and full-blob hashing; with --blob-dir an existing entry of that name is replaced. Only local stores resolve such blobs (the id is the file name under --blob-dir); a registry serves blobs by their real digest"
    )]
    blob_id: Option<[u8; EROFS_BLOB_ID_SIZE]>,

    #[arg(
        long,
        env = "NYDUS_BUILD_THREADS",
        help = "Specify the number of compression worker threads (defaults to available parallelism capped at 8 for z_erofs and 2 for chunk groups)"
    )]
    threads: Option<std::num::NonZeroUsize>,

    #[arg(
        long,
        help = "Specify the absolute or current-working-directory-relative paths to exclude. May be specified multiple times. Entries inside the source tree are omitted from the blob and the resulting filesystem tree entirely"
    )]
    exclude: Vec<PathBuf>,

    #[arg(
        short = 'l',
        long,
        default_value = "info",
        env = "NYDUS_BUILD_LOG_LEVEL",
        help = "Specify the logging level [trace, debug, info, warn, error]"
    )]
    log_level: Level,

    #[arg(
        long,
        hide = true,
        default_value_t = true,
        env = "NYDUS_BUILD_CONSOLE",
        help = "Specify whether to print log"
    )]
    console: bool,
}

/// What the positional source is.
#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum SourceType {
    /// A directory tree.
    Dir,
    /// One OCI layer tarball (gzip or plain tar).
    Tar,
}

/// The data layout and compression.
#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum Compressor {
    /// Chunk groups stored plain.
    None,
    /// Chunk groups compressed with zstd.
    Zstd,
    /// Chunk groups compressed with LZ4 (block format).
    Lz4,
    /// Native EROFS device with uncompressed chunks at their block addresses.
    ErofsNone,
    /// Native EROFS device of z_erofs LZ4 pclusters decompressed by the kernel.
    ErofsLz4,
    /// Native EROFS device of z_erofs zstd pclusters decompressed by the
    /// kernel (6.10+).
    ErofsZstd,
}

impl Compressor {
    /// The native layout, for the values that build a raw EROFS device
    /// instead of chunk groups.
    fn native(self) -> Option<NativeLayout> {
        match self {
            Self::ErofsNone => Some(NativeLayout::Plain),
            Self::ErofsLz4 => Some(NativeLayout::Compressed(ZErofsCompressor::Lz4)),
            Self::ErofsZstd => Some(NativeLayout::Compressed(ZErofsCompressor::Zstd)),
            Self::None | Self::Zstd | Self::Lz4 => None,
        }
    }
}

/// Implement the conversion from Compressor to BlobMetadataCompressor.
impl From<Compressor> for BlobMetadataCompressor {
    fn from(value: Compressor) -> Self {
        match value {
            Compressor::None => Self::None,
            Compressor::Zstd => Self::Zstd,
            Compressor::Lz4 => Self::Lz4Block,
            // Native layers carry no chunk-based compression.
            Compressor::ErofsNone | Compressor::ErofsLz4 | Compressor::ErofsZstd => Self::None,
        }
    }
}

/// The chunk digest algorithm.
#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
pub enum Digester {
    Blake3,
    None,
}

impl Digester {
    /// The blob meta digester this choice stands for, `None` for none.
    fn blob_metadata_digester(self) -> Option<BlobMetadataDigester> {
        match self {
            Self::Blake3 => Some(BlobMetadataDigester::Blake3),
            Self::None => None,
        }
    }
}

fn parse_blob_id(s: &str) -> std::result::Result<[u8; EROFS_BLOB_ID_SIZE], String> {
    let s = s.strip_prefix("sha256:").unwrap_or(s);
    let mut id = [0u8; EROFS_BLOB_ID_SIZE];
    hex::decode_to_slice(s, &mut id).map_err(|_| {
        format!(
            "blob id must be {} hexadecimal characters",
            EROFS_BLOB_ID_SIZE * 2
        )
    })?;
    Ok(id)
}

/// Implement the execute for BuildCommand.
impl BuildCommand {
    /// Executes the build sub command, building a nydus image from the
    /// source directory.
    pub fn execute(&self) -> Result<()> {
        // Initializes the tracing subscriber for logging, using the specified log level and
        // console output preference.
        let _guards = init_command_tracing(self.log_level, self.console);

        // Validates the flag combination and the source directory before proceeding with the build.
        self.validate()?;

        // Prepares the build options by canonicalizing paths and checking the chunk geometry.
        let options = self.prepare()?;

        // Runs the build process, writing the full blob, settling it under its final name,
        // persisting sidecar artifacts, and printing the summary.
        self.run(&options)
    }

    /// Validates the flag combination before any expensive work: the
    /// standalone bootstrap must not overwrite the blob, and the source must
    /// match `--source-type` (a directory, or a layer tarball which may be a
    /// FIFO).
    fn validate(&self) -> Result<()> {
        let full_blob_path = self.blob.clone().or_else(|| {
            self.blob_dir
                .as_ref()
                .zip(self.blob_id.as_ref())
                .map(|(dir, id)| dir.join(hex::encode(id)))
        });
        self.validate_output_paths(full_blob_path.as_deref())?;
        if self.erofs_data_alignment.as_u64() != 0 && self.compressor.native().is_none() {
            return Err(Error::InvalidParameter(
                "--erofs-data-alignment requires an erofs-* compressor".to_string(),
            ));
        }

        match self.source_type {
            SourceType::Dir => {
                if !self.source.is_dir() {
                    return Err(Error::InvalidParameter(format!(
                        "source {} is not a directory",
                        self.source.display()
                    )));
                }
            }
            // FIFOs are allowed so layers can be streamed in.
            SourceType::Tar => {
                if !self.source.exists() || self.source.is_dir() {
                    return Err(Error::InvalidParameter(format!(
                        "source {} is not a layer tarball",
                        self.source.display()
                    )));
                }
            }
        }

        Ok(())
    }

    fn validate_output_paths(&self, full_blob_path: Option<&Path>) -> Result<()> {
        let sidecar = full_blob_path.map(Self::blob_metadata_path);
        let mut paths = Vec::new();
        for (name, path) in [
            ("--blob", full_blob_path),
            ("blob metadata sidecar", sidecar.as_deref()),
            ("--bootstrap", self.bootstrap.as_deref()),
            (
                "tar source",
                (self.source_type == SourceType::Tar).then_some(self.source.as_path()),
            ),
        ] {
            let Some(path) = path else { continue };
            let resolved = Self::resolve_path(path)
                .with_context(|| format!("failed to resolve {name}: {}", path.display()))?;
            let identity = match fs::metadata(path) {
                Ok(metadata) => Some((metadata.dev(), metadata.ino())),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("failed to inspect {name}: {}", path.display()));
                }
            };
            for (other_name, other_path, other_identity) in &paths {
                if resolved == *other_path || (identity.is_some() && identity == *other_identity) {
                    return Err(Error::InvalidParameter(format!(
                        "{name} and {other_name} must point to different files: {}",
                        path.display()
                    )));
                }
            }
            paths.push((name, resolved, identity));
        }
        Ok(())
    }

    fn resolve_path(path: &Path) -> std::io::Result<PathBuf> {
        if path.as_os_str().is_empty() {
            return std::env::current_dir();
        }
        match fs::canonicalize(path) {
            Ok(resolved) => Ok(resolved),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let parent = path.parent().ok_or(err)?;
                if let Ok(target) = fs::read_link(path) {
                    return Self::resolve_path(&parent.join(target));
                }
                let mut resolved = Self::resolve_path(parent)?;
                match path.components().next_back() {
                    Some(Component::Normal(name)) => resolved.push(name),
                    Some(Component::ParentDir) => {
                        resolved.pop();
                    }
                    _ => {}
                }
                Ok(resolved)
            }
            Err(err) => Err(err),
        }
    }

    /// Lowers the raw CLI flags into validated [`BuildImageOptions`]: paths are
    /// canonicalized and the chunk/chunk-group geometry is checked before any
    /// output file or directory is created.
    fn prepare(&self) -> Result<BuildImageOptions> {
        let mut excludes: HashSet<PathBuf> = HashSet::new();
        let source = match self.source_type {
            SourceType::Dir => {
                let source = fs::canonicalize(&self.source).with_context(|| {
                    format!("failed to canonicalize source: {}", self.source.display())
                })?;

                for path in &self.exclude {
                    let canonical = fs::canonicalize(path).with_context(|| {
                        format!("failed to canonicalize exclude: {}", path.display())
                    })?;

                    if canonical.starts_with(&source) {
                        excludes.insert(canonical);
                    }
                }
                source
            }
            // The tar path streams from `self.source` directly (it may be a FIFO).
            SourceType::Tar => self.source.clone(),
        };

        let chunk_size = self
            .chunk_size
            .unwrap_or(ByteSize::b(BlobMetadata::DEFAULT_CHUNK_SIZE as u64));
        let chunk_size = u32::try_from(chunk_size.as_u64()).map_err(|_| {
            Error::InvalidParameter(format!("chunk size {chunk_size} exceeds the u32 range"))
        })?;

        let erofs_data_alignment =
            u32::try_from(self.erofs_data_alignment.as_u64()).map_err(|_| {
                Error::InvalidParameter(format!(
                    "data alignment {} exceeds the u32 range",
                    self.erofs_data_alignment
                ))
            })?;

        if let Some(layout) = self.compressor.native() {
            // Chunk groups and digests do not apply; the geometry is only
            // checked, and the chunk size cuts erofs-none files.
            return BuildImageOptions::new(
                source,
                chunk_size,
                BlobMetadataCompressor::None,
                excludes,
                self.bootstrap.is_some(),
            )?
            .with_digester(None)
            .with_blob_id(self.blob_id)
            .with_native(layout, erofs_data_alignment);
        }

        let options = BuildImageOptions::new(
            source,
            chunk_size,
            self.compressor.into(),
            excludes,
            self.bootstrap.is_some(),
        )?
        .with_digester(self.digester.blob_metadata_digester())
        .with_blob_id(self.blob_id)
        .with_threads(self.threads.map(std::num::NonZeroUsize::get));
        let options = match self.chunk_group_min_size {
            Some(chunk_group_min_size) => {
                let chunk_group_min_size =
                    u32::try_from(chunk_group_min_size.as_u64()).map_err(|_| {
                        Error::InvalidParameter(format!(
                            "chunk group minimum size {chunk_group_min_size} exceeds the u32 range"
                        ))
                    })?;
                options.with_chunk_group_min_size(chunk_group_min_size)?
            }
            None => options,
        };
        Ok(options)
    }

    /// Runs the build: writes the full blob, settles it under its final name,
    /// persists the sidecar artifacts, and prints the summary.
    fn run(&self, options: &BuildImageOptions) -> Result<()> {
        self.validate()?;
        let blob_output = BlobOutput::new(self.blob.as_deref(), self.blob_dir.as_deref())?;
        // An aligned layer is laid out for block-level dedup of the volume,
        // which also needs the blob file itself on the volume's grid.
        let writer = BufWriter::new(PreallocWriter::new(
            blob_output.create()?,
            self.erofs_data_alignment.as_u64(),
        ));
        let image = match self.source_type {
            SourceType::Dir => build_image(options, writer),
            SourceType::Tar => build_image_from_tar_layer(options, &self.source, writer),
        }
        .with_context(|| format!("failed to build image: {}", blob_output.path().display()))?;

        let final_path = match &blob_output {
            BlobOutput::File(path) => path.clone(),
            BlobOutput::Store { dir, .. } => dir.join(hex::encode(image.full_blob_digest)),
        };
        if let Err(err) = self.validate_output_paths(Some(&final_path)) {
            if let BlobOutput::Store { temp, .. } = &blob_output {
                fs::remove_file(temp).with_context(|| {
                    format!("failed to remove temporary blob: {}", temp.display())
                })?;
            }
            return Err(err);
        }
        let full_blob_path =
            blob_output.finalize(&image.full_blob_digest, options.blob_id().is_some())?;
        let blob_metadata_path = Self::save_blob_metadata(&image, &full_blob_path)?;
        self.save_bootstrap(&image)?;

        print_blob_build_summary(BlobBuildSummary {
            index: 0,
            data_blob_digest: &image.data_blob_digest,
            full_blob_digest: &image.full_blob_digest,
            blob_metadata: image.blob_metadata.as_ref(),
            blob_footer: &image.blob_footer,
            full_blob_path: &full_blob_path,
            blob_metadata_path: blob_metadata_path.as_deref(),
            bootstrap_path: self.bootstrap.as_deref(),
            native: options.native(),
            chunk_dedup: image.chunk_dedup,
            chunk_dedup_hits: image.chunk_dedup_hits,
            chunk_dedup_bytes_saved: image.chunk_dedup_bytes_saved,
        })
    }

    /// Persists the blob metadata sidecar next to the full blob
    /// (`<full_blob>.blob.meta`) and returns its path; native layers carry
    /// no blob meta and get no sidecar.
    fn save_blob_metadata(image: &Image, full_blob_path: &Path) -> Result<Option<PathBuf>> {
        let Some(blob_metadata) = image.blob_metadata.as_ref() else {
            return Ok(None);
        };
        Ok(Some(save_blob_metadata_sidecar(
            blob_metadata,
            full_blob_path,
        )?))
    }

    fn blob_metadata_path(full_blob_path: &Path) -> PathBuf {
        blob_metadata_sidecar_path(full_blob_path)
    }

    /// Persists the standalone bootstrap rendered during the build when
    /// `--bootstrap` was given.
    fn save_bootstrap(&self, image: &Image) -> Result<()> {
        if let Some(bootstrap) = &self.bootstrap {
            let bytes = image.standalone_bootstrap.as_ref().ok_or_else(|| {
                Error::InvalidParameter(
                    "standalone bootstrap was not rendered, request it in BuildImageOptions"
                        .to_string(),
                )
            })?;

            fs::write(bootstrap, bytes)
                .with_context(|| format!("failed to write bootstrap: {}", bootstrap.display()))?;
        }

        Ok(())
    }
}

/// Where the built full blob lands: a caller-named file (`--blob`) or a
/// content-addressed store where its SHA256 names it (`--blob-dir`).
enum BlobOutput {
    /// The exact path to write; an existing FIFO is streamed into.
    File(PathBuf),

    /// A temporary file inside the store, renamed to the SHA256 on finalize.
    Store { dir: PathBuf, temp: PathBuf },
}

/// Implement the blob output lifecycle for BlobOutput.
impl BlobOutput {
    fn new(blob: Option<&Path>, blob_dir: Option<&Path>) -> Result<Self> {
        match (blob, blob_dir) {
            (Some(blob), None) => Ok(Self::File(blob.to_path_buf())),
            (None, Some(dir)) => {
                fs::create_dir_all(dir)
                    .with_context(|| format!("failed to create blob-dir: {}", dir.display()))?;

                Ok(Self::Store {
                    dir: dir.to_path_buf(),
                    temp: Self::temp_path(dir),
                })
            }
            _ => unreachable!("clap enforces exactly one of --blob and --blob-dir"),
        }
    }

    /// The path the blob bytes are written to: the final path for a file, the
    /// temporary file for a store.
    fn path(&self) -> &Path {
        match self {
            Self::File(path) => path,
            Self::Store { temp, .. } => temp,
        }
    }

    /// Generates a unique temporary blob path inside the store, hidden and
    /// suffixed so a crashed build never collides with a content-addressed
    /// entry.
    fn temp_path(dir: &Path) -> PathBuf {
        dir.join(format!(".nydus-build-{}.tmp", uuid::Uuid::new_v4()))
    }

    /// Creates the write target. A single open covers both a regular file and
    /// a pre-created FIFO: POSIX ignores `O_TRUNC` on a FIFO, so the kernel
    /// picks the behavior from what the path is.
    fn create(&self) -> Result<File> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(self.path())
            .with_context(|| format!("failed to create blob: {}", self.path().display()))
    }

    /// Settles the blob under its final name: a file keeps the caller-named
    /// path; a store entry is renamed to its SHA256, dropping the temporary
    /// file when that digest already exists (dedup). An explicit id is not a
    /// content digest, so `replace` makes the rename overwrite instead.
    fn finalize(
        self,
        full_blob_digest: &[u8; EROFS_BLOB_ID_SIZE],
        replace: bool,
    ) -> Result<PathBuf> {
        match self {
            Self::File(path) => Ok(path),
            Self::Store { dir, temp } => {
                let full_blob_path = dir.join(hex::encode(full_blob_digest));
                if !replace && full_blob_path.exists() {
                    fs::remove_file(&temp).with_context(|| {
                        format!(
                            "failed to remove temporary blob after dedup hit: {}",
                            temp.display()
                        )
                    })?;

                    return Ok(full_blob_path);
                }

                fs::rename(&temp, &full_blob_path).with_context(|| {
                    format!(
                        "failed to rename blob {} to {}",
                        temp.display(),
                        full_blob_path.display()
                    )
                })?;

                Ok(full_blob_path)
            }
        }
    }
}

/// The blob file writer that allocates the space of the file ahead of the
/// writes, one step at a time.
///
/// A layer is streamed with its size unknown, and space allocated write by
/// write lands wherever the volume is free at the moment. ext4 serves a power
/// of two request from a free buddy of that size, which starts on a multiple
/// of it, so every step lands on that grid of the volume. Small steps still
/// find such a buddy on a fragmented volume.
struct PreallocWriter {
    /// The blob file.
    file: File,

    /// The length of the bytes written to the file.
    written: u64,

    /// The length of the space allocated for the file.
    allocated: u64,

    /// The length of the space allocated at a time; zero writes without
    /// allocating ahead.
    step: u64,
}

/// Implements the allocation of the blob file for PreallocWriter.
impl PreallocWriter {
    /// The smallest step the allocation grows by; a smaller alignment would
    /// cost an allocation per write.
    const MIN_STEP: u64 = 2 << 20;

    /// Creates a writer that allocates ahead in steps of the alignment, at
    /// least [Self::MIN_STEP]; a zero alignment writes without allocating
    /// ahead.
    fn new(file: File, alignment: u64) -> Self {
        let step = match alignment {
            0 => 0,
            alignment => alignment.max(Self::MIN_STEP),
        };

        Self {
            file,
            written: 0,
            allocated: 0,
            step,
        }
    }

    /// Allocates `len` bytes of `file` at `offset` without changing its size,
    /// only on Linux.
    #[allow(unused_variables)]
    fn allocate(file: &File, offset: u64, len: u64) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;

            loop {
                // SAFETY: fallocate takes no pointers.
                let ret = unsafe {
                    libc::fallocate(
                        file.as_raw_fd(),
                        libc::FALLOC_FL_KEEP_SIZE,
                        offset as libc::off_t,
                        len as libc::off_t,
                    )
                };
                if ret == 0 {
                    return Ok(());
                }

                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }

        #[cfg(not(target_os = "linux"))]
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Implements the write that allocates ahead for PreallocWriter.
impl Write for PreallocWriter {
    /// Writes the buffer after allocating the steps it runs into. A failed
    /// allocation (a FIFO, a file system without fallocate, a full volume)
    /// stops allocating ahead, and the writes still allocate what they need.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Allocate one step per request, so each request stays a power of two.
        while self.step != 0 && self.written + buf.len() as u64 > self.allocated {
            if let Err(err) = Self::allocate(&self.file, self.allocated, self.step) {
                warn!(
                    "failed to allocate the blob file ahead, falling back to plain writes: {}",
                    err
                );
                self.step = 0;
                break;
            }

            self.allocated += self.step;
        }

        let n = self.file.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    /// Flushes the blob file.
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Drop for PreallocWriter {
    /// Frees the unused tail of the last step; a failure only leaves it
    /// allocated.
    fn drop(&mut self) {
        if self.allocated > self.written {
            if let Err(err) = self.file.set_len(self.written) {
                warn!("failed to free the unused tail of the blob file: {}", err);
            }
        }
    }
}

struct BlobBuildSummary<'a> {
    index: usize,
    data_blob_digest: &'a [u8; EROFS_BLOB_ID_SIZE],
    full_blob_digest: &'a [u8; EROFS_BLOB_ID_SIZE],
    blob_metadata: Option<&'a BlobMetadata>,
    blob_footer: &'a BlobFooter,
    full_blob_path: &'a Path,
    blob_metadata_path: Option<&'a Path>,
    bootstrap_path: Option<&'a Path>,
    native: Option<NativeLayout>,
    chunk_dedup: ChunkDedup,
    chunk_dedup_hits: u64,
    chunk_dedup_bytes_saved: u64,
}

fn print_blob_build_summary(summary: BlobBuildSummary<'_>) -> Result<()> {
    #[derive(Debug, Tabled)]
    #[tabled(rename_all = "UPPERCASE")]
    struct BlobRow {
        #[tabled(rename = "BLOB INDEX")]
        blob_index: String,
        #[tabled(rename = "DATA BLOB DIGEST")]
        data_blob_digest: String,
        #[tabled(rename = "FULL BLOB DIGEST")]
        full_blob_digest: String,
        #[tabled(rename = "DATA LAYOUT")]
        data_layout: String,
        #[tabled(rename = "MAX BYTES PER CHUNK GROUP")]
        max_bytes_per_chunk_group: String,
        #[tabled(rename = "BYTES PER CHUNK GROUP INDEX")]
        bytes_per_chunk_group_index: String,
        #[tabled(rename = "CHUNK GROUP COUNT")]
        chunk_group_count: String,
        #[tabled(rename = "CHUNK COUNT")]
        chunk_count: String,
        #[tabled(rename = "CHUNK DIGESTER")]
        chunk_digester: String,
        #[tabled(rename = "CHUNK COMPRESSOR")]
        chunk_compressor: String,
        #[tabled(rename = "CHUNK DEDUP")]
        chunk_dedup: String,
        #[tabled(rename = "DEDUPED CHUNK COUNT")]
        deduped_chunk_count: String,
        #[tabled(rename = "DEDUPED CHUNK BYTES")]
        deduped_chunk_bytes: String,
        #[tabled(rename = "BLOB PAYLOAD SIZE")]
        blob_payload_size: String,
        #[tabled(rename = "BLOB COMPRESSED SIZE")]
        blob_compressed_size: String,
        #[tabled(rename = "BLOB UNCOMPRESSED SIZE")]
        blob_uncompressed_size: String,
        #[tabled(rename = "COMPRESSED DATA OFFSET")]
        compressed_data_offset: String,
        #[tabled(rename = "COMPRESSED DATA SIZE")]
        compressed_data_size: String,
        #[tabled(rename = "BOOTSTRAP OFFSET")]
        bootstrap_offset: String,
        #[tabled(rename = "BOOTSTRAP BLOCKS")]
        bootstrap_block_count: String,
        #[tabled(rename = "BLOB METADATA OFFSET")]
        blob_metadata_offset: String,
        #[tabled(rename = "BLOB METADATA BLOCKS")]
        blob_metadata_block_count: String,
        #[tabled(rename = "FULL BLOB PATH")]
        full_blob_path: String,
        #[tabled(rename = "BLOB METADATA PATH")]
        blob_metadata_path: String,
        #[tabled(rename = "BOOTSTRAP PATH")]
        bootstrap_path: String,
    }

    // Native layers carry no blob meta: their table shows the footer only.
    let meta = |field: fn(&BlobMetadata) -> String| {
        summary
            .blob_metadata
            .map(field)
            .unwrap_or_else(|| "-".to_string())
    };
    let row = BlobRow {
        blob_index: summary.index.to_string(),
        data_blob_digest: hex::encode(summary.data_blob_digest),
        full_blob_digest: hex::encode(summary.full_blob_digest),
        data_layout: match summary.native {
            Some(NativeLayout::Plain) => "erofs plain device".to_string(),
            Some(NativeLayout::Compressed(algorithm)) => format!("z_erofs {algorithm} device"),
            None => "chunk-based".to_string(),
        },
        max_bytes_per_chunk_group: meta(|meta| meta.max_bytes_per_chunk_group().to_string()),
        bytes_per_chunk_group_index: meta(|meta| meta.bytes_per_chunk_group_index().to_string()),
        chunk_group_count: meta(|meta| meta.chunk_group_count().to_string()),
        chunk_count: meta(|meta| meta.chunk_count().to_string()),
        chunk_digester: meta(|meta| match meta.digester() {
            Ok(Some(digester)) => digester.to_string(),
            Ok(None) => "none".to_string(),
            Err(err) => err.to_string(),
        }),
        chunk_compressor: meta(|meta| meta.compressor().to_string()),
        chunk_dedup: match summary.chunk_dedup {
            ChunkDedup::Off => "off".to_string(),
            ChunkDedup::LoneChunk => "lone-chunk".to_string(),
        },
        deduped_chunk_count: summary.chunk_dedup_hits.to_string(),
        deduped_chunk_bytes: summary.chunk_dedup_bytes_saved.to_string(),
        blob_payload_size: meta(|meta| meta.uncompressed_size().to_string()),
        blob_compressed_size: meta(|meta| meta.compressed_size().to_string()),
        blob_uncompressed_size: meta(|meta| meta.logical_size().to_string()),
        compressed_data_offset: summary.blob_footer.compressed_data_offset().to_string(),
        compressed_data_size: summary.blob_footer.compressed_data_size().to_string(),
        bootstrap_offset: summary.blob_footer.bootstrap_offset().to_string(),
        bootstrap_block_count: summary.blob_footer.bootstrap_block_count().to_string(),
        blob_metadata_offset: summary.blob_footer.blob_metadata_offset().to_string(),
        blob_metadata_block_count: summary.blob_footer.blob_metadata_block_count().to_string(),
        full_blob_path: summary.full_blob_path.display().to_string(),
        blob_metadata_path: summary
            .blob_metadata_path
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "-".to_string()),
        bootstrap_path: summary
            .bootstrap_path
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| "-".to_string()),
    };

    let mut table = Table::kv(vec![row]);
    table.with(Style::blank());
    writeln!(io::stdout(), "{table}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nydus_format::erofs::{
        ErofsDeviceSlot, EROFS_DEVICESLOT_SIZE, EROFS_SB_BASE_SIZE, EROFS_SUPER_OFFSET,
    };
    use std::io::{Read, Write};
    use std::os::unix::fs::{symlink, FileTypeExt};
    use tempfile::tempdir;

    fn tar_contents() -> Vec<u8> {
        let mut archive = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        let contents = b"original layer contents";
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_uid(0);
        header.set_gid(0);
        header.set_mtime(0);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_cksum();
        archive
            .append_data(&mut header, "hello.txt", &contents[..])
            .unwrap();
        archive.into_inner().unwrap()
    }

    fn tar_command(source: &Path, blob: &Path) -> BuildCommand {
        BuildCommand::try_parse_from([
            "build",
            source.to_str().unwrap(),
            "--source-type",
            "tar",
            "--blob",
            blob.to_str().unwrap(),
        ])
        .unwrap()
    }

    fn link_alias(target: &Path, alias: &Path, kind: &str) {
        match kind {
            "symlink" => symlink(target, alias).unwrap(),
            "hardlink" => fs::hard_link(target, alias).unwrap(),
            _ => unreachable!(),
        }
    }

    fn assert_collision(result: Result<()>) {
        let err = result.unwrap_err();
        assert!(
            err.to_string().contains("must point to different files"),
            "{err}"
        );
    }

    #[test]
    fn parse_blob_id_accepts_only_64_hexadecimal_characters() {
        let id = "ab".repeat(EROFS_BLOB_ID_SIZE);
        let test_cases = vec![
            (id.clone(), true),
            (format!("sha256:{id}"), true),
            (id[2..].to_string(), false),
            ("+a".repeat(EROFS_BLOB_ID_SIZE), false),
            (format!("a\u{e9}{}", "a".repeat(61)), false),
        ];

        for (value, ok) in test_cases {
            assert_eq!(parse_blob_id(&value).is_ok(), ok, "{value}");
        }
    }

    #[test]
    fn build_uses_cli_defaults_when_options_are_omitted() {
        let cmd = BuildCommand::try_parse_from(["build", "/tmp/source", "--blob", "/tmp/out.blob"])
            .unwrap();
        assert_eq!(cmd.chunk_size, None);
        assert_eq!(cmd.chunk_group_min_size, None);
        assert_eq!(cmd.compressor, Compressor::Zstd);
    }

    #[test]
    fn erofs_compressors_select_native_layouts() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        for (value, layout) in [
            ("erofs-none", NativeLayout::Plain),
            ("erofs-lz4", NativeLayout::Compressed(ZErofsCompressor::Lz4)),
            (
                "erofs-zstd",
                NativeLayout::Compressed(ZErofsCompressor::Zstd),
            ),
        ] {
            let cmd = BuildCommand::try_parse_from([
                "build",
                source.to_str().unwrap(),
                "--blob",
                "/tmp/out.blob",
                "--compressor",
                value,
                "--erofs-data-alignment",
                "2MiB",
            ])
            .unwrap();
            cmd.validate_output_paths(Some(Path::new("/tmp/out.blob")))
                .unwrap();
            let options = cmd.prepare().unwrap();
            assert_eq!(options.native(), Some(layout), "{value}");
            assert_eq!(options.blob_id(), None);
        }
        for (value, compressor) in [
            ("none", BlobMetadataCompressor::None),
            ("zstd", BlobMetadataCompressor::Zstd),
            ("lz4", BlobMetadataCompressor::Lz4Block),
        ] {
            let cmd = BuildCommand::try_parse_from([
                "build",
                source.to_str().unwrap(),
                "--blob",
                "/tmp/out.blob",
                "--compressor",
                value,
            ])
            .unwrap();
            assert_eq!(cmd.compressor.native(), None, "{value}");
            assert_eq!(BlobMetadataCompressor::from(cmd.compressor), compressor);
        }
        assert!(BuildCommand::try_parse_from([
            "build",
            source.to_str().unwrap(),
            "--blob",
            "/tmp/out.blob",
            "--compressor",
            "lz4-block",
        ])
        .is_err());

        let cmd = BuildCommand::try_parse_from([
            "build",
            source.to_str().unwrap(),
            "--blob",
            "/tmp/out.blob",
            "--erofs-data-alignment",
            "2MiB",
        ])
        .unwrap();
        let err = cmd.validate().unwrap_err();
        assert!(err.to_string().contains("erofs-* compressor"), "{err}");
    }

    #[test]
    fn build_requires_exactly_one_blob_output() {
        assert!(BuildCommand::try_parse_from(["build", "/tmp/source"]).is_err());
        assert!(BuildCommand::try_parse_from([
            "build",
            "/tmp/source",
            "--blob",
            "/tmp/out.blob",
            "--blob-dir",
            "/tmp/blobs",
        ])
        .is_err());
    }

    #[test]
    fn validate_rejects_bootstrap_overwriting_blob() {
        let cmd = BuildCommand::try_parse_from([
            "build",
            "/tmp/source",
            "--blob",
            "/tmp/same",
            "--bootstrap",
            "/tmp/same",
        ])
        .unwrap();

        let err = cmd.validate().unwrap_err();
        assert!(err.to_string().contains("must point to different files"));
    }

    #[test]
    fn validate_rejects_tar_output_aliases_without_changing_contents() {
        for store in [false, true] {
            for output in ["blob", "bootstrap", "sidecar"] {
                for alias in ["direct", "symlink", "hardlink"] {
                    let dir = tempdir().unwrap();
                    let blob_id = [0xab; EROFS_BLOB_ID_SIZE];
                    let blob = dir.path().join(hex::encode(blob_id));
                    let bootstrap = dir.path().join("bootstrap");
                    let sidecar = BuildCommand::blob_metadata_path(&blob);
                    let target = match output {
                        "blob" => &blob,
                        "bootstrap" => &bootstrap,
                        "sidecar" => &sidecar,
                        _ => unreachable!(),
                    };
                    let source = if alias == "direct" {
                        target.clone()
                    } else {
                        dir.path().join("layer.tar")
                    };
                    let contents = tar_contents();
                    fs::write(&source, &contents).unwrap();
                    if alias != "direct" {
                        link_alias(&source, target, alias);
                    }
                    for artifact in [&blob, &bootstrap, &sidecar] {
                        if artifact != target {
                            fs::write(artifact, b"existing artifact").unwrap();
                        }
                    }
                    let mut cmd = tar_command(&source, &blob);
                    cmd.bootstrap = Some(bootstrap.clone());
                    if store {
                        cmd.blob = None;
                        cmd.blob_dir = Some(dir.path().to_path_buf());
                        cmd.blob_id = Some(blob_id);
                    }
                    let before: Vec<_> = [&source, &blob, &bootstrap, &sidecar]
                        .into_iter()
                        .map(|path| (path, fs::read(path).unwrap()))
                        .collect();

                    assert_collision(cmd.validate());
                    assert_collision(cmd.run(&cmd.prepare().unwrap()));
                    for (path, contents) in before {
                        assert_eq!(
                            fs::read(path).unwrap(),
                            contents,
                            "{store}/{output}/{alias}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn validate_rejects_output_collisions_without_changing_contents() {
        for source_type in [SourceType::Dir, SourceType::Tar] {
            for store in [false, true] {
                for pair in ["bootstrap-blob", "bootstrap-sidecar", "sidecar-blob"] {
                    for alias in ["direct", "symlink", "hardlink"] {
                        if pair == "sidecar-blob" && alias == "direct" {
                            continue;
                        }
                        let dir = tempdir().unwrap();
                        let source = dir.path().join("source");
                        if source_type == SourceType::Dir {
                            fs::create_dir(&source).unwrap();
                        } else {
                            fs::write(&source, tar_contents()).unwrap();
                        }
                        let blob_id = [0xcd; EROFS_BLOB_ID_SIZE];
                        let blob = dir.path().join(hex::encode(blob_id));
                        let sidecar = BuildCommand::blob_metadata_path(&blob);
                        let mut cmd = tar_command(&source, &blob);
                        cmd.source_type = source_type;
                        if store {
                            cmd.blob = None;
                            cmd.blob_dir = Some(dir.path().to_path_buf());
                            cmd.blob_id = Some(blob_id);
                        }
                        fs::write(&blob, b"existing blob").unwrap();
                        if pair == "sidecar-blob" {
                            link_alias(&blob, &sidecar, alias);
                        } else {
                            fs::write(&sidecar, b"existing sidecar").unwrap();
                            let target = if pair == "bootstrap-blob" {
                                &blob
                            } else {
                                &sidecar
                            };
                            cmd.bootstrap = Some(if alias == "direct" {
                                target.clone()
                            } else {
                                let bootstrap = dir.path().join("bootstrap");
                                link_alias(target, &bootstrap, alias);
                                bootstrap
                            });
                        }
                        let before = [fs::read(&blob).unwrap(), fs::read(&sidecar).unwrap()];

                        assert_collision(cmd.validate());
                        assert_collision(cmd.run(&cmd.prepare().unwrap()));
                        assert_eq!(fs::read(&blob).unwrap(), before[0]);
                        assert_eq!(fs::read(&sidecar).unwrap(), before[1]);
                    }
                }
            }
        }
    }

    #[test]
    fn validate_resolves_missing_outputs_and_dangling_symlinks() {
        for alias in ["parent", "dangling", "relative-dangling"] {
            let dir = tempdir().unwrap();
            let source = dir.path().join("layer.tar");
            fs::write(&source, tar_contents()).unwrap();
            let blob = dir.path().join("missing").join("out.blob");
            let mut cmd = tar_command(&source, &blob);
            let bootstrap = dir.path().join("alias");
            match alias {
                "parent" => {
                    symlink(dir.path(), &bootstrap).unwrap();
                    cmd.bootstrap = Some(bootstrap.join("missing/./out.blob"));
                }
                "dangling" => {
                    symlink(&blob, &bootstrap).unwrap();
                    cmd.bootstrap = Some(bootstrap);
                }
                "relative-dangling" => {
                    symlink("missing/out.blob", &bootstrap).unwrap();
                    cmd.bootstrap = Some(bootstrap);
                }
                _ => unreachable!(),
            }

            assert_collision(cmd.validate());
            assert_collision(cmd.run(&cmd.prepare().unwrap()));
            assert!(!blob.exists());
            assert!(!dir.path().join("missing").exists());
            assert_eq!(fs::read(&source).unwrap(), tar_contents());
        }
    }

    #[test]
    fn run_rejects_computed_digest_collisions_without_changing_contents() {
        for pair in [
            "tar-blob",
            "tar-sidecar",
            "bootstrap-blob",
            "bootstrap-sidecar",
            "sidecar-blob",
        ] {
            for alias in ["direct", "symlink", "hardlink"] {
                if pair == "sidecar-blob" && alias == "direct" {
                    continue;
                }
                let dir = tempdir().unwrap();
                let source = dir.path().join("layer.tar");
                let contents = tar_contents();
                fs::write(&source, &contents).unwrap();
                let store = dir.path().join("store");
                fs::create_dir(&store).unwrap();
                let mut cmd = tar_command(&source, &dir.path().join("unused"));
                cmd.blob = None;
                cmd.blob_dir = Some(store.clone());
                cmd.bootstrap = Some(dir.path().join("bootstrap"));
                let image =
                    build_image_from_tar_layer(&cmd.prepare().unwrap(), &source, Vec::new())
                        .unwrap();
                let blob = store.join(hex::encode(image.full_blob_digest));
                let sidecar = BuildCommand::blob_metadata_path(&blob);
                fs::write(&blob, b"existing blob").unwrap();
                fs::write(&sidecar, b"existing sidecar").unwrap();
                fs::write(cmd.bootstrap.as_ref().unwrap(), b"existing bootstrap").unwrap();
                let target = if pair.ends_with("sidecar") {
                    &sidecar
                } else {
                    &blob
                };
                if pair.starts_with("tar-") {
                    if alias == "direct" {
                        cmd.source = target.clone();
                        fs::write(target, &contents).unwrap();
                    } else {
                        fs::remove_file(target).unwrap();
                        link_alias(&source, target, alias);
                    }
                } else if pair.starts_with("bootstrap-") {
                    if alias == "direct" {
                        cmd.bootstrap = Some(target.clone());
                    } else {
                        let bootstrap = cmd.bootstrap.as_ref().unwrap();
                        fs::remove_file(bootstrap).unwrap();
                        link_alias(target, bootstrap, alias);
                    }
                } else {
                    fs::remove_file(&sidecar).unwrap();
                    link_alias(&blob, &sidecar, alias);
                }
                let before: Vec<_> = [&source, &blob, &sidecar, cmd.bootstrap.as_ref().unwrap()]
                    .into_iter()
                    .map(|path| (path, fs::read(path).unwrap()))
                    .collect();

                cmd.validate().unwrap();
                assert_collision(cmd.run(&cmd.prepare().unwrap()));
                for (path, contents) in before {
                    assert_eq!(fs::read(path).unwrap(), contents, "{pair}/{alias}");
                }
                assert_eq!(fs::read_dir(&store).unwrap().count(), 2);
            }
        }
    }

    #[test]
    fn run_rejects_bootstrap_at_new_digest_paths_before_finalize() {
        for sidecar in [false, true] {
            let dir = tempdir().unwrap();
            let source = dir.path().join("layer.tar");
            fs::write(&source, tar_contents()).unwrap();
            let store = dir.path().join("store");
            let mut cmd = tar_command(&source, &dir.path().join("unused"));
            cmd.blob = None;
            cmd.blob_dir = Some(store.clone());
            cmd.bootstrap = Some(dir.path().join("bootstrap"));
            let image =
                build_image_from_tar_layer(&cmd.prepare().unwrap(), &source, Vec::new()).unwrap();
            let blob = store.join(hex::encode(image.full_blob_digest));
            cmd.bootstrap = Some(if sidecar {
                BuildCommand::blob_metadata_path(&blob)
            } else {
                blob
            });

            cmd.validate().unwrap();
            assert_collision(cmd.run(&cmd.prepare().unwrap()));
            assert_eq!(fs::read(&source).unwrap(), tar_contents());
            assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
        }
    }

    #[test]
    fn run_allows_distinct_tar_and_directory_outputs() {
        for source_type in [SourceType::Dir, SourceType::Tar] {
            for output in ["file", "explicit", "hashed"] {
                let dir = tempdir().unwrap();
                let source = dir.path().join("source");
                let original = if source_type == SourceType::Dir {
                    fs::create_dir(&source).unwrap();
                    let original = source.join("hello.txt");
                    fs::write(&original, b"original contents").unwrap();
                    original
                } else {
                    fs::write(&source, tar_contents()).unwrap();
                    source.clone()
                };
                let before = fs::read(&original).unwrap();
                let blob = dir.path().join("out.blob");
                let mut cmd = tar_command(&source, &blob);
                cmd.source_type = source_type;
                cmd.bootstrap = Some(dir.path().join("bootstrap"));
                if output != "file" {
                    cmd.blob = None;
                    cmd.blob_dir = Some(dir.path().join("store"));
                    if output == "explicit" {
                        cmd.blob_id = Some([0xab; EROFS_BLOB_ID_SIZE]);
                    }
                }

                cmd.validate().unwrap();
                cmd.run(&cmd.prepare().unwrap()).unwrap();
                assert_eq!(fs::read(&original).unwrap(), before);
                assert!(cmd.bootstrap.unwrap().is_file());
                if output == "file" {
                    assert!(blob.is_file());
                    assert!(BuildCommand::blob_metadata_path(&blob).is_file());
                } else {
                    assert_eq!(fs::read_dir(cmd.blob_dir.unwrap()).unwrap().count(), 2);
                }
            }
        }
    }

    #[test]
    fn run_allows_fifo_tar_source_and_blob_output() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("layer.fifo");
        let blob = dir.path().join("blob.fifo");
        assert!(std::process::Command::new("mkfifo")
            .args([&source, &blob])
            .status()
            .unwrap()
            .success());
        let mut cmd = tar_command(&source, &blob);
        cmd.bootstrap = Some(dir.path().join("bootstrap"));
        cmd.validate().unwrap();
        let input_path = source.clone();
        let input = std::thread::spawn(move || {
            File::create(input_path)
                .unwrap()
                .write_all(&tar_contents())
                .unwrap();
        });
        let output_path = blob.clone();
        let output = std::thread::spawn(move || {
            let mut contents = Vec::new();
            File::open(output_path)
                .unwrap()
                .read_to_end(&mut contents)
                .unwrap();
            contents
        });

        cmd.run(&cmd.prepare().unwrap()).unwrap();
        input.join().unwrap();
        assert!(!output.join().unwrap().is_empty());
        assert!(fs::metadata(&source).unwrap().file_type().is_fifo());
        assert!(fs::metadata(&blob).unwrap().file_type().is_fifo());
        assert!(BuildCommand::blob_metadata_path(&blob).is_file());
        assert!(cmd.bootstrap.unwrap().is_file());
    }

    #[test]
    fn validate_rejects_source_that_is_not_a_directory() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("plain.txt");
        fs::write(&file, b"x").unwrap();
        let cmd = BuildCommand::try_parse_from([
            "build",
            file.to_str().unwrap(),
            "--blob",
            "/tmp/out.blob",
        ])
        .unwrap();

        let err = cmd.validate().unwrap_err();
        assert!(err.to_string().contains("is not a directory"));
    }

    #[test]
    fn prepare_rejects_missing_exclude_path() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        let missing = dir.path().join("no-such-dir");
        let cmd = BuildCommand::try_parse_from([
            "build",
            source.to_str().unwrap(),
            "--blob",
            "/tmp/out.blob",
            "--exclude",
            missing.to_str().unwrap(),
        ])
        .unwrap();

        let err = cmd.prepare().unwrap_err();
        assert!(err.to_string().contains("failed to canonicalize exclude"));
    }

    #[test]
    fn prepare_rejects_chunk_size_exceeding_u32() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        let cmd = BuildCommand::try_parse_from([
            "build",
            source.to_str().unwrap(),
            "--blob",
            "/tmp/out.blob",
            "--chunk-size",
            "8GiB",
        ])
        .unwrap();

        let err = cmd.prepare().unwrap_err();
        assert!(err.to_string().contains("exceeds the u32 range"));
    }

    #[test]
    fn prepare_applies_and_validates_the_chunk_group_min_size() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        let parse = |extra: &[&str]| {
            let mut args = vec!["build", source.to_str().unwrap(), "--blob", "/tmp/out.blob"];
            args.extend_from_slice(extra);
            BuildCommand::try_parse_from(args).unwrap().prepare()
        };
        assert_eq!(parse(&[]).unwrap().chunk_group_min_size(), 2 * 1024 * 1024);
        for chunk_size in ["4kib", "256kib", "1mib", "8mib"] {
            assert_eq!(
                parse(&["--chunk-size", chunk_size])
                    .unwrap()
                    .chunk_group_min_size(),
                2 * 1024 * 1024
            );
        }
        assert_eq!(
            parse(&["--chunk-group-minimum-size", "128kib"])
                .unwrap()
                .chunk_group_min_size(),
            128 * 1024
        );
        assert_eq!(
            parse(&["--chunk-size", "8mib", "--chunk-group-minimum-size", "8mib"])
                .unwrap()
                .chunk_group_min_size(),
            8 * 1024 * 1024
        );
        for minimum_size in ["4kib", "2mib", "4mib", "512mib"] {
            assert!(parse(&[
                "--chunk-size",
                "256kib",
                "--chunk-group-minimum-size",
                minimum_size
            ])
            .is_ok());
        }
        for bad in ["0", "3kib", "2kib", "3mib", "1gib"] {
            assert!(parse(&["--chunk-group-minimum-size", bad])
                .unwrap_err()
                .to_string()
                .contains("power of two between"));
        }
    }

    #[test]
    fn chunk_dedup_is_the_default_and_never_blocks_the_build() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source");
        fs::create_dir(&source).unwrap();
        let parse = |extra: &[&str]| {
            let mut args = vec!["build", source.to_str().unwrap(), "--blob", "/tmp/out.blob"];
            args.extend_from_slice(extra);
            BuildCommand::try_parse_from(args)
                .unwrap()
                .prepare()
                .unwrap()
        };
        assert_eq!(parse(&[]).chunk_dedup(), ChunkDedup::LoneChunk);
        // Layouts and digesters that cannot deduplicate still build: the
        // writer falls back to storing every chunk.
        assert_eq!(
            parse(&["--compressor", "erofs-lz4"]).chunk_dedup(),
            ChunkDedup::LoneChunk
        );
        assert_eq!(
            parse(&["--digester", "none"]).chunk_dedup(),
            ChunkDedup::LoneChunk
        );
    }

    #[test]
    fn blob_output_store_finalizes_temp_under_its_digest() {
        let dir = tempdir().unwrap();
        let store = dir.path().join("store");
        let output = BlobOutput::new(None, Some(&store)).unwrap();
        fs::write(output.path(), b"blob bytes").unwrap();
        let digest = [0xab_u8; EROFS_BLOB_ID_SIZE];

        let final_path = output.finalize(&digest, false).unwrap();

        assert_eq!(final_path, store.join(hex::encode(digest)));
        assert_eq!(fs::read(&final_path).unwrap(), b"blob bytes");
        assert_eq!(fs::read_dir(&store).unwrap().count(), 1);
    }

    #[test]
    fn blob_output_store_finalize_dedups_existing_digest() {
        let dir = tempdir().unwrap();
        let store = dir.path().join("store");
        let output = BlobOutput::new(None, Some(&store)).unwrap();
        let digest = [0xcd_u8; EROFS_BLOB_ID_SIZE];
        let existing = store.join(hex::encode(digest));
        fs::write(&existing, b"already stored").unwrap();
        fs::write(output.path(), b"duplicate bytes").unwrap();

        let final_path = output.finalize(&digest, false).unwrap();

        assert_eq!(final_path, existing);
        assert_eq!(fs::read(&existing).unwrap(), b"already stored");
        assert_eq!(fs::read_dir(&store).unwrap().count(), 1);
    }

    #[test]
    fn build_bootstrap_device_slot_uses_full_blob_digest() {
        let dir = tempdir().unwrap();
        let source = dir.path().join("source");
        let blob_dir = dir.path().join("blobs");
        let bootstrap = dir.path().join("nydus-bootstrap.boot");
        fs::create_dir(&source).unwrap();
        fs::create_dir(&blob_dir).unwrap();
        fs::write(source.join("hello.txt"), b"hello nydus").unwrap();

        let cmd = BuildCommand::try_parse_from([
            "build",
            source.to_str().unwrap(),
            "--blob-dir",
            blob_dir.to_str().unwrap(),
            "--bootstrap",
            bootstrap.to_str().unwrap(),
            "--compressor",
            "zstd",
        ])
        .unwrap();
        cmd.validate().unwrap();
        cmd.run(&cmd.prepare().unwrap()).unwrap();

        let full_blob_digest = fs::read_dir(&blob_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .find(|name| name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .unwrap();
        let bootstrap_bytes = fs::read(&bootstrap).unwrap();
        let slot_offset = EROFS_SUPER_OFFSET as usize + EROFS_SB_BASE_SIZE;
        let slot = ErofsDeviceSlot::from_bytes(
            &bootstrap_bytes[slot_offset..slot_offset + EROFS_DEVICESLOT_SIZE],
        )
        .unwrap();

        assert_eq!(hex::encode(slot.blob_id().unwrap()), full_blob_digest);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prealloc_writer_allocates_ahead_and_frees_the_tail() {
        const STEP: u64 = 32 << 20;
        let dir = tempdir().unwrap();
        let path = dir.path().join("blob");
        let allocated = || fs::metadata(&path).unwrap().blocks() * 512;
        let expected = vec![0xa5u8; (1 << 20) + 100];

        let mut writer = PreallocWriter::new(File::create(&path).unwrap(), STEP);
        writer.write_all(&expected).unwrap();
        assert!(allocated() >= STEP);
        drop(writer);

        assert!(allocated() < STEP);
        assert_eq!(fs::read(&path).unwrap(), expected);
    }

    #[test]
    fn prealloc_writer_falls_back_to_plain_writes_on_a_pipe() {
        let (mut reader, writer) = io::pipe().unwrap();
        let expected = vec![0xa5u8; 100];

        let mut writer = PreallocWriter::new(
            File::from(std::os::fd::OwnedFd::from(writer)),
            PreallocWriter::MIN_STEP,
        );
        writer.write_all(&expected).unwrap();
        assert_eq!(writer.step, 0);
        drop(writer);

        let mut content = Vec::new();
        reader.read_to_end(&mut content).unwrap();
        assert_eq!(content, expected);
    }
}
