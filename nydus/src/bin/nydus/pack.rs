use clap::Parser;
use nydus::error::{Context, Result};
use nydus_config::Config;
use nydus_core::{PackOptions, StagingLayout};
use nydus_format::blob::BlobMetadataCompressor;
use nydus_telemetry::logging::init_command_tracing;
use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use tracing::Level;

/// Packed blob bytes buffered per write to the output stream.
const OUTPUT_BUFFER: usize = 256 * 1024;

/// The subcommand of pack.
#[derive(Debug, Clone, Parser)]
pub struct PackCommand {
    #[arg(
        long,
        env = "NYDUS_PACK_STAGING_DIR",
        help = "Specify the staging layout directory holding staging.boot, staging.data, and staging.meta.json"
    )]
    staging_dir: PathBuf,

    #[arg(
        short = 'o',
        long,
        env = "NYDUS_PACK_OUTPUT",
        help = "Specify the file path to save the packed blob stream (defaults to stdout)"
    )]
    output: Option<PathBuf>,

    #[arg(
        long,
        env = "NYDUS_PACK_PRUNE_BLOBS",
        help = "Specify whether to remove unreferenced blob references from bootstrap metadata without deleting files"
    )]
    prune_blobs: bool,

    #[arg(
        long,
        default_value_t = 0,
        env = "NYDUS_PACK_COMPACT_MAX_BLOBS",
        help = "Specify the maximum number of live data blobs before compacting them into one; zero disables compaction"
    )]
    compact_max_blobs: usize,

    #[arg(
        long,
        env = "NYDUS_PACK_CONFIG",
        help = "Specify the parent reader configuration, including storage.dir"
    )]
    config: Option<PathBuf>,

    #[arg(
        long,
        env = "NYDUS_PACK_COMPRESSOR",
        help = "Specify a chunk group compressor override (none, lz4, zstd)"
    )]
    compressor: Option<BlobMetadataCompressor>,

    #[arg(
        short = 'l',
        long,
        default_value = "info",
        env = "NYDUS_PACK_LOG_LEVEL",
        help = "Specify the logging level [trace, debug, info, warn, error]"
    )]
    log_level: Level,

    #[arg(
        long,
        hide = true,
        default_value_t = true,
        action = clap::ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        env = "NYDUS_PACK_CONSOLE",
        help = "Specify whether to print log"
    )]
    console: bool,
}

/// Implements the pack subcommand.
impl PackCommand {
    /// Executes the pack subcommand, streaming the packed blob to `--output`
    /// or stdout and publishing `image.boot` and ready cache sidecars.
    pub fn execute(&self) -> Result<()> {
        // Initialize tracing.
        let _guards = init_command_tracing(self.log_level, self.console);

        // Open and validate the staging layout before producing any bytes.
        let layout = StagingLayout::open(&self.staging_dir)?;
        let options = PackOptions {
            compressor: self.compressor,
            prune_blobs: self.prune_blobs,
            compact_max_blobs: self.compact_max_blobs,
            config: self.config.as_deref().map(Config::load).transpose()?,
        };

        // Stream the packed blob to the configured sink.
        match &self.output {
            Some(path) => {
                let file = File::create(path)
                    .with_context(|| format!("failed to create output: {}", path.display()))?;
                let mut output = BufWriter::with_capacity(OUTPUT_BUFFER, file);
                layout.pack(&mut output, options)?;
                output
                    .flush()
                    .with_context(|| format!("failed to flush output: {}", path.display()))?;
            }
            None => {
                let stdout = io::stdout();
                let mut output = BufWriter::with_capacity(OUTPUT_BUFFER, stdout.lock());
                layout.pack(&mut output, options)?;
                output.flush().context("failed to flush stdout")?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nydus_core::{ErofsReader, IncrementalWriter, IncrementalWriterOptions};
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn pack_uses_staging_layout_and_accepts_only_chunk_group_compressors() {
        let command = PackCommand::try_parse_from([
            "pack",
            "--staging-dir",
            "layout",
            "-o",
            "packed.blob",
            "--prune-blobs",
            "--compact-max-blobs",
            "2",
            "--config",
            "reader.yaml",
            "--compressor",
            "lz4",
            "--console",
        ])
        .unwrap();
        assert_eq!(command.staging_dir, PathBuf::from("layout"));
        assert_eq!(command.output, Some(PathBuf::from("packed.blob")));
        assert!(command.prune_blobs);
        assert_eq!(command.compact_max_blobs, 2);
        assert_eq!(command.config, Some(PathBuf::from("reader.yaml")));
        assert_eq!(command.compressor, Some(BlobMetadataCompressor::Lz4Block));
        assert!(command.console);

        let args = ["pack", "--staging-dir", "layout"];
        let default_cmd = PackCommand::try_parse_from(args).unwrap();
        assert_eq!(default_cmd.output, None);
        assert_eq!(default_cmd.compressor, None);
        assert_eq!(
            PackCommand::try_parse_from(args.into_iter().chain(["--compressor", "none"]))
                .unwrap()
                .compressor,
            Some(BlobMetadataCompressor::None)
        );
        for extra in [
            vec!["--compressor", "erofs-zstd"],
            vec!["--cache-dir", "layout"],
            vec!["--parent-cache-dir", "cache"],
            vec!["--prune"],
            vec!["--compact-max-layers", "2"],
        ] {
            assert!(PackCommand::try_parse_from(
                ["pack", "--staging-dir", "layout"].into_iter().chain(extra)
            )
            .is_err());
        }
    }

    #[test]
    fn pack_writes_blob_to_output_file() {
        let dir = tempdir().unwrap();
        let staging_dir = dir.path().join("staging");
        let output_blob = dir.path().join("packed.blob");

        let mut writer =
            IncrementalWriter::create(IncrementalWriterOptions::new(staging_dir.clone())).unwrap();
        writer
            .replace_file(Path::new("hello.txt"), b"hello staging".to_vec())
            .unwrap();
        writer.commit_staging().unwrap();

        let command = PackCommand::try_parse_from([
            "pack",
            "--staging-dir",
            staging_dir.to_str().unwrap(),
            "--output",
            output_blob.to_str().unwrap(),
        ])
        .unwrap();
        command.execute().unwrap();

        let blob_bytes = fs::read(&output_blob).unwrap();
        let digest: [u8; 32] = Sha256::digest(&blob_bytes).into();
        let hex_digest = hex::encode(digest);
        let reader = ErofsReader::open_metadata_only(&staging_dir.join("image.boot")).unwrap();
        let blobs = reader.blob_infos().unwrap();
        assert_eq!(blobs.len(), 1);
        assert_eq!(blobs[0].blob_id, digest);
        assert!(staging_dir
            .join(format!("{hex_digest}.blob.data"))
            .is_file());
        assert!(staging_dir
            .join(format!("{hex_digest}.blob.meta"))
            .is_file());
        assert!(staging_dir
            .join(format!("{hex_digest}.group.map"))
            .is_file());
    }
}
