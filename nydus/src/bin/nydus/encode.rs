use clap::Parser;
use nydus::error::{Context, Result};
use nydus_format::blob::BlobMetadataCompressor;
use nydus_telemetry::logging::init_command_tracing;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use tracing::Level;

#[derive(Debug, Clone, Parser)]
pub struct EncodeCommand {
    #[arg(
        long,
        env = "NYDUS_ENCODE_STAGING_DIR",
        help = "Specify the staging layout directory holding staging.boot, staging.data, and staging.meta.json"
    )]
    staging_dir: PathBuf,
    #[arg(
        short = 'o',
        long,
        env = "NYDUS_ENCODE_OUTPUT",
        help = "Specify the file path to save the encoded blob stream (defaults to stdout)"
    )]
    output: Option<PathBuf>,
    #[arg(
        long,
        env = "NYDUS_ENCODE_PRUNE_BLOBS",
        help = "Remove unreferenced blob references from bootstrap metadata without deleting files"
    )]
    prune_blobs: bool,
    #[arg(
        long,
        default_value_t = 0,
        env = "NYDUS_ENCODE_COMPACT_MAX_BLOBS",
        help = "Compact all live data blobs into one when their count exceeds this limit; zero disables compaction"
    )]
    compact_max_blobs: usize,
    #[arg(
        long,
        env = "NYDUS_ENCODE_CONFIG",
        help = "Specify the parent reader configuration, including storage.dir"
    )]
    config: Option<PathBuf>,
    #[arg(
        long,
        env = "NYDUS_ENCODE_COMPRESSOR",
        help = "Override the recorded chunk group compressor (none, lz4, zstd)"
    )]
    compressor: Option<BlobMetadataCompressor>,
    #[arg(
        short = 'l',
        long,
        default_value = "info",
        env = "NYDUS_ENCODE_LOG_LEVEL",
        help = "Specify the logging level [trace, debug, info, warn, error]"
    )]
    log_level: Level,
    #[arg(
        long,
        hide = true,
        action = clap::ArgAction::Set,
        default_value_t = true,
        env = "NYDUS_ENCODE_CONSOLE",
        help = "Specify whether to print log"
    )]
    console: bool,
}

impl EncodeCommand {
    pub fn execute(&self) -> Result<()> {
        let _guards = init_command_tracing(self.log_level, self.console);
        let layout = nydus_core::StagingLayout::open(&self.staging_dir)?;
        let options = nydus_core::EncodeOptions {
            compressor: self.compressor,
            prune_blobs: self.prune_blobs,
            compact_max_blobs: self.compact_max_blobs,
            config: self
                .config
                .as_deref()
                .map(nydus_config::Config::load)
                .transpose()?,
        };
        match &self.output {
            Some(path) => {
                let file = File::create(path)
                    .with_context(|| format!("failed to create output: {}", path.display()))?;
                let mut output = BufWriter::with_capacity(256 * 1024, file);
                layout.encode(&mut output, options)?;
                output.flush()?;
            }
            None => {
                let stdout = std::io::stdout();
                let mut output = BufWriter::with_capacity(256 * 1024, stdout.lock());
                layout.encode(&mut output, options)?;
                output.flush()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nydus_core::{IncrementalWriter, IncrementalWriterOptions};
    use std::path::Path;
    use tempfile::tempdir;

    #[test]
    fn encode_uses_staging_layout_and_accepts_only_chunk_group_compressors() {
        let command = EncodeCommand::try_parse_from([
            "encode",
            "--staging-dir",
            "layout",
            "-o",
            "encoded.blob",
            "--prune-blobs",
            "--compact-max-blobs",
            "2",
            "--config",
            "reader.yaml",
            "--compressor",
            "lz4",
        ])
        .unwrap();
        assert_eq!(command.staging_dir, PathBuf::from("layout"));
        assert_eq!(command.output, Some(PathBuf::from("encoded.blob")));
        assert!(command.prune_blobs);
        assert_eq!(command.compact_max_blobs, 2);
        assert_eq!(command.config, Some(PathBuf::from("reader.yaml")));
        assert_eq!(command.compressor, Some(BlobMetadataCompressor::Lz4Block));

        let args = ["encode", "--staging-dir", "layout"];
        let default_cmd = EncodeCommand::try_parse_from(args).unwrap();
        assert_eq!(default_cmd.output, None);
        assert_eq!(default_cmd.compressor, None);
        assert_eq!(
            EncodeCommand::try_parse_from(args.into_iter().chain(["--compressor", "none"]))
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
            assert!(EncodeCommand::try_parse_from(
                ["encode", "--staging-dir", "layout"]
                    .into_iter()
                    .chain(extra)
            )
            .is_err());
        }
    }

    #[test]
    fn encode_writes_blob_to_output_file() {
        let dir = tempdir().unwrap();
        let staging_dir = dir.path().join("staging");
        let output_blob = dir.path().join("encoded.blob");

        let mut writer =
            IncrementalWriter::create(IncrementalWriterOptions::new(staging_dir.clone())).unwrap();
        writer
            .replace_file(Path::new("hello.txt"), b"hello staging".to_vec())
            .unwrap();
        writer.commit_staging_to_dir().unwrap();

        let command = EncodeCommand::try_parse_from([
            "encode",
            "--staging-dir",
            staging_dir.to_str().unwrap(),
            "--output",
            output_blob.to_str().unwrap(),
        ])
        .unwrap();
        command.execute().unwrap();

        assert!(staging_dir.join("image.boot").is_file());
        assert!(output_blob.metadata().unwrap().len() > 0);
    }
}
