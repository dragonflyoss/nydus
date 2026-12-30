use clap::Parser;
use nydus::error::{Error, Result};
use nydus_config::{
    default_runtime_dir, BackendConfig, Config, LocalConfig, PrefetchConfig, PrefetchScope,
    StorageConfig,
};
use nydus_core::{IncrementalWriterOptions, NydusCore, RepackResult};
use nydus_format::blob::BlobMetadataCompressor;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use tokio::runtime::Runtime;

#[derive(Debug, Clone, Parser)]
pub struct RepackCommand {
    #[arg(long)]
    bootstrap: PathBuf,
    #[arg(long)]
    blob_dir: PathBuf,
    #[arg(long)]
    output_dir: PathBuf,
    #[arg(long, hide = true)]
    config: Option<PathBuf>,
    #[arg(
        long,
        help = "Remove unreferenced blob references from bootstrap metadata without deleting files"
    )]
    prune_blobs: bool,
    #[arg(
        long,
        default_value_t = 0,
        help = "Compact all live data blobs into one when their count exceeds this limit; zero disables compaction"
    )]
    compact_max_blobs: usize,
    #[arg(
        long,
        default_value_t = BlobMetadataCompressor::Zstd,
        help = "Chunk group compressor (none, lz4, zstd)"
    )]
    compressor: BlobMetadataCompressor,
    // nydusify supplies blobs between the plan and result records. Holding
    // the process open avoids serializing/reloading an intermediate image.
    #[arg(long, hide = true)]
    prepare_stdio: bool,
}

impl RepackCommand {
    pub fn execute(&self) -> Result<()> {
        let runtime;
        let core = if let Some(path) = &self.config {
            let config = nydus_config::Config::load(path)?;
            runtime = match &config.backend {
                BackendConfig::Registry(_) => Some(Runtime::new()?),
                BackendConfig::Local(_) => None,
            };
            nydus_core::NydusCore::new(
                &self.bootstrap,
                config,
                runtime.as_ref().map(Runtime::handle).cloned(),
            )?
        } else {
            local_core(&self.bootstrap, &self.blob_dir, &self.output_dir)?
        };
        let mut options = IncrementalWriterOptions::new(self.output_dir.clone());
        options.compressor = self.compressor;
        options.prune_blobs = self.prune_blobs;
        let result = core.repack(options, self.compact_max_blobs, |plan| {
            if self.prepare_stdio {
                report("plan", plan)?;
                let mut response = String::new();
                std::io::stdin().lock().read_line(&mut response)?;
                if response.trim() != "ready" {
                    return Err(Error::InvalidParameter(
                        "repack input closed or invalid preparation acknowledgement".to_string(),
                    ));
                }
            }
            Ok(())
        })?;
        report("result", &result)
    }
}

fn report(phase: &str, result: &RepackResult) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer(
        &mut out,
        &serde_json::json!({
            "version": 1,
            "phase": phase,
            "pruned": result.pruned,
            "compacted": result.compacted,
            "blobs": result.blobs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }),
    )?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(())
}

fn local_core(bootstrap: &Path, blobs: &Path, output: &Path) -> Result<NydusCore> {
    let config = Config {
        runtime_dir: default_runtime_dir(),
        backend: BackendConfig::Local(LocalConfig {
            dir: blobs.to_path_buf(),
        }),
        storage: StorageConfig {
            dir: Some(output.join("cache")),
            ..Default::default()
        },
        prefetch: PrefetchConfig {
            scope: PrefetchScope::None,
            ..Default::default()
        },
    };
    NydusCore::new(bootstrap, config, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repack_uses_zstd_by_default_and_accepts_only_chunk_group_compressors() {
        let args = [
            "repack",
            "--bootstrap",
            "image.boot",
            "--blob-dir",
            "blobs",
            "--output-dir",
            "output",
        ];
        assert_eq!(
            RepackCommand::try_parse_from(args).unwrap().compressor,
            BlobMetadataCompressor::Zstd
        );
        let parsed = RepackCommand::try_parse_from(args.into_iter().chain([
            "--prune-blobs",
            "--compact-max-blobs",
            "2",
            "--compressor",
            "lz4",
        ]))
        .unwrap();
        assert!(parsed.prune_blobs);
        assert_eq!(parsed.compact_max_blobs, 2);
        assert_eq!(parsed.compressor, BlobMetadataCompressor::Lz4Block);
        for extra in [
            vec!["--compressor", "erofs-zstd"],
            vec!["--prune"],
            vec!["--compact-max-layers", "2"],
        ] {
            assert!(RepackCommand::try_parse_from(args.into_iter().chain(extra)).is_err());
        }
    }
}
