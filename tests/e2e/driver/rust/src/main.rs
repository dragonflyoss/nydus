//! Drives `nydus-core` Rust APIs for the Go e2e test suite.
//!
//! Writes an incremental child of a parent holding `changed` and `unchanged`,
//! or a root staging layout without a parent, for cross-language publisher
//! tests.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use clap::Parser;
use nydus_config::{
    default_runtime_dir, BackendConfig, Config, LocalConfig, PrefetchConfig, PrefetchScope,
    StorageConfig,
};
use nydus_core::{IncrementalWriter, IncrementalWriterOptions, NydusCore};

/// Command-line arguments for the e2e writer driver.
#[derive(Parser)]
#[command(name = "nydus-e2e-driver")]
struct Cli {
    /// Path to the parent standalone bootstrap.
    #[arg(
        long,
        requires = "blob_dir",
        required_unless_present = "staging_layout"
    )]
    bootstrap: Option<PathBuf>,

    /// Directory holding the parent's content-addressed blobs.
    #[arg(long, requires = "bootstrap")]
    blob_dir: Option<PathBuf>,

    /// Output directory receiving the committed artifacts.
    #[arg(long)]
    output_dir: PathBuf,

    /// Emit a deferred staging layout instead of encoded blobs.
    #[arg(long)]
    staging_layout: bool,
}

fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();

    fs::create_dir_all(&cli.output_dir)?;
    let options = IncrementalWriterOptions::new(cli.output_dir.clone());
    let (mut writer, changed) = match (cli.bootstrap, cli.blob_dir) {
        (Some(bootstrap), Some(blob_dir)) => {
            let config = Config {
                runtime_dir: default_runtime_dir(),
                backend: BackendConfig::Local(LocalConfig { dir: blob_dir }),
                storage: StorageConfig {
                    dir: Some(cli.output_dir.join("cache")),
                    ..StorageConfig::default()
                },
                prefetch: PrefetchConfig {
                    scope: PrefetchScope::None,
                    ..PrefetchConfig::default()
                },
            };
            let core = NydusCore::new(&bootstrap, config, None)?;
            (core.writer(options)?, b"child changed\n".as_slice())
        }
        (None, None) => {
            let mut writer = IncrementalWriter::create(options)?;
            writer.replace_file(Path::new("unchanged"), b"staging unchanged\n".to_vec())?;
            (writer, b"staging changed\n".as_slice())
        }
        _ => unreachable!("clap enforces --bootstrap and --blob-dir together"),
    };

    // Keep `unchanged`, replace `changed`, and create `created`.
    writer.open_file(Path::new("unchanged"))?;
    writer.replace_file(Path::new("changed"), changed.to_vec())?;
    writer.replace_file(Path::new("created"), b"child created\n".to_vec())?;

    if cli.staging_layout {
        writer.commit_staging()?;
    } else {
        writer.commit()?;
    }

    Ok(())
}
