//! Demonstrates incremental image creation, deferred staging layout writes,
//! packing, and reading back file contents with [`IncrementalWriter`],
//! [`StagingLayout`], and [`NydusCore`].
//!
//! Run with:
//!
//! ```text
//! cargo run -p nydus-core --example writer
//! ```

use std::error::Error;
use std::fs::{self, File};
use std::path::Path;

use nydus_config::{
    default_runtime_dir, BackendConfig, Config, LocalConfig, PrefetchConfig, PrefetchScope,
    StorageConfig,
};
use nydus_core::{
    IncrementalWriter, IncrementalWriterOptions, NydusCore, PackOptions, StagingLayout,
};
use tempfile::tempdir;

/// Builds a local-backend [`Config`] pointing at `blob_dir` and `cache_dir`.
fn local_config(blob_dir: &Path, cache_dir: &Path) -> Config {
    Config {
        runtime_dir: default_runtime_dir(),
        backend: BackendConfig::Local(LocalConfig {
            dir: blob_dir.to_path_buf(),
        }),
        storage: StorageConfig {
            dir: Some(cache_dir.to_path_buf()),
            ..StorageConfig::default()
        },
        prefetch: PrefetchConfig {
            scope: PrefetchScope::None,
            ..PrefetchConfig::default()
        },
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let work = tempdir()?;
    let blob_dir = work.path().join("blobs");
    let staging_dir = work.path().join("staging");
    let cache_dir = work.path().join("cache");
    fs::create_dir_all(&cache_dir)?;

    // 1. Write a base image directly into the blob store with IncrementalWriter::commit.
    let mut base = IncrementalWriter::create(IncrementalWriterOptions::new(blob_dir.clone()))?;
    base.replace_file(Path::new("unchanged"), b"base unchanged\n".to_vec())?;
    base.replace_file(Path::new("changed"), b"base changed\n".to_vec())?;
    base.commit()?;

    // 2. Open the base image and stage incremental changes without compressing.
    let parent = NydusCore::new(
        &blob_dir.join(StagingLayout::IMAGE_BOOTSTRAP),
        local_config(&blob_dir, &cache_dir),
        None,
    )?;
    let mut child = parent.writer(IncrementalWriterOptions::new(staging_dir.clone()))?;
    child.open_file(Path::new("unchanged"))?;
    child.replace_file(Path::new("changed"), b"child changed\n".to_vec())?;
    child.replace_file(Path::new("created"), b"child created\n".to_vec())?;
    child.commit_staging()?;

    // 3. Pack the staging layout into an encoded blob and final image.boot.
    let packed_blob = work.path().join("child.blob");
    let mut sink = File::create(&packed_blob)?;
    StagingLayout::open(&staging_dir)?.pack(
        &mut sink,
        PackOptions {
            prune_blobs: true,
            ..PackOptions::default()
        },
    )?;

    // 4. Deposit the packed blob into the store, import the ready decoded cache
    // files, and read the final image back.
    for entry in fs::read_dir(&staging_dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if let Some(blob_id) = name.strip_suffix(".blob.meta") {
            fs::rename(&packed_blob, blob_dir.join(blob_id))?;
        }
        if name.ends_with(".blob.data")
            || name.ends_with(".blob.meta")
            || name.ends_with(".group.map")
        {
            fs::hard_link(&path, cache_dir.join(name))?;
        }
    }

    let final_image = NydusCore::new(
        &staging_dir.join(StagingLayout::IMAGE_BOOTSTRAP),
        local_config(&blob_dir, &cache_dir),
        None,
    )?;
    for path in ["/unchanged", "/changed", "/created"] {
        let content = final_image.fs.open(path)?.read()?;
        print!("{path}: {}", String::from_utf8_lossy(&content));
    }

    Ok(())
}
